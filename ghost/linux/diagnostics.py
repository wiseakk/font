"""One bounded DNS/TCP/TLS/HTTP diagnostic per explicitly approved origin."""
from dataclasses import dataclass
import http.client
from ipaddress import ip_address
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import urlsplit
from urllib.request import getproxies_environment, proxy_bypass_environment

from policy_records import record

DNS_SCRIPT = """import json, socket, sys
try:
    output = socket.getaddrinfo(sys.argv[1], int(sys.argv[2]), type=socket.SOCK_STREAM)
except socket.gaierror:
    raise SystemExit(2)
print(json.dumps([output[0][0], output[0][4]]))
"""
BUDGET = 5


@dataclass(frozen=True)
class Endpoint:
    scheme: str
    host: str
    port: int

    @property
    def authority(self):
        host = f'[{self.host}]' if ':' in self.host else self.host
        return f'{host}:{self.port}'


def endpoint(value, schemes):
    try:
        split = urlsplit(value)
        host = split.hostname
        port = split.port or {'http': 80, 'https': 443}.get(split.scheme)
        if (split.scheme not in schemes or not host or not port or split.username is not None
                or split.password is not None or split.query or split.fragment or split.path not in ('', '/')):
            raise ValueError
        if ':' in host:
            host = str(ip_address(host))
        else:
            host = host.encode('idna').decode('ascii')
            if not re.fullmatch(r'[a-zA-Z0-9._-]{1,253}', host):
                raise ValueError
        return Endpoint(split.scheme, host, port)
    except (ValueError, UnicodeError) as error:
        raise ValueError('Укажите URL источника без пути, учётных данных, запроса и фрагмента.') from error


def effective_proxy(target, sections, env):
    proxy = getproxies_environment()
    if env is not os.environ:
        proxy = {key.lower()[:-6]: val for key, val in env.items()
                 if key.lower().endswith('_proxy') and val}
    proxy_url = proxy.get(target.scheme) or proxy.get('all')
    manual = [row for row in sections.get('proxy', ()) if row.get('type') == 'desktop']
    pac = any(row.get('pac_present') for row in sections.get('proxy', ())) or any(
        row.get('pac_present') or row.get('mode') in ('auto_detect', 'pac_script')
        for row in sections.get('network_policy', ()) if row.get('type') == 'browser')
    if pac or any(row.get('mode') == 'auto' for row in manual):
        return None, 'pac'
    if proxy_url and target.scheme in ('http', 'https'):
        if proxy_bypass_environment(target.host, proxy):
            return None, ''
        try:
            return endpoint(proxy_url if '://' in proxy_url else 'http://' + proxy_url, {'http'}), ''
        except ValueError:
            return None, 'proxy_configuration'
    if proxy_url or any(proxy.get(name) for name in ('http', 'https', 'all')) or any(
            row.get('mode') == 'manual' for row in manual) or any(row.get('proxy_present')
                for row in sections.get('network_policy', ()) if row.get('type') == 'browser'):
        return None, 'proxy_configuration'
    return None, ''


def resolve(host, port, timeout):
    result = subprocess.run([sys.executable, '-I', '-c', DNS_SCRIPT, host, str(port)], capture_output=True,
                            timeout=timeout, check=False)
    if result.returncode:
        raise socket.gaierror('nss')
    family, address = json.loads(result.stdout)
    return family, tuple(address)


def classify_http(status, policy_header, proxy=False):
    if status == 451 or (status == 403 and policy_header):
        return 'explicit_block', 'policy_header' if policy_header else 'none'
    if proxy and status == 407:
        return 'explicit_block', 'proxy_auth'
    if proxy and status in (401, 403):
        return 'explicit_block', 'proxy_denied'
    if status == 503 and not proxy:
        return 'service_unavailable', 'http_unavailable'
    if status >= 400:
        return 'error', 'none'
    return 'ok', 'none'


def diagnose(target, index, sections, at, env=None):
    proxy, blocked = effective_proxy(target, sections, os.environ if env is None else env)
    path = 'unknown' if blocked else 'proxy' if proxy else 'direct'
    out = []
    start = time.monotonic()
    stage = 'proxy'

    def emit(result, signal='none', code=None):
        row = {'target_id': f'target-{index}', 'path': path, 'stage': stage, 'result': result,
               'signal': signal, 'port': target.port, 'elapsed_ms': round((time.monotonic() - start) * 1000)}
        if code is not None:
            row['code'] = code
        out.append(record('Network diagnostic', at, row, 'diagnostic'))

    if blocked:
        emit('skipped', blocked)
        return out
    if proxy and target.scheme == 'tcp':
        emit('skipped', 'proxy_configuration')
        return out
    peer = proxy or target
    sock = None
    try:
        stage = 'dns'
        family, address = resolve(peer.host, peer.port, BUDGET)
        emit('ok')
        stage = 'tcp'
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(BUDGET)
        sock.connect(address)
        emit('ok')
        if target.scheme == 'tcp':
            return out
        if proxy and target.scheme == 'https':
            stage = 'proxy'
            sock.sendall(f'CONNECT {target.authority} HTTP/1.1\r\nHost: {target.authority}\r\n\r\n'.encode('ascii'))
            with http.client.HTTPResponse(sock, method='CONNECT') as response:
                response.begin()
                code = response.status
                result, signal = classify_http(code, bool(response.getheader('Proxy-Status')), proxy=True)
                if code != 200:
                    emit(result if result != 'ok' else 'error', signal, code)
                    return out
                emit('ok', 'proxy_connect', code)
        if target.scheme == 'https':
            stage = 'tls'
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=target.host)
            emit('ok')
        stage = 'http'
        connection = http.client.HTTPConnection(target.host, target.port, timeout=BUDGET)
        connection.sock = sock
        request = f'http://{target.authority}/' if proxy and target.scheme == 'http' else '/'
        try:
            connection.request('HEAD', request, headers={'Host': target.authority, 'Connection': 'close'})
            with connection.getresponse() as response:
                code = response.status
                result, signal = classify_http(code, bool(response.getheader('Proxy-Status')),
                                               proxy=bool(proxy and target.scheme == 'http'))
                emit(result, signal, code)
        finally:
            connection.close()
    except (TimeoutError, subprocess.TimeoutExpired):
        emit('timeout')
    except socket.gaierror:
        emit('error', 'name_error')
    except ConnectionRefusedError:
        emit('error', 'connection_refused')
    except ssl.SSLCertVerificationError:
        emit('error', 'certificate')
    except PermissionError:
        emit('error', 'local_permission')
    except (OSError, http.client.HTTPException):
        emit('error')
    finally:
        if sock is not None:
            sock.close()
    return out
