"""Allowlisted, cancellable tools invoked by the local USB agent."""
from contextlib import ExitStack
from errno import EINPROGRESS, EWOULDBLOCK, EALREADY, ECONNREFUSED, ENETUNREACH, EHOSTUNREACH
from http.client import HTTPConnection
import ipaddress
import re
import secrets
import select
import socket
import struct
import threading
import time
from pathlib import Path

import range_lab

TYPES = {'A': 1, 'AAAA': 28, 'CNAME': 5, 'MX': 15, 'TXT': 16, 'NS': 2}


def endpoint(host, port):
    ip = ipaddress.ip_address(host)
    if ip.is_unspecified or ip.is_multicast or getattr(ip, 'scope_id', None):
        raise ValueError('Enter an explicit unicast IP without a scope ID')
    if not re.fullmatch(r'[0-9]{1,5}', str(port)) or not 1 <= int(port) <= 65535:
        raise ValueError('Invalid TCP port')
    return str(ip), int(port)


def domain_name(name):
    name = name.rstrip('.').encode('idna').decode('ascii').lower()
    labels = name.split('.')
    if len(name) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', item)
                                  for item in labels):
        raise ValueError('Invalid DNS name')
    return name


def nameserver():
    try:
        with open('/etc/resolv.conf', encoding='utf-8', errors='replace') as source:
            for line in source:
                columns = line.split('#', 1)[0].split()
                if len(columns) >= 2 and columns[0] == 'nameserver':
                    try:
                        return endpoint(columns[1], 53)
                    except ValueError:
                        continue
    except OSError:
        pass
    return None


def wait_ready(sock, stop, deadline, write=False):
    while not stop.is_set():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        reader, writer, _ = select.select([] if write else [sock], [sock] if write else [], [], min(left, .15))
        if reader or writer:
            return
    raise InterruptedError


def socket_family(host):
    return socket.AF_INET6 if ':' in host else socket.AF_INET


def tcp_check(host, port, stop):
    target = endpoint(host, port)
    if stop.is_set():
        raise InterruptedError
    start = time.monotonic()
    try:
        with socket.socket(socket_family(host), socket.SOCK_STREAM) as conn:
            conn.setblocking(False)
            if stop.is_set():
                raise InterruptedError
            code = conn.connect_ex(target)
            if code in {EINPROGRESS, EWOULDBLOCK, EALREADY}:
                wait_ready(conn, stop, start + 3, write=True)
                code = conn.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            outcome = {0: 'connected', ECONNREFUSED: 'refused', ENETUNREACH: 'unreachable',
                       EHOSTUNREACH: 'unreachable'}.get(code, f'errno {code}')
    except TimeoutError:
        outcome = 'timeout'
    rows = [('address', target[0]), ('port', str(target[1])), ('tcp', outcome)]
    if outcome == 'connected':
        rows.append(('ms', f'{(time.monotonic() - start) * 1000:.1f}'))
    return rows


def read_name(packet, cursor):
    labels = []
    end = None
    visited = set()
    length = 0
    while cursor < len(packet) and cursor not in visited and len(visited) <= 128:
        visited.add(cursor)
        count = packet[cursor]
        if not count:
            return '.'.join(labels).lower(), end if end is not None else cursor + 1
        if count & 0xC0 == 0xC0 and cursor + 1 < len(packet):
            if end is None:
                end = cursor + 2
            cursor = ((count & 63) << 8) | packet[cursor + 1]
            continue
        length += count + 1
        if count > 63 or length >= 255 or cursor + count >= len(packet):
            break
        labels.append(packet[cursor + 1:cursor + count + 1].decode('ascii', 'backslashreplace'))
        cursor += count + 1
    raise ValueError('Malformed DNS name')


def decode_dns(packet, ident, name, qtype):
    if not 12 <= len(packet) <= 4096:
        raise ValueError('Invalid DNS message size')
    rx_id, flags, questions, answers, _, _ = struct.unpack_from('!6H', packet)
    if rx_id != ident or flags & 0x8000 == 0 or flags & 0x7800 or questions != 1:
        raise ValueError('Unmatched DNS reply')
    qname, pos = read_name(packet, 12)
    if qname != name or pos + 4 > len(packet) or struct.unpack_from('!HH', packet, pos) != (qtype, 1):
        raise ValueError('DNS question mismatch')
    pos += 4
    code = flags & 15
    if flags & 0x0200:
        return 'truncated', []
    if code:
        return {1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED'}.get(code, f'RCODE {code}'), []
    records = []
    lookup = {value: key for key, value in TYPES.items()}
    for _ in range(answers):
        owner, pos = read_name(packet, pos)
        if pos + 10 > len(packet):
            raise ValueError('Truncated DNS record header')
        kind, rrclass, ttl, size = struct.unpack_from('!HHIH', packet, pos)
        pos += 10
        end = pos + size
        if end > len(packet):
            raise ValueError('Truncated DNS record')
        entry = None
        if rrclass == 1 and kind == qtype:
            if kind in (1, 28):
                entry = str(ipaddress.ip_address(packet[pos:end]))
                if (kind == 1 and size != 4) or (kind == 28 and size != 16):
                    raise ValueError('Invalid address record')
            elif kind in (2, 5, 15):
                offset = 2 if kind == 15 else 0
                if size <= offset:
                    raise ValueError('Short DNS record')
                label, consumed = read_name(packet, pos + offset)
                if consumed != end:
                    raise ValueError('Invalid DNS record length')
                entry = (str(struct.unpack_from('!H', packet, pos)[0]) + ' ' if offset else '') + (label or '.')
            elif kind == 16:
                data = []
                step = pos
                while step < end:
                    count = packet[step]
                    step += 1
                    if step + count > end:
                        raise ValueError('Invalid TXT record')
                    data.append(packet[step:step + count].decode('utf-8', 'backslashreplace'))
                    step += count
                entry = ' '.join(data)
            if entry is not None and len(records) < 14:
                records.append((lookup[kind], owner, ttl, entry))
        pos = end
    return ('answer' if records else 'NODATA'), records


def raw_dns(target, name, qtype, stop, recursion=True):
    ident = secrets.randbelow(65536)
    labels = b''.join(bytes([len(part)]) + part.encode('ascii') for part in name.split('.'))
    request = struct.pack('!HHHHHH', ident, 0x100 if recursion else 0, 1, 0, 0, 0)
    request += labels + b'\0' + struct.pack('!HH', qtype, 1)
    start = time.monotonic()
    with socket.socket(socket_family(target[0]), socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        if stop.is_set():
            raise InterruptedError
        sock.connect(target)
        sock.send(request)
        wait_ready(sock, stop, start + 1.8)
        packet = sock.recv(4097)
    status, records = decode_dns(packet, ident, name, qtype)
    return status, records, (time.monotonic() - start) * 1000, packet


def dns_explore(name, stop, server=None):
    domain = domain_name(name)
    target = server or nameserver()
    if not target:
        return [('error', 'no-resolver')]
    rows = [('name', domain), ('resolver', target[0])]
    for label, kind in TYPES.items():
        try:
            status, records, elapsed, _ = raw_dns(target, domain, kind, stop)
            rows.append((f'{label} status', f'{status} · {elapsed:.1f} ms'))
            for _, owner, ttl, entry in records[:4]:
                rows.append((label, f'{entry} · {owner} · TTL {ttl}'))
            if len(records) > 4:
                rows.append(('limit', f'{label}: displayed 4 records'))
        except TimeoutError:
            rows.append((f'{label} status', 'timeout'))
        except InterruptedError:
            raise
        except OSError:
            rows.append((f'{label} status', 'resolver-unreachable'))
        except (ValueError, struct.error):
            rows.append((f'{label} status', 'invalid-reply'))
    return rows


def exercise(protocol, stop):
    if protocol not in {'http', 'dns', 'tcp'}:
        raise ValueError('Unsupported exercise')
    with ExitStack() as stack:
        services = range_lab.servers(stack)
        service = dict(zip(('http', 'dns', 'tcp'), services, strict=True))[protocol]
        thread = threading.Thread(target=service.serve_forever, kwargs={'poll_interval': .08}, daemon=True)
        thread.start()
        stack.callback(service.shutdown)
        host, port = service.server_address
        rows = [('protocol', protocol), ('loopback', f'{host}:{port}')]
        if stop.is_set():
            raise InterruptedError
        if protocol == 'http':
            connection = HTTPConnection(host, port, timeout=2)
            stack.callback(connection.close)
            connection.request('GET', '/exercise')
            result = connection.getresponse()
            rows.append(('Status', f'{result.status} {result.reason}'))
            rows.extend((name, value) for name, value in result.getheaders())
        elif protocol == 'dns':
            name = 'exercise.ghost.test'
            status, records, _, packet = raw_dns((host, port), name, TYPES['TXT'], stop, recursion=False)
            rows.extend([('Header', packet[:12].hex(' ')), ('Question', name + ' · TXT · IN'), ('Result', status)])
            rows.extend(('TXT', value) for _, _, _, value in records)
        else:
            with socket.create_connection((host, port), timeout=2) as conn, conn.makefile('rb') as stream:
                raw_size = stream.read(2)
                if len(raw_size) != 2:
                    raise ValueError('Incomplete TCP header')
                size, = struct.unpack('!H', raw_size)
                if not 1 <= size <= 64:
                    raise ValueError('Invalid TCP length')
                payload = stream.read(size)
                if len(payload) != size:
                    raise ValueError('Incomplete TCP payload')
                rows.extend([('Length', raw_size.hex(' ') + f' · {size} B'), ('Payload', payload.hex(' ')),
                             ('ASCII', payload.decode('ascii'))])
        return rows


COUNTERS = ('rx_bytes', 'tx_bytes', 'rx_packets', 'tx_packets', 'rx_errors', 'tx_errors', 'rx_dropped', 'tx_dropped')


class Health:
    def __init__(self, base='/sys/class/net'):
        self.base = Path(base)
        self.previous = {}

    def sample(self, stamp):
        now = time.monotonic()
        result = []
        current = {}

        def read(path):
            try:
                return path.read_text().strip()
            except OSError:
                return ''

        for entry in sorted(self.base.glob('*'), key=lambda p: (p.name == 'lo', p.name)):
            state = read(entry / 'operstate')
            stats = {}
            for key in COUNTERS:
                value = read(entry / 'statistics' / key)
                if value.isascii() and value.isdecimal():
                    stats[key] = int(value)
            if not stats and not state:
                continue
            index = read(entry / 'ifindex')
            if index:
                current[entry.name] = (now, index, stats)
            link = read(entry / 'speed')
            detail = {'state': state or 'Unknown', 'carrier': read(entry / 'carrier') or 'Unknown'}
            if link.isascii() and link.isdecimal() and int(link) > 0:
                detail['link_Mbps'] = link
            detail.update(stats)
            old = self.previous.get(entry.name)
            if old and index and old[1] == index and now > old[0]:
                for direction in ('rx', 'tx'):
                    key = f'{direction}_bytes'
                    if key in stats and key in old[2] and stats[key] >= old[2][key]:
                        detail[f'{direction}_Bps'] = round((stats[key] - old[2][key]) / (now - old[0]))
            result.append(dict(kind='interface', entity=entry.name, source=str(entry / 'statistics'),
                               time=stamp, via=entry.name, confidence='confirmed',
                               detail=' · '.join(f'{key}={value}' for key, value in detail.items())))
        self.previous = current
        return result
