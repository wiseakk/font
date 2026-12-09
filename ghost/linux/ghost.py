#!/usr/bin/env python3
"""Read Linux network state without transmitting discovery traffic."""
import argparse
import getpass
import stat
import collections
import datetime as dt
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time

from intelligence import Intelligence
from wire import BAUDS, Link


def stamp():
    return dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def command(argv):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, errors='replace', timeout=3)
    except FileNotFoundError:
        return None, 'Utility unavailable'
    except subprocess.TimeoutExpired:
        return None, 'Source timed out'
    except OSError as error:
        return None, error.strerror
    return ((result.stdout, '') if result.returncode == 0 else
            (None, result.stderr.strip().split('\n')[-1][:160] or f'Exit {result.returncode}'))


def read(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as source:
            return source.read()
    except OSError:
        return None



def oui_matches(prefixes, paths=('/usr/share/hwdata/oui.txt', '/usr/share/ieee-data/oui.txt')):
    for path in paths:
        try:
            with open(path, encoding='utf-8', errors='replace') as database:
                found = {}
                for line in database:
                    prefix, marker, organization = line.partition('(hex)')
                    prefix = prefix.strip().replace('-', '').upper()
                    if marker and prefix in prefixes:
                        found[prefix] = organization.strip()
                    if len(found) == len(prefixes):
                        break
                return path, found
        except OSError:
            continue
    return '', {}


def eligible_oui(mac):
    if re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', mac) and mac != '00:00:00:00:00:00':
        if not int(mac[:2], 16) & 3:  # Globally administered unicast only.
            return mac.replace(':', '')[:6].upper()
    return None


def mdns_service_keys(scopes):
    for scope in scopes:
        if not isinstance(scope, dict) or scope.get('protocol') != 'mdns':
            continue
        cache = scope.get('cache')
        if not isinstance(cache, list):
            continue
        for item in cache:
            key = item.get('key') if isinstance(item, dict) else None
            if not isinstance(key, dict) or not item.get('rrs'):
                continue
            name = key.get('name')
            if isinstance(name, str) and key.get('type') in (12, 'PTR') and re.fullmatch(
                r'_[a-z0-9-]+\._(?:tcp|udp)\.local\.?', name, re.I
            ):
                yield name, scope.get('ifname') or ''


def mdns_endpoints(scopes):
    """Join cached SRV and A/AAAA only within one mDNS interface scope."""
    for cache_scope in scopes:
        if not isinstance(cache_scope, dict) or cache_scope.get('protocol') != 'mdns':
            continue
        dev = cache_scope.get('ifname')
        rows = cache_scope.get('cache')
        if not isinstance(dev, str) or not dev or not isinstance(rows, list):
            continue
        addresses, services = {}, []
        for record in rows[:2048]:
            if not isinstance(record, dict) or not isinstance(record.get('rrs'), list):
                continue
            for item in record['rrs'][:64]:
                rr = item.get('rr') if isinstance(item, dict) else None
                if not isinstance(rr, dict) or not isinstance(rr.get('key'), dict):
                    continue
                key = rr['key']
                name = key.get('name')
                if not isinstance(name, str) or not name.lower().rstrip('.').endswith('.local'):
                    continue
                if key.get('type') in (1, 28, 'A', 'AAAA'):
                    value = rr.get('address')
                    try:
                        parsed = ipaddress.ip_address(bytes(value) if isinstance(value, list) else value)
                    except (ValueError, TypeError):
                        continue
                    addresses.setdefault(name.lower().rstrip('.'), set()).add(str(parsed))
                elif key.get('type') in (33, 'SRV'):
                    match = re.search(r'(?:^|\.)(_[a-z0-9-]+\._(?:tcp|udp))\.local\.?$', name, re.I)
                    host = rr.get('name')
                    port = rr.get('port')
                    if (match and isinstance(host, str) and re.fullmatch(r'[\w.-]{1,253}', host)
                            and type(port) is int and 1 <= port <= 65535):
                        services.append((match[1].lower(), host, port))
        for service, host, port in services:
            for address in sorted(addresses.get(host.lower().rstrip('.'), ())):
                yield address, dev, service, host, port


def collect(run=None, read_file=None, socket_args=None):
    run = run or command
    read_file = read_file or read
    facts = []
    sources = set()

    def add(kind, entity, source, detail='', via='', confidence='confirmed'):
        if confidence != 'unknown':
            sources.add((kind, source))
        facts.append(dict(kind=kind, entity=str(entity), source=source, detail=str(detail),
                          via=str(via), time=stamp(), confidence=confidence))

    def json_command(args):
        raw, reason = run(args)
        source = ' '.join(args)
        if raw is not None:
            try:
                data = json.loads(raw)
                if isinstance(data, list) and all(isinstance(item, dict) for item in data):
                    return data, source, ''
            except ValueError:
                pass
            reason = 'Invalid JSON from utility'
        return None, source, reason

    interfaces, source, reason = json_command(['ip', '-j', 'address'])
    if interfaces is None:
        add('address', 'Interface addresses', source, reason + '; fallback only covers IPv6', confidence='unknown')
        add('interface', 'Interfaces', source, reason + '; sysfs fallback below', confidence='unknown')
        for path in sorted(Path('/sys/class/net').glob('*')):
            state = read_file(path / 'operstate')
            if state is not None:
                add('interface', path.name, '/sys/class/net/*/operstate', state.strip())
        for line in (read_file('/proc/net/if_inet6') or '').splitlines():
            cols = line.split()
            if len(cols) != 6:
                continue
            raw, _, prefix, _, _, dev = cols
            add_address(add, str(ipaddress.IPv6Address(int(raw, 16))), int(prefix, 16),
                        dev, '/proc/net/if_inet6')
    else:
        sources.update((kind, source) for kind in ('interface', 'address', 'segment'))
        for interface in interfaces:
            name = interface.get('ifname')
            if not name:
                continue
            add('interface', name, source, ' · '.join(str(interface[k]) for k in ('operstate', 'address', 'mtu') if k in interface))
            for addr in interface.get('addr_info', []):
                if addr.get('local') and isinstance(addr.get('prefixlen'), int):
                    add_address(add, addr['local'], addr['prefixlen'], name, source)

    for family, fallback in [('-4', '/proc/net/route'), ('-6', '/proc/net/ipv6_route')]:
        routes, source, reason = json_command(['ip', family, '-j', 'route', 'show', 'table', 'all'])
        if routes is None:
            add('route', family + ' route tables', source, reason + '; proc fallback has no table IDs', confidence='unknown')
            raw = read_file(fallback)
            if raw is not None:
                sources.add(('route', fallback))
            else:
                add('route', family + ' fallback', fallback, 'File unavailable', confidence='unknown')
            for line in (raw or '').splitlines()[1 if family == '-4' else 0:]:
                cols = line.split()
                try:
                    if family == '-4':
                        dev, destination, gateway, flags, _, _, metric, mask = cols[:8]
                        def ipv4(value):
                            return str(ipaddress.IPv4Address(int(value, 16).to_bytes(4, sys.byteorder)))
                        if not int(flags, 16) & 1:
                            continue
                        dst = str(ipaddress.IPv4Network((ipv4(destination), ipv4(mask)), strict=False))
                        gateway = ipv4(gateway) if int(gateway, 16) else ''
                    else:
                        dst, prefix, _, _, gateway, metric, _, _, flags, dev = cols
                        if not int(flags, 16) & 1:
                            continue
                        dst = f'{ipaddress.IPv6Address(int(dst, 16))}/{int(prefix, 16)}'
                        gateway = str(ipaddress.IPv6Address(int(gateway, 16))) if int(gateway, 16) else ''
                        metric = str(int(metric, 16))
                    add('route', dst, fallback, f'gateway={gateway or "—"} · metric={metric}', dev)
                except (ValueError, IndexError):
                    continue
        else:
            sources.add(('route', source))
            for route in routes:
                detail = ' · '.join(f'{k}={route[k]}' for k in ('gateway', 'table', 'metric', 'protocol', 'scope', 'type') if k in route)
                add('route', f'IPv{family[1]} {route.get("dst", "default")}', source, detail, route.get('dev', ''))
                for hop in route.get('nexthops', []):
                    if 'dev' in hop:
                        add('route', f'IPv{family[1]} {route.get("dst", "default")}', source,
                            f'gateway={hop.get("gateway", "—")} · multipath', hop['dev'])

    arp_candidates = []
    neighbors, source, reason = json_command(['ip', '-j', 'neigh'])
    if neighbors is None:
        add('neighbor', 'Kernel neighbor table', source, reason + '; no IPv6/NUD fallback', confidence='unknown')
        raw = read_file('/proc/net/arp')
        if raw is not None:
            sources.add(('neighbor', '/proc/net/arp'))
        for line in (raw or '').splitlines()[1:]:
            cols = line.split()
            if len(cols) == 6:
                ip, _, flags, mac, _, dev = cols
                add('neighbor', ip, '/proc/net/arp', f'ARP flags={flags} · MAC={mac} · NUD Unknown', dev)
                try:
                    if int(flags, 16) & 2:
                        arp_candidates.append((ip, mac, dev, '/proc/net/arp'))
                except ValueError:
                    pass
    else:
        sources.add(('neighbor', source))
        if not neighbors:
            add('neighbor', 'Neighbor table', source, 'No records at collection time')
        for entry in neighbors:
            if entry.get('dst'):
                state = entry.get('state', [])
                states = ','.join(state) if isinstance(state, list) else str(state)
                add('neighbor', entry['dst'], source,
                    f'NUD={states or "Unknown"} · MAC={entry.get("lladdr") or "Unknown"}', entry.get('dev', ''))
                if entry.get('lladdr') and not {'FAILED', 'INCOMPLETE'} & set(states.split(',')):
                    arp_candidates.append((entry['dst'], entry['lladdr'], entry.get('dev', ''), source))

    # /etc/hosts is a local name, not a proof of device identity.
    by_address = {(f['entity'], f['via']) for f in facts if f['kind'] == 'neighbor' and f['via']}
    aliases = {}
    if by_address:
        for line in (read_file('/etc/hosts') or '').splitlines():
            chips = line.split('#', 1)[0].split()
            if len(chips) > 1 and len(chips[1]) <= 63 and all(c.isascii() and (c.isalnum() or c in '.-_') for c in chips[1]):
                aliases.setdefault(chips[0], chips[1])
    for address, device in sorted(by_address):
        if address in aliases:
            add('neighbor', address, '/etc/hosts', 'name=' + aliases[address], device)

    prefixes = {prefix for _, mac, _, _ in arp_candidates if (prefix := eligible_oui(mac))}
    if prefixes:
        database, vendors = oui_matches(prefixes)
        for ip, mac, dev, neighbor_source in arp_candidates:
            prefix = eligible_oui(mac)
            if prefix:
                organization = vendors.get(prefix)
                add('vendor', ip, f'{neighbor_source} + {database or "local IEEE OUI database"}',
                    f'OUI {prefix}: {organization or "Unknown"}', dev, 'inferred' if organization else 'unknown')

    scopes, cache_source, cache_reason = json_command(
        ['resolvectl', '--no-ask-password', '--json=short', 'show-cache'])
    announcements = set(mdns_service_keys(scopes or []))
    if scopes is not None:
        sources.add(('advertisement', cache_source))
    for name, dev in sorted(announcements):
        add('advertisement', name, cache_source, 'mDNS DNS-SD PTR in local cache; service availability Unknown', dev)
    for address, dev, service, host, port in sorted(set(mdns_endpoints(scopes or []))):
        add('advertisement', address, cache_source,
            f'service={service} · host={host} · port={port} · cached SRV+A/AAAA', dev)
    if not announcements:
        add('advertisement', 'mDNS DNS-SD', cache_source,
            cache_reason or 'No service PTR records in readable local mDNS cache', confidence='unknown')


    resolv = '/etc/resolv.conf'
    raw = read_file(resolv)
    options = [line.split('#', 1)[0].split() for line in (raw or '').splitlines()]
    dns = [part for part in options if len(part) >= 2 and part[0] in ('nameserver', 'search', 'domain')]
    for key, *value in dns:
        add('dns', key, resolv, ' '.join(value))
    if not dns:
        add('dns', 'Resolver', resolv, 'No readable resolver entries', confidence='unknown')

    args = ['nmcli', '-t', '--escape', 'no', '-f', 'GENERAL.DEVICE,IP4.DNS,IP6.DNS,DHCP4.OPTION,DHCP6.OPTION', 'device', 'show']
    raw, reason = run(args)
    source = ' '.join(args)
    dev = ''
    dhcp_count = 0
    for line in (raw or '').splitlines():
        key, _, value = line.partition(':')
        if key == 'GENERAL.DEVICE':
            dev = value
        elif value and key.startswith(('IP4.DNS', 'IP6.DNS')):
            add('dns', key, source, value, dev)
        elif key.startswith(('DHCP4.OPTION', 'DHCP6.OPTION')):
            name, _, data = value.partition(' = ')
            if data and name in {'dhcp_server_identifier', 'dhcp_lease_time', 'expiry',
                                 'ip_address', 'subnet_mask', 'routers', 'domain_name_servers',
                                 'ip6_address', 'dhcp6_name_servers', 'max_life', 'preferred_life'}:
                add('dhcp', f'{key[:5]} {name}', source, data, dev)
                dhcp_count += 1
    if not dhcp_count:
        add('dhcp', 'NetworkManager leases', source, reason or 'No supported lease fields exposed', confidence='unknown')
        lease_dir = Path('/run/systemd/netif/leases')
        devices = {}
        for path in Path('/sys/class/net').glob('*'):
            index = (read_file(path / 'ifindex') or '').strip()
            if index:
                devices[index] = path.name
        lease_count = 0
        for path in sorted(lease_dir.glob('[0-9]*')):
            if not path.name.isdecimal() or path.name not in devices:
                continue
            for line in (read_file(path) or '').splitlines():
                key, _, value = line.partition('=')
                if value and key in {'ADDRESS', 'NETMASK', 'ROUTER', 'DNS', 'SERVER_ADDRESS', 'LIFETIME'}:
                    add('dhcp', key, str(path), value, devices[path.name])
                    lease_count += 1
        if not lease_count:
            add('dhcp', 'systemd-networkd leases', str(lease_dir), 'No readable IPv4 lease metadata', confidence='unknown')

    basic_sockets = ['ss', '-H', '-lntu']
    args = socket_args or basic_sockets
    raw, reason = run(args)
    if raw is None and args != basic_sockets:
        args = basic_sockets
        raw, reason = run(args)
    source = ' '.join(args)
    if raw is not None:
        sources.add(('service', source))
        for line in raw.splitlines():
            cols = line.split()
            if len(cols) >= 6:
                add('service', f'{cols[0]} {cols[4]}', source, f'{cols[1]} · service role Unknown')
        if not raw.strip():
            add('service', 'Local sockets', source, 'No listening or unconnected sockets reported')
    else:
        add('service', 'Local sockets', source, reason + '; proc fallback below', confidence='unknown')
        for protocol in ('tcp', 'tcp6', 'udp', 'udp6'):
            source = f'/proc/net/{protocol}'
            raw = read_file(source)
            if raw is None:
                add('service', protocol, source, 'File unavailable', confidence='unknown')
            else:
                sources.add(('service', source))
            for line in (raw or '').splitlines()[1:]:
                cols = line.split()
                if len(cols) < 4 or cols[3] != ('0A' if protocol.startswith('tcp') else '07'):
                    continue
                try:
                    addr, port = cols[1].split(':')
                    chunks = [int(addr[i:i+8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(addr), 8)]
                    add('service', f'{protocol} [{ipaddress.ip_address(b"".join(chunks))}]:{int(port, 16)}',
                        source, f'kernel state={cols[3]} · service role Unknown')
                except ValueError:
                    continue

    groups = collections.defaultdict(collections.deque)
    for fact in facts:
        groups[fact['kind']].append(fact)
    ordered = []
    while any(groups.values()):
        ordered.extend(group.popleft() for group in groups.values() if group)
    return {'time': stamp(), 'facts': ordered, 'sources': sorted(sources)}


def add_address(add, addr, prefix, device, source):
    add('address', f'{addr}/{prefix}', source, '', device)
    try:
        interface = ipaddress.ip_interface(f'{addr}/{prefix}')
        if not interface.ip.is_loopback and not interface.ip.is_unspecified:
            add('segment', str(interface.network), source, 'Prefix of local interface address', device, 'inferred')
    except ValueError:
        pass


def diagnose(target, port):
    ip = ipaddress.ip_address(target)
    runtime = Path(os.environ.get('XDG_RUNTIME_DIR') or Path.home() / '.cache')
    runtime.mkdir(exist_ok=True, parents=True)
    fd = os.open(runtime / 'ghost-tcp-rate', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'r+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        then = lock.read(40)
        current = time.time()
        if then and current - float(then) < 30:
            raise ValueError('TCP: wait 30 seconds between checks')
        lock.seek(0)
        lock.write(str(current))
        lock.truncate()
        lock.flush()
        try:
            with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_STREAM) as conn:
                conn.settimeout(3)
                conn.connect((str(ip), port))
            detail = 'TCP connection established; service role Unknown'
            confidence = 'confirmed'
        except OSError as error:
            detail = f'TCP connection unavailable: {error}'
            confidence = 'unknown'
    return dict(kind='diagnostic', entity=f'[{ip}]:{port}', via='', detail=detail,
                source='Explicit TCP connect', time=stamp(), confidence=confidence)


def ap_password(args):
    if args.generate:
        return secrets.token_urlsafe(15)
    if args.ap_key_file:
        fd = os.open(args.ap_key_file, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'r', encoding='ascii') as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise ValueError('AP key file must be a regular file with permissions 0600')
            key = source.read(66).rstrip('\r\n')
    else:
        if not sys.stdin.isatty():
            raise ValueError('Use a terminal, --generate or a private --ap-key-file')
        key = getpass.getpass('Пароль WPA2 (8–63 печатных ASCII символа): ')
        if key != getpass.getpass('Повторите пароль WPA2: '):
            raise ValueError('Пароли различаются')
    if not 8 <= len(key) <= 63 or any(not 32 <= ord(char) <= 126 for char in key):
        raise ValueError('WPA2 requires 8–63 printable ASCII characters')
    return key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--uart')
    parser.add_argument('--baud', type=int, choices=BAUDS, default=115200)
    parser.add_argument('--interval', type=int, default=30)
    parser.add_argument('--ap-setup', action='store_true', help='set AP password over USB')
    setup = parser.add_mutually_exclusive_group()
    setup.add_argument('--generate', action='store_true', help='generate an AP password explicitly')
    setup.add_argument('--ap-key-file', type=Path, help='read AP password from a private file')
    parser.add_argument('--report', action='append', type=Path, default=[], help='authorized CSV or JSON report')
    parser.add_argument('--tools', action='store_true', help='serve the restricted browser jobs over UART')
    parser.add_argument('--allow-tcp', nargs=2, metavar=('IP', 'PORT'))
    parser.add_argument('--allow-dns', action='store_true')
    parser.add_argument('--check', nargs=2, metavar=('AUTHORIZED_IP', 'TCP_PORT'))
    args = parser.parse_args()
    if not 10 <= args.interval <= 60:
        parser.error('interval must be 10–60 seconds')
    if not args.ap_setup and (args.generate or args.ap_key_file):
        parser.error('--generate and --ap-key-file require --ap-setup')
    if not args.tools and (args.allow_tcp or args.allow_dns):
        parser.error('--allow-tcp and --allow-dns require --tools')
    if args.ap_setup:
        if not args.uart or args.check or args.tools:
            parser.error('--ap-setup requires --uart and excludes --check and --tools')
        try:
            key = ap_password(args)
            link = Link(args.uart, args.baud)
            try:
                link.handshake()
                link.configure(key)
            finally:
                link.close()
        except (OSError, ValueError) as error:
            print(error, file=sys.stderr)
            return 1
        print('Пароль WPA2 сохранён.' if not args.generate else 'GHOST-Local WPA2: ' + key)
        return 0
    from infrastructure import MAX_IMPORT, analyze, compact_note, import_report
    inventory = {}
    try:
        for path in args.report:
            with path.open('rb') as file:
                inventory.update((r['id'], r) for r in import_report(path.name, file.read(MAX_IMPORT + 1)))
            if len(inventory) > 3000:
                raise ValueError('Суммарный предел в 3000 административных записей.')
    except (OSError, ValueError) as error:
        parser.error(str(error))
    args.inventory = list(inventory.values())
    if args.tools:
        if not args.uart or args.once or args.check:
            parser.error('--tools requires --uart and excludes --once and --check')
        from agent_tools import serve
        from net_tools import endpoint
        if args.allow_tcp:
            try:
                args.allow_tcp = endpoint(*args.allow_tcp)
            except ValueError as error:
                parser.error(str(error))
        return serve(args, collect)
    if args.check:
        try:
            if not args.once or not 1 <= int(args.check[1]) <= 65535:
                raise ValueError('--check requires --once and TCP port 1–65535')
            ipaddress.ip_address(args.check[0])
        except ValueError as error:
            parser.error(str(error))

    link = None
    intelligence = Intelligence()
    from net_tools import Health
    health = Health()
    try:
        while True:
            snapshot = collect()
            snapshot['health'] = health.sample(snapshot['time'])
            snapshot['notes'] = intelligence.update(snapshot)
            snapshot['notes'].insert(0, compact_note(analyze(snapshot, args.inventory)))
            if args.check:
                snapshot['facts'].append(diagnose(args.check[0], int(args.check[1])))
            if not args.uart:
                print(json.dumps(snapshot, ensure_ascii=False), flush=True)
            else:
                try:
                    if link is None:
                        link = Link(args.uart, args.baud)
                        link.handshake()
                    link.publish(snapshot)
                    print(f'{snapshot["time"]} UART ACK', flush=True)
                except (OSError, ValueError) as error:
                    print(f'UART Offline: {error}', file=sys.stderr, flush=True)
                    if link is not None:
                        link.close()
                        link = None
                    if args.once:
                        return 1
                if link is None:
                    time.sleep(3)
                    continue
            if args.once:
                return 0
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    finally:
        if link is not None:
            link.close()


if __name__ == '__main__':
    sys.exit(main())
