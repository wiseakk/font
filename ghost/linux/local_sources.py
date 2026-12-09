"""Read-only local service and topology observations for the Linux web report."""
from collections import defaultdict
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re

from ghost import collect, command, read
from infrastructure import clean, ip, mac, observation, scope

SS = ['ss', '-H', '-lntup']
APPLICATIONS = {
    'ollama': ('local_ai', 'Ollama · запуск локальных моделей'),
    'llama-server': ('local_ai', 'llama.cpp · локальный API моделей'),
    'llama-box': ('local_ai', 'llama-box · локальный API моделей'),
    'tinyproxy': ('proxy', 'tinyproxy · HTTP-прокси'),
    'squid': ('proxy', 'Squid · HTTP-прокси'),
    'privoxy': ('proxy', 'Privoxy · HTTP-прокси'),
    'haproxy': ('proxy', 'HAProxy · прокси и балансировка'),
    'mihomo': ('proxy', 'Mihomo · прокси и маршрутизация'),
    'clash': ('proxy', 'Clash · прокси и маршрутизация'),
    'sing-box': ('proxy', 'sing-box · прокси и маршрутизация'),
    'docker-proxy': ('proxy', 'Docker · перенаправление портов контейнера'),
    'tailscaled': ('vpn', 'Tailscale · защищённое сетевое соединение'),
    'openvpn': ('vpn', 'OpenVPN · защищённое сетевое соединение'),
    'wireguard-go': ('vpn', 'WireGuard · защищённое сетевое соединение'),
    'systemd-resolve': ('dns', 'systemd-resolved · локальное разрешение имён'),
    'dnsmasq': ('dns_dhcp', 'dnsmasq · DNS и DHCP, в зависимости от конфигурации'),
    'unbound': ('dns', 'Unbound · DNS-резолвер'),
    'avahi-daemon': ('mdns', 'Avahi · локальные объявления DNS-SD/mDNS'),
    'nginx': ('web', 'nginx · веб-служба или прокси'),
    'caddy': ('web', 'Caddy · веб-служба или прокси'),
    'httpd': ('web', 'Apache HTTP Server · веб-служба'),
    'apache2': ('web', 'Apache HTTP Server · веб-служба'),
    'sshd': ('ssh', 'OpenSSH · удалённый доступ'),
    'cupsd': ('printing', 'CUPS · печать'),
    'postgres': ('database', 'PostgreSQL · база данных'),
    'redis-server': ('database', 'Redis · хранилище данных'),
}
PORT_HINTS = {('tcp', 22): 'часто SSH', ('udp', 53): 'часто DNS', ('tcp', 53): 'часто DNS',
              ('tcp', 80): 'часто HTTP', ('tcp', 443): 'часто HTTPS', ('tcp', 631): 'часто IPP',
              ('tcp', 11434): 'порт по умолчанию Ollama'}
TUNNELS = {'wireguard', 'tun', 'tap', 'ipip', 'sit', 'gre', 'gretap', 'ip6gre', 'vxlan', 'geneve', 'vti', 'vti6', 'xfrm'}
OWNER = re.compile(r'\("([^"\r\n]{1,48})",pid=(\d+),fd=\d+\)')


def endpoint(value):
    address, separator, port = value.rpartition(':')
    if not separator or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        return None
    address = address.removeprefix('[').removesuffix(']')
    base, _, interface = address.partition('%')
    if base == '*':
        return address, int(port), 'wildcard', interface
    try:
        parsed = ipaddress.ip_address(base)
    except ValueError:
        return None
    address = str(parsed) + ('%' + interface if interface else '')
    v4 = getattr(parsed, 'ipv4_mapped', None)
    reach = 'loopback' if (v4 or parsed).is_loopback else 'wildcard' if parsed.is_unspecified else 'interface'
    return address, int(port), reach, interface


def sockets(raw, limit=2400):
    for line in raw.splitlines()[:limit]:
        fields = line.split(None, 6)
        if len(fields) < 6 or fields[0] not in ('tcp', 'tcp6', 'udp', 'udp6'):
            continue
        bind = endpoint(fields[4])
        if not bind:
            continue
        owners = {(clean(name, 48), pid) for name, pid in OWNER.findall(fields[6] if len(fields) == 7 else '')}
        yield fields[0][:3], bind, sorted(owners)


def service_observations(snapshot, run, limit=2400):
    raw, reason = run(SS)
    at = snapshot['time']
    source = ' '.join(SS)
    if raw is not None:
        incoming = sockets(raw, limit)
    else:
        incoming = []
        for f in snapshot.get('facts', []):
            if f['kind'] != 'service' or f['confidence'] == 'unknown':
                continue
            protocol, _, address = f['entity'].partition(' ')
            if protocol in ('tcp', 'tcp6', 'udp', 'udp6') and (bind := endpoint(address)):
                incoming.append((protocol[:3], bind, []))
    all_groups = {}
    seen = defaultdict(set)
    for protocol, (address, port, reach, interface), owners in incoming:
        # Keep each observed process association, including a shared socket with several owners.
        for process, pid in owners or [('', '')]:
            purpose, caption = APPLICATIONS.get(process, ('unknown', ''))
            group_key = process if caption else (process, pid)
            group = all_groups.setdefault(group_key, {'process': process, 'category': purpose, 'application': caption,
                                                       'confirmed_owner': bool(process), 'binds': []})
            key = protocol, address, port
            if key in seen[group_key]:
                continue
            seen[group_key].add(key)
            group['binds'].append({'protocol': protocol, 'address': address, 'port': port, 'reach': reach,
                                   'interface': clean(interface, 40),
                                   'port_hint': '' if caption else PORT_HINTS.get((protocol, port), '')})
    groups = []
    for group in all_groups.values():
        bind_rows = group['binds']
        # Generic process titles cannot identify a program. Keep separate owners without exposing PIDs.
        basis = 'Сокет сопоставлен с именем процесса через ss -p.' if group['confirmed_owner'] else (
            'Ядро показало привязку. Имя процесса недоступно текущему пользователю.')
        group['basis'] = basis
        group['purpose_confidence'] = 'inferred' if group['application'] else 'unknown'
        group['listens_nonloopback'] = any(row['reach'] != 'loopback' for row in bind_rows)
        group['detail'] = basis
        row = observation('service_group', source if raw is not None else 'Локальные таблицы сокетов', at, 'self', group)
        groups.append(row)
    statuses = [observation('source_status', source, at, 'self',
                            {'topic': 'socket_attribution', 'status': 'available' if raw is not None else 'unavailable',
                             'detail': reason if raw is None else 'Сокеты и имена процессов, доступные текущему пользователю.'})]
    return groups + statuses


def bridge_observations(raw, at, limit=1600):
    for item in raw[:limit]:
        if not isinstance(item, dict):
            continue
        address = mac(item.get('mac'))
        master = scope('if:' + clean(item.get('master'), 48)) if item.get('master') else ''
        flags = item.get('flags') or []
        state = item.get('state') or []
        if (not address or not master or item.get('self') or 'self' in flags
                or any(word in state for word in ('permanent', 'static', 'local'))):
            continue
        vlan = item.get('vlan')
        if type(vlan) is int and 1 <= vlan <= 4094:
            master = scope(master + '/vlan:' + str(vlan))
        port = clean(item.get('ifname') or item.get('dev'), 48)
        if port and master:
            yield observation('linux_fdb', 'bridge -j fdb show', at, master, {'mac': address, 'port': port})


def lldp_observations(raw, at, limit=256):
    # lldpcli JSON groups interfaces and chassis under their display names.
    root = raw.get('lldp', {}) if isinstance(raw, dict) else {}
    entries = root.get('interface', []) if isinstance(root, dict) else []
    if isinstance(entries, dict):
        entries = [entries]
    for group in entries[:limit] if isinstance(entries, list) else ():
        if not isinstance(group, dict):
            continue
        for local_port, value in group.items():
            segment = scope('if:' + local_port)
            if not segment or not isinstance(value, dict):
                continue
            chassis = value.get('chassis', {})
            if isinstance(chassis, list):
                chassis = chassis[0] if chassis else {}
            if not isinstance(chassis, dict):
                continue
            for name, peer in chassis.items():
                if not isinstance(peer, dict):
                    continue
                ident = peer.get('id', {})
                address = mac(ident.get('value')) if isinstance(ident, dict) and ident.get('type') == 'mac' else ''
                address = address or mac(peer.get('mac'))
                mgmt = peer.get('mgmt-ip', '')
                mgmt = mgmt[0] if isinstance(mgmt, list) and mgmt else mgmt
                if isinstance(mgmt, dict):
                    mgmt = mgmt.get('value')
                peer_ip = ip(mgmt)
                if not (address or peer_ip):
                    continue
                port = value.get('port', {})
                ident = port.get('id', {}) if isinstance(port, dict) else {}
                remote = clean(ident.get('value'), 60) if isinstance(ident, dict) else ''
                yield observation('linux_lldp', 'lldpcli -f json show neighbors', at, segment,
                                  {'mac': address, 'ip': peer_ip, 'name': clean(name, 80),
                                   'port': local_port, 'peer_port': remote})


def dnsmasq_observations(raw, at, source, limit=1500):
    for line in raw.splitlines()[:limit]:
        fields = line.split()
        if len(fields) < 4:
            continue
        expiry, address, host_ip, name = fields[:4]
        if not expiry.isdecimal() or not ip(host_ip) or not mac(address):
            continue
        # The file has no interface column. Keep this namespace separate from ip neigh.
        until = ''
        if expiry != '0':
            try:
                until = datetime.fromtimestamp(int(expiry), timezone.utc).isoformat()
            except (ValueError, OverflowError, OSError):
                continue
        yield observation('dhcp', source, at, 'local-dnsmasq', {'mac': mac(address), 'ip': ip(host_ip),
                          'name': '' if name == '*' else clean(name, 80), 'state': 'bound', 'expires_at': until,
                          'lease_indefinite': expiry == '0'})


def deepen(snapshot, run=command, read_file=read, complete=False):
    at = snapshot['time']
    observations = service_observations(snapshot, run, None if complete else 2400)
    for args, topic, parser, expected in [
        (['bridge', '-j', 'fdb', 'show'], 'bridge_fdb', bridge_observations, list),
        (['lldpcli', '-f', 'json', 'show', 'neighbors'], 'local_lldp', lldp_observations, dict),
        (['ip', '-j', '-details', 'link', 'show'], 'link_types', None, list),
    ]:
        raw, reason = run(args)
        result = None
        if raw is not None:
            try:
                result = json.loads(raw)
            except ValueError:
                pass
            if not isinstance(result, expected):
                result, reason = None, 'Не удалось прочитать ответ системной утилиты.'
        available = result is not None
        observations.append(observation('source_status', ' '.join(args), at, 'self',
                            {'topic': topic, 'status': 'available' if available else 'unavailable',
                             'detail': 'Источник прочитан.' if available else reason}))
        if available and parser:
            observations.extend(parser(result, at, limit=None) if complete else parser(result, at))
        elif available:
            for row in result[:None if complete else 256]:
                if not isinstance(row, dict):
                    continue
                info = row.get('linkinfo', {})
                link_type = info.get('info_kind', '') if isinstance(info, dict) else ''
                if not row.get('ifname') or not (interface := scope('if:' + clean(row.get('ifname'), 46))):
                    continue
                if link_type in TUNNELS:
                    observations.append(observation('tunnel', ' '.join(args), at, interface, {'topic': link_type}))
                if complete:
                    data = info.get('info_data') if isinstance(info, dict) else None
                    vlan = data.get('id') if link_type == 'vlan' and isinstance(data, dict) else None
                    fields = {'topic': link_type or clean(row.get('link_type'), 30), 'ifindex': row.get('ifindex'),
                              'mtu': row.get('mtu'), 'state': clean(row.get('operstate'), 18),
                              'parent': clean(row.get('link'), 36), 'master': clean(row.get('master'), 36)}
                    if type(vlan) is int and 0 <= vlan <= 4094:
                        fields['vlan'] = vlan
                    observations.append(observation('link_metadata', ' '.join(args), at, interface,
                        {key: value for key, value in fields.items() if isinstance(value, (str, int)) and value != ''}))
    sources = ('/var/lib/misc/dnsmasq.leases', '/var/lib/dnsmasq/dnsmasq.leases')
    raw, path = next(((raw, path) for path in sources if (raw := read_file(Path(path))) is not None), (None, 'dnsmasq'))
    observations.append(observation('source_status', path, at, 'local-dnsmasq', {'topic': 'local_dhcp',
                        'status': 'available' if raw is not None else 'unavailable',
                        'detail': 'Прочитан локальный файл аренд.' if raw is not None else 'Читаемый файл аренд dnsmasq не найден.'}))
    if raw is not None:
        observations.extend(dnsmasq_observations(raw, at, path, None if complete else 1500))
    return {**snapshot, 'deep_observations': observations}


def collect_deep():
    return deepen(collect())
