"""Additional passive Linux sources for Collector MAX."""
from collections import Counter
import json
import os
from pathlib import Path
import re
from shutil import which
import time

from local_sources import APPLICATIONS
from policy_records import ACCESS, INTERFACE, NET_COMPONENTS, NET_UNITS, NUM_FIELDS, SOCKET_STATES, is_int

MAX_ADAPTER_PROBES = 48
MAX_JOURNAL_ROWS = 8000
MAX_JOURNAL_UNITS = ('NetworkManager', 'systemd-networkd', 'systemd-resolved', 'dhcpcd', 'dnsmasq',
                     'connman', 'wicked', 'wpa_supplicant', 'iwd', 'tailscaled', 'openvpn', 'firewalld')
SNMP_GROUPS = {'Ip', 'Icmp', 'IcmpMsg', 'Tcp', 'Udp', 'UdpLite', 'TcpExt', 'IpExt', 'MPTcpExt'}
SNMP6_GROUPS = ('UdpLite6', 'Icmp6', 'Ip6', 'Udp6')
VIRT = {'none', 'kvm', 'qemu', 'vmware', 'microsoft', 'oracle', 'xen', 'bhyve', 'parallels',
        'amazon', 'google', 'docker', 'podman', 'lxc', 'lxc-libvirt', 'systemd-nspawn', 'wsl', 'openvz'}
APP_NAME = re.compile(r'\("([A-Za-z0-9._-]{1,48})",pid=[0-9]+,fd=[0-9]+\)')
UID = re.compile(r'(?:^|\s)uid:([0-9]{1,10})(?=\s|$)')
HW_ID = re.compile(r'(?:0x)?([0-9a-f]{4})\Z')
HEX = re.compile(r'[0-9a-fA-F]+\Z')
DEV_COUNTERS = ('rx_bytes', 'rx_packets', 'rx_errors', 'rx_dropped', 'rx_fifo_errors', 'rx_frame_errors',
                'rx_compressed', 'multicast', 'tx_bytes', 'tx_packets', 'tx_errors', 'tx_dropped', 'tx_fifo_errors',
                'collisions', 'tx_carrier_errors', 'tx_compressed')


def reading(sources, base, field):
    return (sources.read(base / field) or '').strip()


def integer(value, base=10):
    if not value or len(value) > 24 or not (value.isascii() and value.isdecimal() if base == 10 else HEX.fullmatch(value)):
        return None
    number = int(value, base)
    return number if is_int(number) else None


def pci_models(raw):
    models = {}
    vendor = ''
    for line in raw.splitlines():
        if m := re.match(r'^([0-9a-f]{4})  ', line):
            vendor = m[1]
        elif vendor and (m := re.match(r'^\t([0-9a-f]{4})  ([A-Za-z0-9][A-Za-z0-9 ._+()/,-]{0,100})$', line)):
            models[vendor + ':' + m[1]] = m[2]
    return models


def adapter(sources, path, models):
    if not INTERFACE.fullmatch(path.name):
        return None
    row = {'interface': path.name}
    for key, name in (('speed', 'speed_mbps'), ('mtu', 'mtu'), ('type', 'interface_type')):
        if (value := integer(reading(sources, path, key))) is not None:
            row[name] = value
    duplex = reading(sources, path, 'duplex').lower()
    if duplex in ('full', 'half', 'unknown'):
        row['duplex'] = duplex
    state = reading(sources, path, 'operstate')
    if state in ('up', 'down', 'unknown', 'dormant', 'notpresent', 'lowerlayerdown', 'testing'):
        row['state'] = state
    carrier = reading(sources, path, 'carrier')
    if carrier in ('0', '1'):
        row['carrier'] = carrier == '1'
    try:
        row['virtual'] = '/devices/virtual/net/' in str(path.resolve())
        driver = (path / 'device/driver').resolve(strict=True).name
        if re.fullmatch(r'[A-Za-z0-9_.-]{1,48}', driver):
            row['driver'] = driver
    except OSError:
        pass
    device = path / 'device'
    ids = []
    for field in ('vendor', 'device', 'subsystem_vendor', 'subsystem_device'):
        match = HW_ID.fullmatch(reading(sources, device, field))
        if not match:
            break
        ids.append(match[1])
    if len(ids) in (2, 4):
        row['hardware_ids'] = ':'.join(ids)
        if model := models.get(':'.join(ids[:2])):
            row['model'] = model
    counters = {}
    for stat in sorted((path / 'statistics').glob('*')):
        if NUM_FIELDS(stat.name) and (value := integer(reading(sources, path / 'statistics', stat.name))) is not None:
            counters[stat.name] = value
    if counters:
        row['counters'] = counters
    return row


def proc_devices(raw):
    results = {}
    for line in raw.splitlines()[2:]:
        name, _, data = line.strip().rpartition(':')
        counts = data.split()
        if INTERFACE.fullmatch(name) and len(counts) == len(DEV_COUNTERS):
            results[name] = {key: value for key, text in zip(DEV_COUNTERS, counts)
                             if (value := integer(text)) is not None}
    return results


def adapter_capabilities(raw, iface):
    capabilities = []
    supported = False
    for line in raw.splitlines():
        field, separator, value = line.strip().partition(':')
        if separator:
            supported = field == 'Supported link modes'
        elif supported:
            value = line.strip()
        if supported:
            capabilities.extend(mode for mode in value.split() if re.fullmatch(
                r'[0-9]+base[A-Za-z0-9_]+/(?:Half|Full)', mode))
    if capabilities:
        yield {'interface': iface, 'capabilities': sorted(set(capabilities))}, 'configuration'


def adapter_features(raw, iface):
    features = {}
    for line in raw.splitlines():
        match = re.fullmatch(r'\s*([a-z0-9][a-z0-9_-]{0,63}):\s+(on|off)(?: \[fixed\])?\s*', line)
        if match:
            features[match[1]] = match[2] == 'on'
    if features:
        yield {'interface': iface, 'features': features}, 'configuration'


def snmp(raw):
    headers = {}
    for line in raw.splitlines():
        group, _, body = line.partition(':')
        if group not in SNMP_GROUPS:
            continue
        values = body.split()
        if values and values[0].lstrip('-').isdecimal():
            names = headers.get(group)
            if not names or len(names) != len(values):
                raise ValueError('Несогласованные поля счётчиков.')
            counters = {key: value for key, text in zip(names, values)
                        if NUM_FIELDS(key) and (value := integer(text)) is not None}
            if counters:
                yield {'protocol': group, 'counters': counters}, 'runtime'
        else:
            headers[group] = values


def snmp6(raw):
    groups = {}
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) != 2 or not NUM_FIELDS(fields[0]) or (value := integer(fields[1])) is None:
            continue
        group = next((name for name in SNMP6_GROUPS if fields[0].startswith(name)), '')
        if group:
            groups.setdefault(group, {})[fields[0]] = value
    for group, counters in sorted(groups.items()):
        yield {'protocol': group, 'counters': counters}, 'runtime'


def route_stats(raw, family):
    lines = raw.splitlines()
    if not lines:
        return
    if family == 6:
        names = ('fib_nodes', 'fib_route_nodes', 'fib_routes', 'fib_entries', 'fib_cache', 'fib_discarded', 'fib_allocated')
        fields = lines[0].split()
        if len(fields) > len(names):
            raise ValueError('Неподдерживаемые счётчики маршрутизации IPv6.')
        values = {key: number for key, value in zip(names, fields) if (number := integer(value, 16)) is not None}
    else:
        names = lines[0].split()
        values = Counter()
        for line in lines[1:]:
            fields = line.split()
            if len(fields) != len(names):
                raise ValueError('Несогласованные счётчики маршрутизации IPv4.')
            for key, value in zip(names, fields):
                if NUM_FIELDS(key) and (number := integer(value, 16)) is not None:
                    values[key] = max(values[key], number) if key == 'entries' else values[key] + number
    if values:
        yield {'protocol': f'Route{family}', 'counters': dict(values)}, 'runtime'


def os_release(raw):
    row = {'type': 'os'}
    fields = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
    identifier = fields.get('ID', '').strip('"')
    version = fields.get('VERSION_ID', '').strip('"')
    if re.fullmatch(r'[a-z0-9_-]{1,32}', identifier):
        row['os'] = identifier
    if re.fullmatch(r'[0-9][0-9._-]{0,31}', version):
        row['release'] = version
    uname = os.uname()
    if match := re.match(r'[0-9]+\.[0-9]+(?:\.[0-9]+)?', uname.release):
        row['kernel'] = match[0]
    if uname.machine in ('x86_64', 'i386', 'i686', 'aarch64', 'armv7l', 'riscv64', 'ppc64le', 's390x'):
        row['machine'] = uname.machine
    return row


def service_rows(raw):
    for block in raw.split('\n\n'):
        fields = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
        name = fields.get('Id', '').removesuffix('.service')
        if name not in NET_UNITS:
            continue
        state = fields.get('ActiveState')
        row = {'type': 'service', 'unit': name, 'installed': fields.get('LoadState') == 'loaded',
               'status': state if state in ACCESS else 'unknown'}
        if fields.get('UnitFileState') in ('enabled', 'enabled-runtime', 'disabled', 'masked', 'masked-runtime'):
            row['enabled'] = fields['UnitFileState'].startswith('enabled')
        yield row, 'configuration'


def own_connections(raw, uid):
    counts = Counter()
    excluded = 0
    for line in raw.splitlines():
        parts = line.split(None, 6)
        marker = UID.search(parts[-1]) if len(parts) == 7 else None
        if not marker or int(marker[1]) != uid or parts[0] not in ('tcp', 'tcp6', 'udp', 'udp6'):
            excluded += 1
            continue
        protocol = parts[0][:3]
        state = parts[1] if parts[1] in SOCKET_STATES else 'UNKNOWN'
        # At most one observation per socket. Prefer a single confirmed category.
        known = {APPLICATIONS[match][0] for match in APP_NAME.findall(parts[-1]) if match in APPLICATIONS}
        category = next(iter(known)) if len(known) == 1 else 'unknown'
        counts[protocol, state, category] += 1
    rows = [({'protocol': protocol, 'state': state, 'application': category, 'count': count}, 'partial' if excluded else 'runtime')
            for (protocol, state, category), count in sorted(counts.items())]
    return rows, excluded


def journal_events(raw, since, until):
    counts = Counter()
    excluded = 0
    for line in raw.splitlines():
        obj = json.loads(line)
        if not isinstance(obj, dict):
            raise ValueError('Некорректная запись журнала.')
        unit = obj.get('_SYSTEMD_UNIT')
        priority = integer(obj.get('PRIORITY')) if isinstance(obj.get('PRIORITY'), str) else None
        if not isinstance(unit, str) or unit.removesuffix('.service') not in MAX_JOURNAL_UNITS or priority is None:
            excluded += 1
            continue
        name = unit.removesuffix('.service')
        if priority <= 4:
            event = 'network_warning'
        elif name == 'dhcpcd':
            event = 'dhcp_activity'
        else:
            excluded += 1
            continue
        counts[name, event] += 1
    return [({'unit': name, 'event': event, 'count': count, 'since': since, 'until': until}, 'partial')
            for (name, event), count in sorted(counts.items())], excluded


def collect_max(policy, journal_since=None, own_uid=None):
    sources = policy.sources
    start = time.monotonic()
    models = pci_models(sources.read('/usr/share/hwdata/pci.ids') or sources.read('/usr/share/misc/pci.ids') or '')
    proc = sources.read('/proc/net/dev')
    visible = proc_devices(proc) if proc is not None else {}
    adapters = sorted(path for path in Path('/sys/class/net').glob('*')
                      if proc is None or path.name in visible)
    readings = [(row, 'configuration') for path in adapters if (row := adapter(sources, path, models))]
    policy.add('adapters', 'sysfs adapters', readings, duration_ms=round((time.monotonic() - start) * 1000))
    observed = {row['interface'] for row, _ in readings if 'counters' in row}
    policy.add('adapters', 'proc net dev', [({'interface': name, 'counters': counters}, 'runtime')
                                          for name, counters in visible.items() if name not in observed])
    names = sorted(visible) if proc is not None else [path.name for path in adapters]
    probe_limit = min(len(names), MAX_ADAPTER_PROBES)
    if not which('ethtool'):
        policy.status('adapters', 'ethtool capabilities', 'unavailable', reason='missing', excluded=len(names))
    else:
        for index, name in enumerate(names):
            if index >= probe_limit or time.monotonic() - start > 20:
                policy.status('adapters', 'ethtool capabilities', 'error', reason='limit', excluded=len(names) - index)
                break
            if INTERFACE.fullmatch(name):
                policy.observe('adapters', 'ethtool capabilities', ['ethtool', name],
                               lambda raw, iface=name: adapter_capabilities(raw, iface))
                policy.observe('adapters', 'ethtool features', ['ethtool', '-k', name],
                               lambda raw, iface=name: adapter_features(raw, iface))
    for path, label, parser in (
        ('/proc/net/snmp', 'proc snmp', snmp), ('/proc/net/netstat', 'proc netstat', snmp),
        ('/proc/net/snmp6', 'proc snmp6', snmp6),
        ('/proc/net/stat/rt_cache', 'proc route stats', lambda raw: route_stats(raw, 4)),
        ('/proc/net/rt6_stats', 'proc route stats', lambda raw: route_stats(raw, 6)),
    ):
        started = time.monotonic()
        value = sources.read(path)
        elapsed = round((time.monotonic() - started) * 1000)
        if value is None:
            policy.status('network_stack', label, 'unavailable', reason='failed', duration_ms=elapsed)
        else:
            policy.consume('network_stack', label, value, parser, duration_ms=elapsed)
    raw = sources.read('/etc/os-release')
    policy.add('system_network', 'OS release', [(os_release(raw or ''), 'configuration' if raw else 'partial')])
    policy.add('system_network', 'network components', [
        ({'type': 'component', 'component': command, 'installed': True}, 'configuration')
        for command in sorted(NET_COMPONENTS) if which(command)])
    policy.observe('system_network', 'network systemd', ['systemctl', 'show', '--no-ask-password', '-p',
                   'Id,LoadState,ActiveState,UnitFileState', *[unit + '.service' for unit in sorted(NET_UNITS)]], service_rows)
    policy.observe('system_network', 'virtualization detection', ['systemd-detect-virt'],
                   lambda raw: [({'type': 'virtualization', 'virtualization': raw.strip()
                                  if raw.strip() in VIRT else 'unknown'}, 'configuration')], accept='none')
    if own_uid is None:
        policy.status('connections', 'own sockets', 'not_provided', reason='no_session')
    else:
        policy.observe_filtered('connections', 'own sockets', ['ss', '-H', '-a', '-n', '-t', '-u', '-e', '-p'],
                                lambda text: own_connections(text, own_uid), 'no_visible_owner')
    if journal_since is None:
        policy.status('network_events', 'network journal', 'not_provided', reason='not_configured')
    else:
        journal_since, until = journal_since
        args = ['journalctl', '--system', '--boot', '--no-pager', '--quiet', '--output=json',
                '--output-fields=_SYSTEMD_UNIT,PRIORITY', f'--since=@{journal_since}', f'--until=@{until}',
                f'--lines={MAX_JOURNAL_ROWS}', *[f'--unit={name}.service' for name in MAX_JOURNAL_UNITS]]
        policy.observe_filtered('network_events', 'network journal', args,
                                lambda raw: journal_events(raw, journal_since, until), 'filtered')
