"""Portable, typed records shared by collection and archive validation."""
from ipaddress import ip_interface
import re

from address_labels import numeric_address
import nft_details

SECTIONS = ('firewall', 'network_policy', 'dns', 'proxy', 'diagnostics', 'veyon', 'coverage')
MAX_SECTIONS = ('adapters', 'network_stack', 'system_network', 'connections', 'network_events')
ALL_SECTIONS = SECTIONS + MAX_SECTIONS
CONFIDENCE = {'confirmed', 'inferred', 'unknown'}
LIMITS = {
    'runtime': 'Локальное состояние на момент чтения.',
    'partial': 'Часть условий или полей источника недоступна либо не поддерживается.',
    'configuration': 'Наблюдаемая настройка. Фактическое применение проверяется отдельно.',
    'diagnostic': 'Одна проверка согласованной цели. Причину вне точки наблюдения нужно подтверждать отдельно.',
    'administrator': 'Сведения предоставлены администратором и не проверены локально.',
    'coverage': 'Состояние источника в этом снимке.',
    'documented': 'Возможности из официальной документации. Применимость к установке требует проверки.',
}
STATUSES = {'available', 'empty', 'unavailable', 'error', 'not_provided'}
MECHANISMS = {'nftables', 'iptables', 'ip6tables', 'iptables-nft', 'ip6tables-nft', 'firewalld', 'ufw', 'netfilter-legacy', 'ebtables', 'tc', 'xdp'}
FAMILIES = {'ip', 'ip6', 'inet', 'bridge', 'arp', 'netdev', 'unknown'}
ACTIONS = {'accept', 'drop', 'reject', 'return', 'jump', 'goto', 'continue', 'dnat', 'snat',
           'redirect', 'masquerade', 'log', 'limit', 'queue', 'unknown'}
HOOKS = {'input', 'output', 'forward', 'prerouting', 'postrouting', 'ingress', 'egress', 'unknown'}
PROTOCOLS = {'tcp', 'udp', 'sctp', 'dccp', 'udplite', 'icmp', 'icmpv6', 'gre', 'esp', 'ah', 'igmp', 'all'}
FIREWALL_SERVICES = {'ssh', 'http', 'https', 'dns', 'dhcp', 'dhcpv6', 'dhcpv6-client', 'mdns',
                     'ntp', 'smtp', 'samba', 'ipp', 'cockpit'}
VEYON_FEATURES = {'RemoteView', 'RemoteControl', 'ScreenLock', 'TextMessage', 'DemoServer', 'DemoClient',
                  'FileTransfer', 'PowerOn', 'PowerDown', 'Reboot', 'UserLogout'}
MODES = {'off', 'direct', 'manual', 'auto', 'system', 'unknown', 'fixed_servers', 'pac_script', 'auto_detect', 'none'}
STAGES = {'dns', 'tcp', 'tls', 'http', 'proxy'}
RESULTS = {'ok', 'error', 'timeout', 'explicit_block', 'service_unavailable', 'skipped', 'inconclusive'}
REASONS = {'permission', 'missing', 'timeout', 'invalid', 'unsupported', 'not_configured', 'failed', 'limit', 'none',
           'duplicate_view', 'partial', 'no_visible_owner', 'no_session', 'filtered'}
NUMERIC = re.compile(r'[0-9]{1,5}(?:[-:][0-9]{1,5})?\Z')
LABEL = re.compile(r'(?:[a-z]+-(?:[0-9]{1,6})|filter|nat|mangle|raw|security|input|output|forward|'
                   r'prerouting|postrouting|main|local|default|lo|all|any)\Z')
INTERFACE = re.compile(r'[A-Za-z0-9_.:@+*-]{1,32}\Z')
VERSION = re.compile(r'[0-9]{1,4}\.[0-9]{1,4}(?:\.[0-9]{1,4})?(?:\.[0-9]{1,4})?\Z')

def is_int(value, low=0, high=2**64 - 1):
    return type(value) is int and low <= value <= high

def is_ip(value):
    if not isinstance(value, str) or len(value) > 50 or '%' in value:
        return False
    try:
        ip_interface(numeric_address(value))
    except ValueError:
        return False
    return True

def port(value):
    return isinstance(value, str) and NUMERIC.fullmatch(value) and all(0 <= int(x) <= 65535 for x in re.split('[-:]', value))

def one_of(values):
    return lambda value: isinstance(value, str) and value in values

def matches(pattern):
    return lambda value: isinstance(value, str) and pattern.fullmatch(value) is not None

def sequence(check, maximum):
    return lambda value: isinstance(value, list) and len(value) <= maximum and all(check(x) for x in value)

def flag(value):
    return type(value) is bool


NET_UNITS = {'NetworkManager', 'systemd-networkd', 'systemd-resolved', 'dhcpcd', 'dnsmasq', 'unbound', 'named',
             'avahi-daemon', 'connman', 'wicked', 'wpa_supplicant', 'iwd', 'tailscaled', 'openvpn', 'strongswan',
             'wireguard', 'firewalld', 'ufw', 'nftables', 'docker', 'containerd', 'podman', 'libvirtd',
             'virtqemud', 'systemd-machined', 'kubelet', 'squid', 'tinyproxy', 'veyon'}
NET_COMPONENTS = NET_UNITS | {'ip', 'ss', 'ethtool', 'nft', 'iptables', 'ip6tables', 'resolvectl', 'wg',
                              'nmcli', 'bridge', 'tc', 'runc', 'crun', 'qemu-system-x86_64', 'ipsec', 'lxc',
                              'kubectl', 'journalctl', 'ssh', 'sshd', 'haproxy', 'privoxy'}
SOCKET_STATES = {'ESTAB', 'UNCONN', 'LISTEN', 'SYN-SENT', 'SYN-RECV', 'FIN-WAIT-1', 'FIN-WAIT-2', 'TIME-WAIT',
                 'CLOSE', 'CLOSE-WAIT', 'LAST-ACK', 'CLOSING', 'UNKNOWN'}
ACCESS = {'active', 'inactive', 'failed', 'activating', 'deactivating', 'unknown'}
NUM_FIELDS = matches(re.compile(r'[A-Za-z][A-Za-z0-9_]{0,62}\Z'))


def counter_map(value):
    return isinstance(value, dict) and len(value) <= 1024 and all(NUM_FIELDS(key) and is_int(n) for key, n in value.items())

def condition(value):
    fields = {
        'source': is_ip, 'destination': is_ip, 'source_port': port, 'destination_port': port,
        'in_interface': matches(INTERFACE), 'out_interface': matches(INTERFACE),
        'protocol': one_of(PROTOCOLS), 'state': one_of({'new', 'established', 'related', 'invalid', 'untracked'}),
        'set': matches(LABEL),
    }
    if not isinstance(value, dict) or not {'field', 'op'} <= value.keys():
        return False
    field, op = value['field'], value['op']
    if not isinstance(field, str) or field not in fields:
        return False
    keys = value.keys() - {'field', 'op'}
    if field == 'set' and keys == {'value', 'selector'}:
        return (op in ('member', 'not_member') and fields[field](value['value'])
                and isinstance(value['selector'], str) and value['selector'] in fields.keys() - {'set'})
    if keys == {'value'}:
        return op in ('eq', 'neq', 'member', 'not_member') and fields[field](value['value'])
    return keys == {'values'} and op in ('in', 'not_in') and sequence(fields[field], 32)(value['values'])

SHAPES = {
    'firewall': {
        'mechanism': one_of(MECHANISMS), 'type': one_of({'engine', 'chain', 'rule', 'zone', 'set', 'policy',
                                                        'set_elements', 'counter_object', 'limit_object', 'table'}),
        'family': one_of(FAMILIES), 'table': matches(LABEL), 'chain': matches(LABEL), 'hook': one_of(HOOKS),
        'priority': lambda x: is_int(x, -2**31, 2**31-1), 'order': is_int, 'action': one_of(ACTIONS),
        'policy': one_of(ACTIONS), 'target': matches(LABEL), 'conditions': sequence(condition, 32),
        'actions': sequence(one_of(ACTIONS), 15), 'translated_address': is_ip, 'translated_port': port,
        'packets': is_int, 'bytes': is_int, 'enabled': flag, 'active': flag, 'masquerade': flag,
        'entries': sequence(is_ip, 64), 'entry_count': is_int,
        'service': lambda value: one_of(FIREWALL_SERVICES)(value) or matches(LABEL)(value),
        'chain_type': one_of({'filter', 'nat', 'route'}), 'handle': is_int, 'interface': matches(INTERFACE),
        'set_flags': sequence(one_of({'constant', 'interval', 'timeout', 'dynamic'}), 4),
        'set_types': sequence(one_of({'ipv4_addr', 'ipv6_addr', 'inet_service', 'inet_proto', 'mark', 'ifname',
                                      'ether_addr', 'integer', 'ct_state', 'ct_mark', 'verdict'}), 8),
        'expressions': sequence(nft_details.valid, nft_details.SET_CHUNK), 'unsupported_count': is_int,
    },
    'network_policy': {
        'type': one_of({'routing_rule', 'interface', 'browser', 'managed'}), 'family': one_of(FAMILIES), 'priority': is_int,
        'table': lambda x: is_int(x) or matches(LABEL)(x), 'conditions': sequence(condition, 32),
        'action': one_of({'lookup', 'blackhole', 'unreachable', 'prohibit', 'goto', 'unknown',
                          'accept', 'drop', 'reject', 'log'}),
        'direction': one_of(HOOKS),
        'mark_set': flag, 'interface': matches(INTERFACE), 'virtual': flag,
        'interface_type': one_of({'bridge', 'vlan', 'tun', 'tap', 'wireguard', 'veth', 'dummy', 'vxlan', 'gre',
                                  'gretap', 'sit', 'ipip', 'macvlan', 'ipvlan', 'vrf', 'loopback', 'ether', 'unknown'}),
        'browser': one_of({'chromium', 'chrome', 'firefox', 'edge'}),
        'mode': one_of(MODES), 'pac_present': flag, 'proxy_present': flag, 'dns_override': flag,
        'url_policy': flag, 'mandatory': flag, 'enabled': flag,
    },
    'dns': {'type': one_of({'server', 'resolver'}), 'address': is_ip, 'interface': matches(INTERFACE),
            'loopback': flag, 'family': one_of(FAMILIES), 'implementation': one_of({'systemd-resolved', 'local', 'configured'})},
    'proxy': {'type': one_of({'environment', 'desktop', 'browser'}), 'mode': one_of(MODES),
              'protocol': one_of({'http', 'https', 'ftp', 'all', 'socks'}), 'proxy_present': flag,
              'pac_present': flag, 'configured_bypass': flag},
    'diagnostics': {'target_id': matches(re.compile(r'target-[0-9]{1,4}\Z')), 'stage': one_of(STAGES),
                    'result': one_of(RESULTS), 'code': lambda x: is_int(x, 100, 599), 'elapsed_ms': is_int,
                    'path': one_of({'direct', 'proxy', 'unknown'}), 'port': lambda x: is_int(x, 1, 65535),
                    'signal': one_of({'none', 'proxy_auth', 'proxy_denied', 'policy_header', 'http_unavailable',
                                      'name_error', 'connection_refused', 'certificate', 'no_route', 'pac',
                                      'nss', 'proxy_configuration', 'proxy_connect', 'local_permission'})},
    'veyon': {'type': one_of({'installation', 'component', 'service', 'configuration', 'features', 'lab', 'documentation'}),
              'version': matches(VERSION), 'component': one_of({'master', 'service', 'server', 'worker', 'configurator', 'cli'}),
              'installed': flag, 'status': one_of({'active', 'inactive', 'failed', 'unknown'}),
              'authentication': one_of({'logon', 'key_file', 'unknown'}),
              'access': one_of({'authenticated', 'groups', 'rules', 'unknown'}),
              'localhost_only': flag, 'port': lambda x: is_int(x, 1, 65535), 'multi_session': flag,
              'vnc_port': lambda x: is_int(x, 1, 65535), 'demo_port': lambda x: is_int(x, 1, 65535),
              'notify_auth_failure': flag, 'notify_remote_connection': flag,
              'features': sequence(one_of(VEYON_FEATURES), 16), 'disabled_feature_count': is_int,
              'check': one_of({'authentication', 'access', 'message', 'service'}),
              'passed': flag},
    'coverage': {'category': one_of(set(ALL_SECTIONS) | {'interface', 'address', 'segment', 'route', 'neighbor', 'vendor',
                'advertisement', 'dhcp', 'service', 'socket_attribution', 'bridge_fdb', 'local_lldp',
                'local_dhcp', 'link_types', 'interface_statistics', 'router', 'inventory', 'lldp', 'switch', 'ap'}),
                 'status': one_of(STATUSES), 'count': is_int, 'reason': one_of(REASONS),
                 'excluded': is_int, 'duration_ms': is_int},
    'adapters': {'interface': matches(INTERFACE), 'driver': matches(re.compile(r'[a-zA-Z0-9_.-]{1,48}\Z')),
                 'speed_mbps': is_int, 'duplex': one_of({'full', 'half', 'unknown'}), 'mtu': is_int,
                 'state': one_of({'up', 'down', 'unknown', 'dormant', 'notpresent', 'lowerlayerdown', 'testing'}),
                 'carrier': flag, 'virtual': flag, 'interface_type': is_int,
                 'hardware_ids': matches(re.compile(r'[0-9a-f]{4}:[0-9a-f]{4}(?::[0-9a-f]{4}:[0-9a-f]{4})?\Z')),
                 'model': matches(re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._+()/,-]{0,100}\Z')),
                 'capabilities': sequence(matches(re.compile(r'[0-9]+base[A-Za-z0-9_]+/(?:Half|Full)\Z')), 128),
                 'features': lambda x: isinstance(x, dict) and len(x) <= 200 and all(
                     matches(re.compile(r'[a-z0-9][a-z0-9_-]{0,63}\Z'))(key) and flag(val) for key, val in x.items()),
                 'counters': counter_map},
    'network_stack': {'protocol': one_of({'Ip', 'Icmp', 'IcmpMsg', 'Tcp', 'Udp', 'UdpLite', 'TcpExt', 'IpExt',
                                         'MPTcpExt', 'Ip6', 'Icmp6', 'Udp6', 'UdpLite6', 'Route4', 'Route6'}),
                      'counters': counter_map},
    'system_network': {'type': one_of({'os', 'component', 'service', 'virtualization'}),
                       'component': one_of(NET_COMPONENTS), 'unit': one_of(NET_UNITS), 'status': one_of(ACCESS),
                       'installed': flag, 'enabled': flag, 'os': matches(re.compile(r'[a-z0-9_-]{1,32}\Z')),
                       'release': matches(re.compile(r'[0-9][0-9A-Za-z_.-]{0,31}\Z')),
                       'kernel': matches(re.compile(r'[0-9]+\.[0-9]+(?:\.[0-9]+)?\Z')),
                       'machine': one_of({'x86_64', 'i386', 'i686', 'aarch64', 'armv7l', 'riscv64', 'ppc64le', 's390x'}),
                       'virtualization': one_of({'none', 'kvm', 'qemu', 'vmware', 'microsoft', 'oracle', 'xen',
                                                 'bhyve', 'parallels', 'amazon', 'google', 'docker', 'podman',
                                                 'lxc', 'lxc-libvirt', 'systemd-nspawn', 'wsl', 'openvz', 'unknown'})},
    'connections': {'protocol': one_of({'tcp', 'udp'}), 'state': one_of(SOCKET_STATES),
                    'application': one_of({'local_ai', 'proxy', 'vpn', 'dns', 'dns_dhcp', 'mdns',
                                           'web', 'ssh', 'printing', 'database', 'unknown'}), 'count': is_int},
    'network_events': {'unit': one_of(NET_UNITS), 'event': one_of({'dhcp_activity', 'network_warning', 'service_state'}),
                       'count': is_int, 'since': is_int, 'until': is_int},
}
REQUIRED = {'firewall': {'mechanism', 'type'}, 'network_policy': {'type'}, 'dns': {'type'}, 'proxy': {'type'},
            'diagnostics': {'target_id', 'stage', 'result', 'path'}, 'veyon': {'type'},
            'coverage': {'category', 'status', 'count', 'reason'}, 'adapters': {'interface'},
            'network_stack': {'protocol', 'counters'}, 'system_network': {'type'},
            'connections': {'protocol', 'state', 'application', 'count'},
            'network_events': {'unit', 'event', 'count', 'since', 'until'}}
MAX_RECORDS = {'firewall': 6000, 'coverage': 2000, 'network_policy': 1500, 'dns': 512,
               'diagnostics': 200, 'proxy': 100, 'veyon': 100, 'adapters': 1024, 'network_stack': 64,
               'system_network': 200, 'connections': 256, 'network_events': 256}
SOURCES = {'nftables', 'iptables', 'ip6tables', 'firewalld', 'ufw', 'netfilter-legacy', 'ebtables',
           'tc', 'xdp', 'ip rule IPv4', 'ip rule IPv6', 'ip link', 'resolv.conf', 'resolvectl',
           'proxy environment', 'GNOME proxy', 'Chromium policies', 'Chrome policies', 'Firefox policies',
           'Edge policies', 'Veyon components', 'Veyon CLI', 'Veyon systemd', 'Network diagnostic',
           'Administrative report', 'Veyon lab', 'Veyon documentation', 'sysfs adapters', 'proc net dev',
           'ethtool capabilities', 'ethtool features',
           'proc snmp', 'proc netstat', 'proc snmp6', 'proc route stats', 'OS release', 'network components',
           'network systemd', 'virtualization detection', 'own sockets', 'network journal', 'user session'}

def record(source, at, fields, limit='runtime', confidence='confirmed'):
    return {'source': source, 'time': at, 'confidence': confidence, 'limitations': limit, **fields}

def valid_fields(category, values):
    fields = SHAPES[category]
    if not isinstance(values, dict) or not REQUIRED[category] <= values.keys() <= fields.keys():
        return False
    return all(fields[name](value) for name, value in values.items())
