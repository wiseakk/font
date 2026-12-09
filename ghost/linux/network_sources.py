"""Small adapters for local DNS, routing policy and managed proxy settings."""
import ipaddress
import json
import os
from pathlib import Path
import re
from shutil import which

from firewall_sources import collect_firewall, labels, match
from policy_records import INTERFACE, MAX_RECORDS, MODES, SECTIONS, is_int, is_ip, record
from veyon_sources import collect_veyon

PROXY_KEYS = {'http': ('http_proxy', 'HTTP_PROXY'), 'https': ('https_proxy', 'HTTPS_PROXY'),
              'ftp': ('ftp_proxy', 'FTP_PROXY'), 'all': ('all_proxy', 'ALL_PROXY')}
PAC_KEYS = ('PROXY_PAC_URL', 'AUTOCONFIG_URL', 'AUTO_PROXY_URL', 'auto_proxy_url')
MANAGED = {
    'Chromium policies': ('chromium', ('/etc/chromium/policies/managed', '/etc/chromium-browser/policies/managed')),
    'Chrome policies': ('chrome', ('/etc/opt/chrome/policies/managed',)),
    'Edge policies': ('edge', ('/etc/opt/edge/policies/managed',)),
    'Firefox policies': ('firefox', ('/etc/firefox/policies/policies.json',
                                      '/usr/lib/firefox/distribution/policies.json',
                                      '/usr/lib64/firefox/distribution/policies.json',
                                      '/opt/firefox/distribution/policies.json')),
}
VIRTUAL_TYPES = {'bridge', 'vlan', 'tun', 'tap', 'wireguard', 'veth', 'dummy', 'vxlan', 'gre', 'gretap',
                 'sit', 'ipip', 'macvlan', 'ipvlan', 'vrf'}


def resolvers(raw):
    for line in raw.splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) == 2 and fields[0] == 'nameserver':
            yield from dns_addresses(fields[1:])


def dns_addresses(tokens, interface='', resolved=False):
    for token in tokens:
        address, _, scope = token.partition('%')
        if not is_ip(address) or '/' in address:
            continue
        address = ipaddress.ip_address(address)
        loopback = address.is_loopback
        fields = {'type': 'resolver' if loopback else 'server', 'address': str(address), 'loopback': loopback,
                  'family': 'ip' if address.version == 4 else 'ip6',
                  'implementation': ('systemd-resolved' if resolved
                                     else 'local' if loopback else 'configured')}
        if INTERFACE.fullmatch(interface or scope):
            fields['interface'] = interface or scope
        yield fields, 'configuration'


def resolved_dns(raw):
    for line in raw.splitlines():
        prefix, separator, values = line.partition(': ')
        if not separator:
            continue
        link = re.fullmatch(r'Link [0-9]+ \(([A-Za-z0-9_.:@-]+)\)', prefix)
        if link or prefix == 'Global':
            yield from dns_addresses(values.split(), link[1] if link else '', resolved=True)


def json_rows(raw):
    items = json.loads(raw)
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise ValueError('Ожидался массив объектов.')
    return items


def routing(raw, family):
    label = labels()
    directions = {'src': 'source', 'dst': 'destination', 'iif': 'in_interface', 'oif': 'out_interface',
                  'ipproto': 'protocol', 'sport': 'source_port', 'dport': 'destination_port'}
    for item in json_rows(raw):
        row = {'type': 'routing_rule', 'family': family, 'conditions': [],
               'action': item.get('action') or ('lookup' if 'table' in item else 'unknown')}
        if row['action'] not in ('lookup', 'blackhole', 'unreachable', 'prohibit', 'goto'):
            row['action'] = 'unknown'
        if is_int(item.get('priority')):
            row['priority'] = item['priority']
        if 'table' in item:
            table = item['table']
            row['table'] = table if is_int(table) or table in ('main', 'local', 'default') else label(table, 'table')
        if 'fwmark' in item:
            row['mark_set'] = True
        complete = set(item) <= {'priority', 'table', 'action', 'protocol', *directions} and row['action'] != 'unknown'
        for key, field in directions.items():
            value = item.get(key)
            if value in (None, 'all'):
                continue
            if (part := match(field, value)):
                row['conditions'].append(part)
            else:
                complete = False
        yield row, 'runtime' if complete else 'partial'


def links(raw):
    for item in json_rows(raw):
        interface = item.get('ifname')
        if not isinstance(interface, str) or not INTERFACE.fullmatch(interface):
            continue
        info = item.get('linkinfo')
        kind = info.get('info_kind') if isinstance(info, dict) else item.get('link_type')
        yield {'type': 'interface', 'interface': interface, 'virtual': kind in VIRTUAL_TYPES | {'loopback'},
               'interface_type': kind if kind in VIRTUAL_TYPES | {'loopback', 'ether'} else 'unknown'}, 'runtime'


def environment_proxy(env):
    for protocol, keys in PROXY_KEYS.items():
        if any(env.get(key) for key in keys):
            yield {'type': 'environment', 'mode': 'manual', 'protocol': protocol, 'proxy_present': True}, 'configuration'
    yield {'type': 'environment', 'pac_present': any(env.get(key) for key in PAC_KEYS),
           'configured_bypass': bool(env.get('no_proxy') or env.get('NO_PROXY'))}, 'configuration'


def browser_policy(raw, browser):
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError('Ожидался объект политики.')
    if browser == 'firefox':
        policy = value.get('policies', {})
        if not isinstance(policy, dict):
            raise ValueError('Ожидался объект политики Firefox.')
        proxy = policy.get('Proxy')
        proxy = proxy if isinstance(proxy, dict) else {}
        mode = proxy.get('Mode')
        fields = {'pac_present': bool(proxy.get('AutoConfigURL')),
                  'proxy_present': any(proxy.get(name) for name in ('HTTPProxy', 'SSLProxy', 'SOCKSProxy')),
                  'dns_override': 'DNSOverHTTPS' in policy, 'url_policy': 'WebsiteFilter' in policy}
    else:
        proxy = value.get('ProxySettings', {})
        proxy = proxy if isinstance(proxy, dict) else {}
        mode = proxy.get('ProxyMode', value.get('ProxyMode'))
        fields = {'pac_present': bool(proxy.get('ProxyPacUrl') or value.get('ProxyPacUrl')),
                  'proxy_present': bool(proxy.get('ProxyServer') or value.get('ProxyServer')),
                  'dns_override': 'DnsOverHttpsMode' in value or 'DnsOverHttpsTemplates' in value,
                  'url_policy': 'URLBlocklist' in value or 'URLAllowlist' in value}
    return {'type': 'browser', 'browser': browser, 'mandatory': True,
            'mode': {'autoDetect': 'auto_detect', 'autoConfig': 'pac_script'}.get(mode, mode)
            if isinstance(mode, str) and mode in MODES | {'autoDetect', 'autoConfig'} else 'unknown', **fields}


class PolicySources:
    def __init__(self, sources, at):
        self.sources, self.at = sources, at
        self.rows = {category: [] for category in SECTIONS}

    def status(self, category, source, status, count=0, reason='none'):
        fields = {'category': category, 'status': status, 'count': count, 'reason': reason}
        self.rows['coverage'].append(record(source, self.at, fields, 'coverage',
                                            'unknown' if status in ('unavailable', 'error', 'not_provided') else 'confirmed'))

    def add(self, category, source, rows):
        target = self.rows[category]
        start = len(target)
        limited = False
        for fields, limit in rows:
            if len(target) >= MAX_RECORDS[category]:
                limited = True
                break
            target.append(record(source, self.at, fields, limit))
        count = len(target) - start
        self.status(category, source, 'error' if limited else 'available' if count else 'empty', count,
                    'limit' if limited else 'none')

    def consume(self, category, source, raw, parse):
        try:
            self.add(category, source, list(parse(raw)))
        except (ValueError, TypeError, RecursionError, KeyError, AttributeError):
            self.status(category, source, 'error', reason='invalid')

    def observe(self, category, source, args, parse):
        raw, reason = self.sources.run(args)
        if raw is None:
            status = self.sources.commands.get(' '.join(args), ('unavailable', ''))[0]
            cause = ('missing' if 'не установлена' in reason else 'permission' if 'Недостаточно прав' in reason
                     else 'timeout' if 'секунд' in reason
                     else 'limit' if 'МиБ' in reason else 'failed')
            self.status(category, source, status, reason=cause)
        else:
            self.consume(category, source, raw, parse)

    def browser(self, source, browser, locations):
        files = []
        for value in locations:
            path = Path(value)
            if path.suffix == '.json':
                if path.is_file():
                    files.append(path)
            else:
                files.extend(sorted(path.glob('*.json'))[:32])
        parsed = []
        invalid = False
        for path in files:
            try:
                # Read only globally managed, root-owned regular files. Never follow a policy-file symlink.
                if path.is_symlink() or path.stat().st_uid != 0:
                    raise ValueError('Недоверенный файл политики.')
                raw = self.sources.read(path)
                if raw is None:
                    raise ValueError('Файл политики недоступен.')
                parsed.append((browser_policy(raw, browser), 'configuration'))
            except (OSError, ValueError, RecursionError):
                invalid = True
        if invalid:
            self.status('network_policy', source, 'error', reason='invalid')
        self.add('network_policy', source, parsed)

    def collect(self):
        collect_firewall(self.observe)
        if which('ebtables'):
            self.add('firewall', 'ebtables', [({'mechanism': 'ebtables', 'type': 'engine'}, 'partial')])
        names = self.sources.read('/proc/net/ip_tables_names')
        if names is not None:
            self.add('firewall', 'netfilter-legacy', [({'mechanism': 'netfilter-legacy', 'type': 'engine',
                      'enabled': True}, 'partial')] if names.strip() else [])
        for flag, family in (('-4', 'ip'), ('-6', 'ip6')):
            source = 'ip rule IPv4' if flag == '-4' else 'ip rule IPv6'
            self.observe('network_policy', source, ['ip', flag, '-j', 'rule', 'show'],
                         lambda raw, family=family: routing(raw, family))
        self.observe('network_policy', 'ip link', ['ip', '-j', '-details', 'link', 'show'], links)
        raw, _ = self.sources.run(['ip', '-j', 'link', 'show'])
        if raw:
            self.consume('firewall', 'xdp', raw, lambda text: [
                ({'mechanism': 'xdp', 'type': 'engine', 'enabled': True,
                  'conditions': [part]}, 'partial') for iface in json_rows(text)
                if isinstance(iface.get('xdp'), dict) and (part := match('in_interface', iface.get('ifname')))])
        raw = self.sources.read('/etc/resolv.conf')
        if raw is None:
            self.status('dns', 'resolv.conf', 'unavailable', reason='failed')
        else:
            self.consume('dns', 'resolv.conf', raw, resolvers)
        self.observe('dns', 'resolvectl', ['resolvectl', '--no-ask-password', 'dns'], resolved_dns)
        self.add('proxy', 'proxy environment', environment_proxy(os.environ))
        if os.environ.get('DBUS_SESSION_BUS_ADDRESS'):
            self.observe('proxy', 'GNOME proxy', ['gsettings', 'get', 'org.gnome.system.proxy', 'mode'],
                         lambda value: [({'type': 'desktop', 'mode': value.strip().strip("'")}, 'configuration')]
                         if value.strip().strip("'") in MODES else [])
            self.observe('proxy', 'GNOME proxy', ['gsettings', 'get', 'org.gnome.system.proxy', 'autoconfig-url'],
                         lambda value: [({'type': 'desktop', 'pac_present': value.strip() not in ("''", '@s \'\'')},
                                         'configuration')])
        else:
            self.status('proxy', 'GNOME proxy', 'unavailable', reason='not_configured')
        for source, (browser, locations) in MANAGED.items():
            self.browser(source, browser, locations)
        collect_veyon(self)
        self.status('diagnostics', 'Network diagnostic', 'not_provided', reason='not_configured')
        return self.rows
