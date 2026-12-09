"""Small adapters for local DNS, routing policy and managed proxy settings."""
import ipaddress
import json
import os
from pathlib import Path
import re
from shutil import which
import time

from firewall_sources import collect_firewall, labels, match
from max_sources import collect_max
from policy_records import INTERFACE, MAX_RECORDS, MODES, SECTIONS, ALL_SECTIONS, is_int, is_ip, record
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
    def __init__(self, sources, at, maximal=False):
        self.sources, self.at, self.capture_time = sources, at, at
        self.maximal = maximal
        self.rows = {category: [] for category in (ALL_SECTIONS if maximal else SECTIONS)}

    def status(self, category, source, status, count=0, reason='none', excluded=0, duration_ms=0):
        fields = {'category': category, 'status': status, 'count': count, 'reason': reason,
                  'excluded': excluded, 'duration_ms': duration_ms}
        self.rows['coverage'].append(record(source, self.at, fields, 'coverage',
                                            'unknown' if status in ('unavailable', 'error', 'not_provided') else 'confirmed'))
        return status

    def add(self, category, source, rows, duration_ms=0, excluded=0, reason='none'):
        target = self.rows[category]
        start = len(target)
        discarded = 0
        partial = False
        maximum = 16000 if self.maximal and category == 'firewall' else MAX_RECORDS[category]
        for fields, limit in rows:
            if len(target) >= maximum:
                discarded += 1
            else:
                target.append(record(source, self.at, fields, limit))
                partial |= limit == 'partial'
        count = len(target) - start
        return self.status(category, source, 'error' if discarded else 'available' if count else 'empty', count,
                           'limit' if discarded else reason if reason != 'none' else 'partial' if partial else 'none',
                           excluded + discarded, duration_ms)

    def consume(self, category, source, raw, parse, duration_ms=0, filtered=None):
        try:
            if filtered:
                rows, excluded = parse(raw)
                return self.add(category, source, rows, duration_ms, excluded, filtered if excluded else 'none')
            return self.add(category, source, list(parse(raw)), duration_ms)
        except (ValueError, TypeError, RecursionError, KeyError, AttributeError):
            return self.status(category, source, 'error', reason='invalid', duration_ms=duration_ms)

    def observe(self, category, source, args, parse, accept=None, filtered=None):
        start = time.monotonic()
        raw, reason = self.sources.run(args)
        elapsed = round((time.monotonic() - start) * 1000)
        if raw is None:
            if accept is not None and reason == 'Утилита завершилась с кодом 1.':
                # systemd-detect-virt documents exit 1 for a native system.
                return self.consume(category, source, accept, parse, elapsed, filtered)
            status = self.sources.commands.get(' '.join(args), ('unavailable', ''))[0]
            returned = reason or ''
            cause = ('missing' if 'не установлена' in returned else 'permission' if 'Недостаточно прав' in returned
                     else 'timeout' if 'секунд' in returned else 'limit' if 'МиБ' in returned else 'failed')
            return self.status(category, source, status, reason=cause, duration_ms=elapsed)
        return self.consume(category, source, raw, parse, elapsed, filtered)

    def observe_filtered(self, category, source, args, parse, reason):
        return self.observe(category, source, args, parse, filtered=reason)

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

    def collect(self, session=None, journal_since=None, own_uid=None):
        collect_firewall(self)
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
        if session is not None:
            self.at = session['time']
            self.add('proxy', 'user session', [(row, 'configuration') for row in session['proxy']])
            desktop = session['desktop_status']
            self.status('proxy', 'GNOME proxy', desktop, sum(row['type'] == 'desktop' for row in session['proxy']),
                        'none' if desktop == 'available' else 'no_session')
            self.at = self.capture_time
        else:
            self.add('proxy', 'proxy environment', environment_proxy(os.environ))
        if session is not None:
            pass
        elif self.maximal and os.geteuid() == 0:
            self.status('proxy', 'GNOME proxy', 'not_provided', reason='no_session')
        elif os.environ.get('DBUS_SESSION_BUS_ADDRESS'):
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
        if self.maximal:
            collect_max(self, journal_since, own_uid)
        self.status('diagnostics', 'Network diagnostic', 'not_provided', reason='not_configured')
        return self.rows
