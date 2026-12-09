"""Bounded standard-library read-only collection and export privacy."""
from collections import Counter
from functools import lru_cache
import hashlib
import hmac
import ipaddress
import os
from pathlib import Path
import re
import select
import subprocess
import time

from ghost import collect
from ghost_archive import utc
from infrastructure import clean, observation
from intelligence import field
from local_sources import APPLICATIONS, deepen
from network_sources import PolicySources

MAX_SOURCE = 6 * 1024 * 1024
IFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,40}\Z')
MAC = re.compile(r'(?<![\da-f:])(?:[\da-f]{2}:){5}[\da-f]{2}(?![\da-f:])', re.I)
ADDRESS = re.compile(r'(?<![\w:])(?:[0-9a-f]{0,4}:){2,}(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,3})?(?!\w)'
                     r'|(?<![\w:])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,3})?(?!\w)'
                     r'|(?<![\w:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,}(?:/[0-9]{1,3})?(?![\w:])', re.I)
KINDS = {'route': 'route', 'address': 'address', 'segment': 'segment', 'interface': 'interface',
         'neighbor': 'neighbor', 'advertisement': 'advertisement', 'dns': 'dns', 'dhcp': 'dhcp',
         'service': 'service', 'vendor': 'vendor'}
ADMIN_TOPICS = ('dhcp', 'router', 'switch', 'lldp', 'inventory')
COUNTERS = ('rx_bytes', 'tx_bytes', 'rx_packets', 'tx_packets', 'rx_errors', 'tx_errors', 'rx_dropped',
            'tx_dropped', 'rx_crc_errors', 'rx_frame_errors', 'collisions', 'multicast', 'tx_carrier_errors')
SCOPED_NAME = re.compile(r'(if:)([A-Za-z0-9_.-]+)(.*)\Z')


class BoundedSources:
    def __init__(self, progress=None):
        self.progress = progress or (lambda _name: None)
        self.commands = {}

    def run(self, args):
        tool = ' '.join(args)
        self.progress(tool)
        end = time.monotonic() + 4
        try:
            env = {**os.environ, 'LC_ALL': 'C'}
            if Path(args[0]).name == 'veyon-cli':
                env['QT_QPA_PLATFORM'] = 'offscreen'
                env['VEYON_LOG_LEVEL'] = '0'
            with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=env) as process:
                try:
                    output = bytearray()
                    errors = bytearray()
                    streams = {process.stdout, process.stderr}
                    while streams and time.monotonic() < end:
                        wait = max(0, end - time.monotonic())
                        readable, _, _ = select.select(streams, [], [], wait)
                        if not readable:
                            break
                        for stream in readable:
                            data = os.read(stream.fileno(), 65536)
                            if not data:
                                streams.remove(stream)
                            elif stream is process.stderr:
                                errors.extend(data[:max(0, 8192 - len(errors))])
                            else:
                                output.extend(data)
                                if len(output) > MAX_SOURCE:
                                    return self.failure(tool, 'error', 'Ответ источника превышает 6 МиБ.')
                    if not streams:
                        code = process.wait(timeout=max(.01, end - time.monotonic()))
                        if code:
                            error = errors.lower()
                            if any(tag in error for tag in (b'permission denied', b'operation not permitted',
                                                           b'you must be root', b'access denied', b'not authorized')):
                                return self.failure(tool, 'unavailable', 'Недостаточно прав для чтения источника.')
                            return self.failure(tool, 'unavailable', f'Утилита завершилась с кодом {code}.')
                        self.commands[tool] = ('available' if output.strip() else 'empty', '')
                        return output.decode('utf-8', 'replace'), ''
                    return self.failure(tool, 'error', 'Источник не ответил за четыре секунды.')
                finally:
                    if process.poll() is None:
                        process.kill()
                    process.wait()
        except FileNotFoundError:
            return self.failure(tool, 'unavailable', 'Утилита не установлена.')
        except (OSError, ValueError):
            return self.failure(tool, 'unavailable', 'Источник не удалось открыть или прочитать.')
        except subprocess.TimeoutExpired:
            return self.failure(tool, 'error', 'Источник не завершил чтение.')

    def failure(self, name, status, message):
        self.commands[name] = status, message
        return None, message

    def read(self, path):
        try:
            with open(path, 'rb') as file:
                data = file.read(MAX_SOURCE + 1)
        except OSError:
            return None
        if len(data) > MAX_SOURCE:
            self.commands[str(path)] = ('error', 'Ответ источника превышает 6 МиБ.')
            return None
        return data.decode('utf-8', 'replace')


def interface_stats(at, reader, base='/sys/class/net'):
    for path in sorted(Path(base).glob('*')):
        if not IFACE.fullmatch(path.name):
            continue
        attributes = {}
        for key in ('mtu', 'speed', 'carrier', 'ifindex'):
            value = (reader(path / key) or '').strip()
            if value.isascii() and value.isdecimal() and len(value) <= 20:
                attributes['speed_mbps' if key == 'speed' else key] = int(value)
        state = (reader(path / 'operstate') or '').strip()
        if IFACE.fullmatch(state):
            attributes['state'] = state
        for key in COUNTERS:
            value = (reader(path / 'statistics' / key) or '').strip()
            if value.isascii() and value.isdecimal() and len(value) <= 20:
                attributes[key] = int(value)
        if attributes:
            yield observation('interface_statistics', 'sysfs network interface', at, 'if:' + path.name, attributes)


def source_states(snapshot, commands):
    at = snapshot['time']
    counts = Counter((row['kind'], row['source']) for row in snapshot['facts']
                     if row['confidence'] != 'unknown' and row['entity'] not in ('Neighbor table', 'Local sockets'))
    out = {}

    def append(source, category, status, count=0, reason=''):
        out[category, source] = {'source': source, 'category': category, 'status': status,
                                 'count': count, 'time': at, 'reason': reason}

    for category, source in snapshot['sources']:
        count = counts[category, source]
        append(source, category, 'available' if count else 'empty', count)
    for row in snapshot['facts']:
        source, category = row['source'], row['kind']
        if (category, source) in out or row['confidence'] != 'unknown':
            continue
        status, reason = commands.get(source, ('unavailable', 'Нет читаемых сведений из этого источника.'))
        lowered = row['detail'].lower()
        if status == 'available' and 'invalid json' in lowered:
            status, reason = 'error', 'Утилита вернула некорректный JSON.'
        elif status == 'available' and ('no ' in lowered or 'не найден' in lowered):
            status, reason = 'empty', 'Источник прочитан, подходящих записей нет.'
        append(source, category, status, reason=reason)
    typed_counts = Counter(row['kind'] for row in snapshot['deep_observations'] if row['kind'] != 'source_status')
    section_kinds = {'socket_attribution': ('service_group',), 'bridge_fdb': ('linux_fdb',),
                     'local_lldp': ('linux_lldp',), 'local_dhcp': ('dhcp',), 'link_types': ('link_metadata',)}
    for row in snapshot['deep_observations']:
        if row['kind'] == 'source_status':
            category, source = row['topic'], row['source']
            count = sum(typed_counts[key] for key in section_kinds.get(category, ()))
            status = row['status']
            reason = ''
            if status != 'available':
                status, reason = commands.get(source, ('unavailable', 'Источник недоступен.'))
                if status == 'available':
                    status, reason = 'error', 'Утилита вернула неподдерживаемые данные.'
            elif not count:
                status, reason = 'empty', 'Источник прочитан, подходящих записей нет.'
            append(source, category, status, count if status == 'available' else 0, reason)
    nics = typed_counts['interface_statistics']
    append('sysfs network interface', 'interface_statistics', 'available' if nics else 'unavailable', nics)
    return list(sorted(out.values(), key=lambda row: (row['category'], row['source'])))


def gather(progress=None, sources_factory=BoundedSources):
    sources = sources_factory(progress)
    snapshot = collect(sources.run, sources.read)
    snapshot = deepen(snapshot, sources.run, sources.read, complete=True)
    snapshot['deep_observations'].extend(interface_stats(snapshot['time'], sources.read))
    snapshot['source_status'] = source_states(snapshot, sources.commands)
    snapshot['sections'] = PolicySources(sources, snapshot['time']).collect()
    return snapshot


class Privacy:
    def __init__(self, key=None, remove_processes=False):
        self.key = key
        self.remove_processes = remove_processes
        self.mask_id = self.token('identity', 'ghost-mask-v1', 24) if self.key else ''
        self.address = lru_cache(maxsize=16384)(self.address)

    def token(self, domain, value, length=16):
        return hmac.digest(self.key, (domain + '\0' + value).encode(), 'sha256').hex()[:length]

    def iface(self, name):
        if not name or not self.key or name == 'lo':
            return name
        return 'if-' + self.token('interface', name, 12)

    def address(self, token):
        if not self.key:
            return token
        try:
            interface = ipaddress.ip_interface(token)
        except ValueError:
            return token
        address = interface.ip
        if address.is_loopback or address.is_multicast or address.is_unspecified:
            return token
        size, value = address.max_prefixlen, int(address)
        # Shared input prefixes keep shared output prefixes. Leave the leading class bits so
        # important address classes stay distinguishable. This is pseudonymization, not encryption.
        leading = 8 if size == 32 else 16
        mapped = value >> (size - leading)
        for bit in range(leading, size):
            prefix = value >> (size - bit)
            material = bytes((size, bit)) + prefix.to_bytes(size // 8, 'big')
            random = hmac.digest(self.key, b'ip\0' + material, 'sha256')[0] & 1
            mapped = (mapped << 1) | (((value >> (size - bit - 1)) & 1) ^ random)
        if '/' in token:
            bits = interface.network.prefixlen
            if address == interface.network.network_address:
                mapped &= ((1 << bits) - 1) << (size - bits)
            return f'{type(address)(mapped)}/{bits}'
        return str(type(address)(mapped))

    def text(self, value):
        value = clean(value, 512)
        if not self.key:
            return value
        macs = []
        def substitute(match):
            raw = match[0].lower()
            if raw == '00:00:00:00:00:00':
                return raw
            token = self.token('mac', raw, 10)
            macs.append('02:' + ':'.join(token[i:i + 2] for i in range(0, 10, 2)))
            return '[[mac' + str(len(macs) - 1) + ']]'
        value = ADDRESS.sub(lambda match: self.address(match[0]), MAC.sub(substitute, value))
        for index, mac in enumerate(macs):
            value = value.replace(f'[[mac{index}]]', mac)
        return value

    def record(self, row, administrative=False, peer=False):
        out = {}
        for key, value in row.items():
            if key == 'id' or key in ('name', 'peer_name', 'vendor'):
                continue
            if key == 'peer' and isinstance(value, dict):
                out[key] = self.record(value, administrative, peer=True)
            elif key == 'binds':
                out[key] = [self.record(bind, administrative, peer=True) for bind in value]
            elif key == 'scope' and self.key and (interface := SCOPED_NAME.fullmatch(value)):
                out[key] = interface[1] + self.iface(interface[2]) + interface[3]
            elif key == 'scope' and self.key and value not in ('self', 'linux-unscoped', 'local-dnsmasq'):
                out[key] = 'scope-' + self.token('scope', value, 12)
            elif key in ('parent', 'master', 'interface') and isinstance(value, str):
                out[key] = self.iface(value)
            elif key == 'address' and self.key and isinstance(value, str) and '%' in value:
                address, _, interface = value.partition('%')
                out[key] = self.text(address) + '%' + self.iface(interface)
            elif key == 'process':
                out[key] = '' if self.remove_processes or (self.key and value not in APPLICATIONS) else clean(value, 48)
            elif key == 'confirmed_owner' and (self.remove_processes or (self.key and row.get('process') not in APPLICATIONS)):
                out[key] = False
            elif administrative and self.key and key == 'asset' and value:
                out[key] = 'asset-' + self.token('asset', value)
            elif administrative and self.key and key == 'source':
                out[key] = 'Отчёт · ' + self.token('report', value, 12)
            elif self.key and key in ('port', 'peer_port') and isinstance(value, str) and value:
                out[key] = 'port-' + self.token('port', value, 12)
            elif key == 'source':
                out[key] = self.source(value)
            elif key == 'detail' and row.get('kind') == 'source_status':
                out[key] = 'Источник прочитан.' if row.get('status') == 'available' else 'Источник недоступен или вернул ошибку.'
            elif isinstance(value, str):
                out[key] = self.text(value)
            else:
                out[key] = value
        if peer:
            return out
        if row['kind'] == 'service_group' and not out.get('confirmed_owner'):
            out.update(basis='Имя процесса недоступно или удалено при экспорте.',
                       detail='Имя процесса недоступно или удалено при экспорте.')
        if row['kind'] == 'service_group' and self.remove_processes:
            out.update(application='', category='unknown', purpose_confidence='unknown')
        return observation(out.pop('kind'), out.pop('source'), out.pop('time'), out.pop('scope'), out)

    def source(self, name):
        if name.startswith('/run/systemd/netif/leases/'):
            return '/run/systemd/netif/leases/' + ('lease-' + self.token('lease-index', name, 8) if self.key else name.rsplit('/', 1)[1])
        return clean(name, 180)

    def facts(self, rows):
        for row in rows:
            kind, entity, detail = row['kind'], row['entity'], row['detail']
            if kind == 'dns' and entity in ('search', 'domain'):
                continue
            if row['source'] == '/etc/hosts':
                continue
            if row['confidence'] == 'unknown':
                # Raw diagnostics can include arbitrary strings from the host.
                detail = 'Источник недоступен или не содержит пригодной записи.'
            elif kind in ('dns', 'dhcp'):
                approved = []
                for value in re.split(r'[\s,;]+', detail):
                    try:
                        ipaddress.ip_interface(value)
                    except ValueError:
                        if kind == 'dhcp' and value.isascii() and value.isdecimal() and len(value) <= 16:
                            approved.append(value)
                    else:
                        approved.append(value)
                detail = ' '.join(approved) or 'Формат значения не экспортируется.'
            elif kind == 'advertisement':
                # Do not export hostnames or service instance labels from announcements.
                service = field(row, 'service')
                port = field(row, 'port')
                if not service:
                    match = re.search(r'(_[a-z0-9-]+\._(?:tcp|udp))', entity, re.I)
                    if not match:
                        continue
                    service, entity = match[1], 'mDNS DNS-SD'
                detail = 'service=' + clean(service, 54)
                if port.isdecimal():
                    detail += ' · port=' + port
            if kind == 'interface':
                entity = self.iface(entity)
            if kind == 'vendor' and self.key:
                continue
            if kind == 'service' and self.key:
                # The typed bindings already retain scopes and mapped addresses.
                continue
            yield {'kind': kind, 'entity': self.text(entity), 'detail': self.text(detail),
                   'source': self.source(row['source']), 'via': self.iface(row['via']),
                   'time': row['time'], 'confidence': row['confidence']}

    def frame(self, snapshot, supplied=(), admin_sources=()):
        source_status = [{**row, 'source': self.source(row['source'])} for row in snapshot['source_status']]
        source_status.extend(admin_sources)
        for category in ADMIN_TOPICS:
            if category not in supplied:
                source_status.append({'source': 'Административные отчёты', 'category': category, 'status': 'not_provided',
                                      'count': 0, 'time': snapshot['time'], 'reason': 'Отчёт не предоставлен.'})
        return {'time': snapshot['time'], 'facts': list(self.facts(snapshot['facts'])),
                'deep_observations': [self.record(row) for row in snapshot['deep_observations']],
                'sources': [[kind, self.source(source)] for kind, source in snapshot['sources']],
                'source_status': source_status,
                'sections': self.sections(snapshot.get('sections', {}))}

    def sections(self, sections):
        if not self.key:
            return sections

        def masked(row):
            cleaned = dict(row)
            for key in ('address', 'translated_address'):
                if key in cleaned:
                    cleaned[key] = self.address(cleaned[key])
            if 'interface' in cleaned:
                cleaned['interface'] = self.iface(cleaned['interface'])
            if 'entries' in cleaned:
                cleaned['entries'] = [self.address(entry) for entry in cleaned['entries']]
            if 'conditions' in cleaned:
                conditions = []
                for condition in cleaned['conditions']:
                    mask = (self.address if condition['field'] in ('source', 'destination')
                            else self.iface if condition['field'] in ('in_interface', 'out_interface') else None)
                    if mask and 'values' in condition:
                        condition = {**condition, 'values': [mask(value) for value in condition['values']]}
                    elif mask:
                        condition = {**condition, 'value': mask(condition['value'])}
                    conditions.append(condition)
                cleaned['conditions'] = conditions
            return cleaned

        return {key: [masked(row) for row in rows] for key, rows in sections.items()}
