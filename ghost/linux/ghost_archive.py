"""Portable, bounded GHOST capture archive. ZIP entries are never extracted."""
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import struct
import tempfile
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile

from address_labels import numeric_address
from local_sources import OWNER_LABELS, binding_key
from infrastructure import observation
from policy_records import ALL_SECTIONS, CONFIDENCE, LIMITS, MAX_RECORDS, SECTIONS, SOURCES, valid_fields

FORMAT = 'ghost.capture'
VERSION = 2
INDEXED_VERSION = 3
MAX_ARCHIVE = 96 * 1024 * 1024
MAX_SNAPSHOT = 8 * 1024 * 1024
MAX_INDEXED_SNAPSHOT = 16 * 1024 * 1024
MAX_MANIFEST = 512 * 1024
MAX_INDEX = 512 * 1024
MAX_LINE = 128 * 1024
MAX_EVENT_LINE = 1024 * 1024
MAX_FRAMES = 256
MAX_ADMIN = 100_000
MAX_ROWS = 100_000
ADMIN = 'administrative.jsonl'
EVENTS = 'changes.jsonl'
MANIFEST = 'manifest.json'
INDEX = 'index.json'
META = ('network', 'origin', 'privacy', 'mask_id')
STATES = {'available', 'empty', 'unavailable', 'error', 'not_provided'}
FACT_KINDS = {'interface', 'address', 'segment', 'route', 'neighbor', 'vendor', 'advertisement',
              'dns', 'dhcp', 'service'}
OBS_KINDS = {'service_group', 'source_status', 'linux_fdb', 'linux_lldp', 'dhcp', 'tunnel',
             'link_metadata', 'interface_statistics'}
ADMIN_KINDS = {'dhcp', 'router', 'router_empty', 'switch', 'lldp', 'inventory', 'ap', 'source_status', 'policy_report'}
IDENT = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,59}\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
EVIDENCE_ID = re.compile(r'E-[0-9a-f]{16}\Z')
SECTION_MEMBER = re.compile(r'snapshots/[0-9]{3}/(?:' + '|'.join(ALL_SECTIONS) + r')\.json\Z')
MAX_MEMBERS = MAX_FRAMES * (1 + len(ALL_SECTIONS)) + 4
MAX_DIRECTORY = MAX_MEMBERS * 128
EXTRA_METADATA = {'record_category', 'read_status'}


def section_categories(version):
    return ALL_SECTIONS if version == INDEXED_VERSION else SECTIONS if version == VERSION else ()


def utc():
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def timestamp(value):
    if not isinstance(value, str) or not 19 <= len(value) <= 35:
        raise ValueError('Некорректное время наблюдения.')
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.utcoffset() is None:
        raise ValueError('Время должно содержать часовой пояс.')
    return parsed


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Повторяющийся ключ JSON.')
        result[key] = value
    return result


def decode(raw):
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object, parse_constant=invalid_constant)
    except (UnicodeError, RecursionError, json.JSONDecodeError) as exc:
        raise ValueError('Повреждённый или слишком вложенный JSON в архиве.') from exc


def invalid_constant(_):
    raise ValueError('Недопустимое число JSON.')


def hex_value(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def identity(meta):
    if (not isinstance(meta, dict) or set(meta) != set(META)
            or not all(hex_value(meta[k], IDENT) for k in ('network', 'origin'))
            or meta['privacy'] not in ('local', 'masked')
            or (meta['privacy'] == 'masked' and not hex_value(meta['mask_id'], re.compile(r'[0-9a-f]{24}\Z')))
            or (meta['privacy'] == 'local' and meta['mask_id'] != '')):
        raise ValueError('Некорректное описание сети, точки сбора или обезличивания.')
    return tuple(meta[k] for k in META)


def string(value, maximum=512):
    return isinstance(value, str) and len(value) <= maximum and not any(
        ord(ch) < 32 or ord(ch) == 127 for ch in value)


def bounded_fields(row, depth=0):
    # Archive evidence is data only. Custody and hashes do not make imported values trustworthy.
    if depth > 14:
        return False
    if isinstance(row, dict):
        return len(row) <= 64 and all(string(key, 60) and bounded_fields(value, depth + 1)
                                      for key, value in row.items())
    if isinstance(row, list):
        return len(row) <= MAX_ROWS and all(bounded_fields(value, depth + 1) for value in row)
    return string(row) or type(row) in (bool, int) or row is None


def verify_observation(row, allowed):
    if (not isinstance(row, dict) or not {'id', 'kind', 'source', 'time', 'scope'} <= row.keys()
            or not isinstance(row['kind'], str) or row['kind'] not in allowed or not hex_value(row['id'], EVIDENCE_ID)
            or not all(string(row[key], 180) for key in ('source', 'scope'))
            or not bounded_fields(row)):
        raise ValueError('Некорректная запись источника.')
    timestamp(row['time'])
    for key in ('ip', 'mac', 'state', 'asset', 'name', 'role', 'topic', 'port', 'peer_port', 'expires_at'):
        value = row.get(key)
        if key in row and not (string(value, 180) or (key == 'port' and type(value) is int)):
            raise ValueError('Некорректный тип поля наблюдения.')
    if row.get('expires_at'):
        timestamp(row['expires_at'])
    if 'peer' in row and (not isinstance(row['peer'], dict) or not all(
            string(row['peer'].get(key, ''), 180) for key in ('ip', 'mac', 'role', 'asset', 'name'))):
        raise ValueError('Некорректные данные соседа.')
    for data in (row, row.get('peer', {})):
        if data.get('ip'):
            try:
                ipaddress.ip_address(numeric_address(data['ip']))
            except ValueError as exc:
                raise ValueError('Некорректный IP в наблюдении.') from exc
        if data.get('mac') and not re.fullmatch(r'(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}', data['mac']):
            raise ValueError('Некорректный MAC в наблюдении.')
    check = hashlib.sha256(encode({key: value for key, value in row.items() if key != 'id'})).hexdigest()[:16]
    if row['id'] != 'E-' + check:
        raise ValueError('Идентификатор наблюдения не соответствует его содержимому.')
    if row['kind'] == 'service_group':
        binds = row.get('binds')
        if not isinstance(binds, list) or not all(isinstance(bind, dict) and
                bind.get('protocol') in ('tcp', 'udp') and bind.get('reach') in ('loopback', 'wildcard', 'interface') and
                type(bind.get('port')) is int and 1 <= bind['port'] <= 65535 and string(bind.get('address'), 100)
                for bind in binds):
            raise ValueError('Некорректная привязка сокета.')
        if not all(key in row for key in ('process', 'application', 'category', 'confirmed_owner',
                                           'purpose_confidence', 'listens_nonloopback', 'basis')):
            raise ValueError('Некорректная атрибуция сокета.')
        if (not all(string(row[key], 240) for key in ('process', 'application', 'category', 'purpose_confidence', 'basis'))
                or not all(type(row[key]) is bool for key in ('confirmed_owner', 'listens_nonloopback'))):
            raise ValueError('Некорректные поля процесса или назначения.')
        if 'owner_state' in row:
            owner = row['owner_state']
            if not isinstance(owner, str) or owner not in OWNER_LABELS or (
                    (owner == 'observed') != row['confirmed_owner'] or bool(row['process']) != row['confirmed_owner']):
                raise ValueError('Некорректное состояние атрибуции процесса.')
    if row['kind'] == 'source_status' and (not isinstance(row.get('status'), str) or row['status'] not in STATES):
        raise ValueError('Неизвестный статус наблюдения.')
    if row['kind'] == 'policy_report':
        category = row.get('record_category')
        if (category not in ('firewall', 'network_policy', 'diagnostics', 'veyon')
                or not valid_fields(category, row.get('value')) or row.get('provenance') != 'administrator'):
            raise ValueError('Некорректная запись отчёта о политике.')


def verify_frame(frame):
    if not isinstance(frame, dict) or set(frame) != {'time', 'facts', 'deep_observations', 'sources', 'source_status'}:
        raise ValueError('Неизвестная структура снимка.')
    timestamp(frame['time'])
    for key in ('facts', 'deep_observations', 'sources', 'source_status'):
        if not isinstance(frame[key], list) or len(frame[key]) > MAX_ROWS:
            raise ValueError('Размер снимка выше предела.')
    for row in frame['facts']:
        required = {'kind', 'entity', 'source', 'detail', 'via', 'time', 'confidence'}
        if (not isinstance(row, dict) or not required <= row.keys() <= required | EXTRA_METADATA | {'limitations'}
                or not all(string(value) for value in row.values()) or row['kind'] not in FACT_KINDS
                or row['confidence'] not in ('confirmed', 'inferred', 'unknown')):
            raise ValueError('Некорректное сетевое наблюдение.')
        timestamp(row['time'])
    for row in frame['deep_observations']:
        verify_observation(row, OBS_KINDS)
    stats_rows = [row for row in frame['deep_observations'] if 'socket_counts' in row]
    if stats_rows:
        if (len(stats_rows) != 1 or stats_rows[0]['kind'] != 'source_status'
                or stats_rows[0].get('topic') != 'socket_attribution'):
            raise ValueError('Некорректный источник счётчика привязок.')
        counts = stats_rows[0]['socket_counts']
        keys = {'source_rows', 'excluded_invalid', 'excluded_limit', 'duplicates', 'excluded_rows',
                'exported_bindings', 'group_bindings'}
        if not isinstance(counts, dict) or counts.keys() != keys or any(
                type(value) is not int or value < 0 for value in counts.values()):
            raise ValueError('Некорректные счётчики привязок.')
        binds = [binding for row in frame['deep_observations'] if row['kind'] == 'service_group'
                 for binding in row['binds']]
        if (counts['source_rows'] != counts['exported_bindings'] + counts['excluded_rows']
                or counts['excluded_rows'] != counts['excluded_invalid'] + counts['excluded_limit'] + counts['duplicates']
                or counts['exported_bindings'] != len({binding_key(binding) for binding in binds})
                or counts['group_bindings'] != len(binds)):
            raise ValueError('Счётчики привязок не соответствуют наблюдениям.')
    for row in frame['sources']:
        if not isinstance(row, list) or len(row) != 2 or not all(string(value, 180) for value in row):
            raise ValueError('Некорректный список источников.')
    for row in frame['source_status']:
        required = {'source', 'category', 'status', 'count', 'time', 'reason'}
        if (not isinstance(row, dict) or not required <= row.keys() <= required | {'excluded', 'duration_ms'}
                or not isinstance(row['status'], str) or row['status'] not in STATES
                or type(row['count']) is not int or row['count'] < 0
                or not all(string(row[k]) for k in ('source', 'category', 'reason'))):
            raise ValueError('Некорректный статус источника.')
        if any(type(row[key]) is not int or row[key] < 0 for key in ('excluded', 'duration_ms') if key in row):
            raise ValueError('Некорректные показатели источника.')
        timestamp(row['time'])


def verify_section(category, rows, indexed=False):
    maximum = 16000 if indexed and category == 'firewall' else MAX_RECORDS[category]
    if not isinstance(rows, list) or len(rows) > maximum:
        raise ValueError('Некорректный объём категории архива.')
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('Некорректная запись категории архива.')
        source, at = row.get('source'), row.get('time')
        confidence, limits = row.get('confidence'), row.get('limitations')
        if (not all(isinstance(value, str) for value in (source, at, confidence, limits))
                or source not in SOURCES or confidence not in CONFIDENCE or limits not in LIMITS
                or not valid_fields(category, {k: v for k, v in row.items()
                                              if k not in {'source', 'time', 'confidence', 'limitations'} | EXTRA_METADATA})):
            raise ValueError('Некорректные поля категории архива.')
        if indexed and (row.get('record_category') != category or row.get('read_status') not in STATES):
            raise ValueError('Некорректные метаданные записи категории.')
        timestamp(at)


def indexed_fact(row):
    unavailable = row['confidence'] == 'unknown'
    return {**row, 'record_category': row['kind'], 'read_status': 'unavailable' if unavailable else 'available',
            'limitations': 'partial' if unavailable else 'runtime'}


def indexed_observation(row, administrator=False):
    attrs = {key: value for key, value in row.items() if key not in ('id', 'kind', 'source', 'time', 'scope')}
    attrs.setdefault('record_category', row.get('topic', row['kind']) if row['kind'] == 'source_status' else row['kind'])
    attrs.setdefault('read_status', row.get('status', 'available') if row['kind'] == 'source_status' else 'available')
    attrs.setdefault('confidence', 'inferred' if administrator else 'confirmed' if attrs['read_status'] == 'available' else 'unknown')
    attrs.setdefault('limitations', 'administrator' if administrator else 'coverage' if row['kind'] == 'source_status' else 'runtime')
    if administrator:
        attrs.setdefault('provenance', 'administrator')
    return observation(row['kind'], row['source'], row['time'], row['scope'], attrs)


def section_name(number, category):
    return f'snapshots/{number:03d}/{category}.json'


def coverage_states(frame):
    states = {}
    for row in (*frame['source_status'], *frame.get('sections', {}).get('coverage', ())):
        states.setdefault(row['category'], set()).add(row['status'])
    return states


def coverage_summary(states):
    missing, partial = {}, {}
    empty = []
    for category, values in sorted(states.items()):
        failures = values - {'available', 'empty'}
        if failures:
            target = partial if values & {'available', 'empty'} else missing
            target[category] = sorted(failures)
        elif values == {'empty'}:
            empty.append(category)
    return {'uncollected_categories': missing, 'partial_categories': partial, 'empty_categories': empty}


def socket_summary(frame):
    rows = frame['deep_observations']
    counts = next((row['socket_counts'] for row in rows if 'socket_counts' in row), {})
    states = Counter()
    for row in rows:
        if 'owner_state' in row and row['kind'] == 'service_group':
            states[row['owner_state']] += len(row['binds'])
    return counts, states


def verify_event(event):
    if (not isinstance(event, dict) or set(event) != {'before', 'after', 'summary'}
            or not isinstance(event['summary'], dict) or not bounded_fields(event['summary'])):
        raise ValueError('Некорректная запись истории.')
    timestamp(event['before'])
    timestamp(event['after'])
    summary = event['summary']
    expected = {'added', 'removed', 'changed', 'added_examples', 'removed_examples', 'changed_examples', 'sources_changed'}
    if not expected <= summary.keys() <= expected | {'source_transitions', 'interface_counters'} or type(summary['sources_changed']) is not bool:
        raise ValueError('Некорректная структура изменений.')
    for kind in ('added', 'removed', 'changed'):
        counts, examples = summary[kind], summary[kind + '_examples']
        if (not isinstance(counts, dict) or not all(string(key, 60) and type(count) is int and count >= 0
                for key, count in counts.items()) or not isinstance(examples, list) or len(examples) > 16
                or not all(string(example, 300) for example in examples)):
            raise ValueError('Показатели изменений не прошли проверку.')
    for row in summary.get('source_transitions', []):
        if (not isinstance(row, dict) or set(row) != {'category', 'source', 'before', 'after'}
                or not all(string(row[key], 180) for key in ('category', 'source'))
                or any(not isinstance(row[key], list) or not all(isinstance(item, str) and item in STATES
                           for item in row[key]) for key in ('before', 'after'))):
            raise ValueError('Некорректное изменение доступности.')
    for row in summary.get('interface_counters', []):
        if (not isinstance(row, dict) or set(row) != {'interface', 'delta', 'reset'}
                or not string(row['interface'], 60) or not isinstance(row['delta'], dict)
                or not all(string(key, 64) and type(value) is int and value > 0 for key, value in row['delta'].items())
                or not isinstance(row['reset'], list) or not all(string(key, 64) for key in row['reset'])):
            raise ValueError('Некорректное изменение счётчиков интерфейса.')


@contextmanager
def bounded_zip(path):
    """Reject giant central directories before zipfile allocates entry objects."""
    with open(path, 'rb') as file:
        size = os.fstat(file.fileno()).st_size
        if not 22 <= size <= MAX_ARCHIVE:
            raise ValueError('Размер архива вне допустимого диапазона.')
        offset = max(0, size - 65557)
        file.seek(offset)
        tail = file.read()
        pos = tail.rfind(b'PK\x05\x06')
        if pos < 0 or len(tail) < pos + 22:
            raise ValueError('В ZIP отсутствует центральный каталог.')
        _, disk, directory_disk, disk_count, count, length, start, comment = struct.unpack_from('<4s4H2LH', tail, pos)
        if (disk or directory_disk or disk_count != count or not 3 <= count <= MAX_MEMBERS
                or length > MAX_DIRECTORY or start + length != offset + pos or pos + 22 + comment != len(tail)):
            raise ValueError('Недопустимый центральный каталог ZIP.')
        with ZipFile(file) as archive:
            yield archive


def zip_members(archive):
    infos = archive.infolist()
    if not 3 <= len(infos) <= MAX_MEMBERS:
        raise ValueError('Некорректное число файлов ZIP.')
    result = {}
    size = 0
    for row in infos:
        if (row.filename in result or (row.filename not in (MANIFEST, ADMIN, EVENTS, INDEX)
                and not re.fullmatch(r'snapshots/[0-9]{3}\.json', row.filename)
                and not SECTION_MEMBER.fullmatch(row.filename))
                or row.is_dir() or stat.S_ISLNK(row.external_attr >> 16)
                or row.flag_bits & 1 or row.compress_type not in (ZIP_STORED, ZIP_DEFLATED)):
            raise ValueError('Недопустимое имя, тип или повторяющийся файл ZIP.')
        size += row.file_size
        if size > MAX_ARCHIVE or row.file_size > max(262144, row.compress_size * 200):
            raise ValueError('Превышен размер ZIP либо коэффициент распаковки.')
        result[row.filename] = row
    if not {MANIFEST, ADMIN, EVENTS} <= result.keys() or result[MANIFEST].file_size > MAX_MANIFEST:
        raise ValueError('В ZIP отсутствует manifest либо он слишком большой.')
    if INDEX in result and result[INDEX].file_size > MAX_INDEX:
        raise ValueError('Индекс превышает допустимый размер.')
    return result


def descriptor(frame, number, name, sha):
    return {'number': number, 'member': name, 'sha256': sha, 'time': frame['time'],
            'records': len(frame['facts']) + len(frame['deep_observations']),
            'sources': len(frame['source_status'])}


class CaptureWriter:
    def __init__(self, path, meta, mode, limits, indexed=False, owner=None):
        identity(meta)
        self.path, self.meta = Path(path), meta
        self.mode, self.limits = mode, limits
        self.version = INDEXED_VERSION if indexed else VERSION
        self.owner = owner
        self.frames, self.members = [], {}
        self.index_frames = []
        self.total, self.admin_count, self.event_count = 0, 0, 0
        self.pending_events = 0

    @contextmanager
    def open(self):
        # Pin both directories. The exported inode is already private and owned by the recipient when linked.
        parent = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with tempfile.TemporaryDirectory(prefix='.ghost-capture-', dir=f'/proc/self/fd/{parent}') as folder:
                staging = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    self.write_archive(staging)
                    yield self
                    self.finish_archive(parent, staging)
                finally:
                    if hasattr(self, 'zip'):
                        self.zip.close()
                    if hasattr(self, 'file'):
                        self.file.close()
                    os.close(staging)
        finally:
            os.close(parent)

    def write_archive(self, staging):
        fd = os.open('capture', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=staging)
        self.file = os.fdopen(fd, 'wb')
        self.zip = ZipFile(self.file, 'w', compression=ZIP_STORED)

    def finish_archive(self, parent, staging):
        if not self.frames:
            raise ValueError('В архиве отсутствуют снимки.')
        if self.version == INDEXED_VERSION:
            data = {'schema': 'ghost.index/1', 'snapshots': self.index_frames,
                    'administrative': {'member': ADMIN, 'records': self.admin_count, 'encoding': 'jsonl'},
                    'events': {'member': EVENTS, 'records': self.event_count, 'encoding': 'jsonl'}}
            body = encode(data)
            if len(body) > MAX_INDEX:
                raise ValueError('Индекс превышает допустимый размер.')
            self.write_member(INDEX, body)
        value = {'format': FORMAT, 'version': self.version, 'created': utc(), 'identity': self.meta,
                 'mode': self.mode, 'frames': self.frames, 'members': self.members,
                 'administrative_records': self.admin_count, 'events': self.event_count, 'limits': self.limits}
        body = encode(value)
        if len(body) > MAX_MANIFEST:
            raise ValueError('Manifest превышает допустимый размер.')
        self.zip.writestr(MANIFEST, body)
        self.zip.close()
        self.file.flush()
        fd = self.file.fileno()
        if os.fstat(fd).st_size > MAX_ARCHIVE:
            raise ValueError('Архив превышает допустимый размер.')
        if self.owner:
            os.fchown(fd, *self.owner)
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        os.link('capture', self.path.name, src_dir_fd=staging, dst_dir_fd=parent, follow_symlinks=False)

    def write_member(self, name, content):
        self.zip.writestr(name, content)
        self.members[name] = {'sha256': hashlib.sha256(content).hexdigest(), 'bytes': len(content)}

    def can_add(self, size):
        return self.total + size + self.pending_events < MAX_ARCHIVE - MAX_MANIFEST - MAX_INDEX - MAX_DIRECTORY

    def reserve_events(self, existing, pending):
        if len(pending) > MAX_EVENT_LINE:
            raise ValueError('Одна запись истории превышает 1 МиБ.')
        self.pending_events = existing + len(pending)

    def snapshot(self, frame):
        categories = section_categories(self.version)
        indexed = self.version == INDEXED_VERSION
        sections = frame.get('sections', {})
        if not isinstance(sections, dict) or not sections.keys() <= set(categories):
            raise ValueError('Неизвестная категория снимка.')
        frame = {key: value for key, value in frame.items() if key != 'sections'}
        if indexed:
            frame.update(facts=[indexed_fact(row) for row in frame['facts']],
                         deep_observations=[indexed_observation(row) for row in frame['deep_observations']])
        verify_frame(frame)
        body = encode(frame)
        number = len(self.frames)
        name = f'snapshots/{number:03d}.json'
        members = {name: body}
        counts = {}
        for category in categories:
            rows = sections.get(category, [])
            if indexed:
                rows = [{**row, 'record_category': category,
                         'read_status': row['status'] if category == 'coverage' else 'available'} for row in rows]
            verify_section(category, rows, indexed)
            counts[category] = len(rows)
            members[section_name(number, category)] = encode(rows)
        size = sum(map(len, members.values()))
        if size > (MAX_INDEXED_SNAPSHOT if indexed else MAX_SNAPSHOT):
            raise ValueError('Один снимок превысил предел формата. Данные не обрезаны.')
        if len(self.frames) >= MAX_FRAMES or not self.can_add(size):
            raise ValueError('Достигнут предел размера или числа снимков в одном архиве.')
        if number and timestamp(frame['time']) < timestamp(self.frames[-1]['time']):
            raise ValueError('Снимки должны идти по времени.')
        for member, content in members.items():
            self.write_member(member, content)
        if indexed:
            self.index_frames.append({'number': number, 'time': frame['time'], 'base': name,
                                      'facts': len(frame['facts']), 'deep_observations': len(frame['deep_observations']),
                                      'source_status': len(frame['source_status']),
                                      'categories': {category: {'member': section_name(number, category), 'records': count}
                                                     for category, count in counts.items()}})
        self.frames.append(descriptor(frame, number, name, self.members[name]['sha256']))
        self.total += size

    def lines(self, name, values, validator, maximum):
        size, count = 0, 0
        digest = hashlib.sha256()
        with self.zip.open(name, 'w') as stream:
            for value in values:
                validator(value)
                line = encode(value) + b'\n'
                limit = MAX_EVENT_LINE if name == EVENTS else MAX_LINE
                if count >= maximum or len(line) > limit or not self.can_add(size + len(line)):
                    raise ValueError('Объём записей превышает предел формата. Архив не обрезан.')
                stream.write(line)
                digest.update(line)
                size += len(line)
                count += 1
        self.total += size
        self.members[name] = {'sha256': digest.hexdigest(), 'bytes': size}
        return count

    def administrative(self, rows):
        if self.version == INDEXED_VERSION:
            rows = (indexed_observation(row, administrator=True) for row in rows)
        self.admin_count = self.lines(ADMIN, rows, lambda row: verify_observation(row, ADMIN_KINDS), MAX_ADMIN)

    def changes(self, rows):
        self.pending_events = 0
        self.event_count = self.lines(EVENTS, rows, verify_event, MAX_FRAMES - 1)


class Capture:
    def __init__(self, path):
        self.path = Path(path)
        if self.path.stat().st_size > MAX_ARCHIVE:
            raise ValueError('Архив больше 96 МиБ.')
        try:
            with bounded_zip(path) as archive:
                files = zip_members(archive)
                value = decode(archive.read(MANIFEST))
                self.check_manifest(value, files)
                self.index = self.read_index(archive, value) if value['version'] == INDEXED_VERSION else None
        except (BadZipFile, NotImplementedError, OverflowError) as exc:
            raise ValueError('Повреждённый или неподдерживаемый ZIP.') from exc
        self.manifest = value

    @staticmethod
    def check_manifest(value, files):
        required = {'format', 'version', 'created', 'identity', 'mode', 'frames', 'members',
                    'administrative_records', 'events', 'limits'}
        if (not isinstance(value, dict) or set(value) != required or value['format'] != FORMAT
                or type(value['version']) is not int or value['version'] not in (1, VERSION, INDEXED_VERSION)):
            raise ValueError('Неизвестная версия формата .ghost.')
        identity(value['identity'])
        timestamp(value['created'])
        if (value['mode'] not in ('snapshot', 'watch', 'merge') or not isinstance(value['limits'], list)
                or len(value['limits']) > 80 or not all(string(item) for item in value['limits'])
                or type(value['administrative_records']) is not int or not 0 <= value['administrative_records'] <= MAX_ADMIN
                or type(value['events']) is not int or not 0 <= value['events'] < MAX_FRAMES
                or not isinstance(value['members'], dict) or set(value['members']) != set(files) - {MANIFEST}):
            raise ValueError('Некорректный manifest.')
        for name, metadata in value['members'].items():
            if (not isinstance(metadata, dict) or set(metadata) != {'sha256', 'bytes'}
                    or not hex_value(metadata['sha256'], DIGEST) or type(metadata['bytes']) is not int
                    or metadata['bytes'] != files[name].file_size):
                raise ValueError('Размер или сумма элемента ZIP не совпали с manifest.')
        frames = value['frames']
        indexed = value['version'] == INDEXED_VERSION
        categories = section_categories(value['version'])
        if (not isinstance(frames, list) or not 1 <= len(frames) <= MAX_FRAMES
                or len(frames) * (1 + len(categories)) != len(files) - (4 if indexed else 3)
                or (INDEX in files) != indexed):
            raise ValueError('Некорректный список снимков.')
        if value['events'] != len(frames) - 1:
            raise ValueError('История изменений не соответствует числу снимков.')
        last = None
        for index, frame in enumerate(frames):
            name = f'snapshots/{index:03d}.json'
            section_files = [section_name(index, category) for category in categories]
            if any(member not in files for member in section_files):
                raise ValueError('В ZIP отсутствует категория снимка.')
            if (not isinstance(frame, dict) or set(frame) != {'number', 'member', 'sha256', 'time', 'records', 'sources'}
                    or type(frame['number']) is not int or frame['number'] != index or frame['member'] != name
                    or name not in files or files[name].file_size + sum(files[s].file_size for s in section_files)
                    > (MAX_INDEXED_SNAPSHOT if indexed else MAX_SNAPSHOT)
                    or frame['sha256'] != value['members'][name]['sha256']
                    or any(type(frame[key]) is not int or frame[key] < 0 for key in ('records', 'sources'))):
                raise ValueError('Некорректное описание снимка.')
            at = timestamp(frame['time'])
            if last and at < last:
                raise ValueError('Снимки ZIP не упорядочены по времени.')
            last = at

    @staticmethod
    def read_index(archive, manifest):
        body = archive.read(INDEX)
        if hashlib.sha256(body).hexdigest() != manifest['members'][INDEX]['sha256']:
            raise ValueError('Контрольная сумма индекса не совпала.')
        value = decode(body)
        if (not isinstance(value, dict) or set(value) != {'schema', 'snapshots', 'administrative', 'events'}
                or value['schema'] != 'ghost.index/1' or not isinstance(value['snapshots'], list)
                or len(value['snapshots']) != len(manifest['frames'])
                or value['administrative'] != {'member': ADMIN, 'records': manifest['administrative_records'],
                                                'encoding': 'jsonl'}
                or value['events'] != {'member': EVENTS, 'records': manifest['events'], 'encoding': 'jsonl'}):
            raise ValueError('Некорректный индекс архива.')
        for expected, item in zip(manifest['frames'], value['snapshots']):
            if (not isinstance(item, dict) or set(item) != {'number', 'time', 'base', 'facts', 'deep_observations',
                                                            'source_status', 'categories'}
                    or type(item['number']) is not int or item['number'] != expected['number']
                    or item['time'] != expected['time'] or item['base'] != expected['member']
                    or not isinstance(item['categories'], dict) or set(item['categories']) != set(ALL_SECTIONS)
                    or any(type(item[key]) is not int or item[key] < 0
                           for key in ('facts', 'deep_observations', 'source_status'))):
                raise ValueError('Некорректный снимок в индексе.')
            for category, entry in item['categories'].items():
                if (not isinstance(entry, dict) or set(entry) != {'member', 'records'}
                        or entry['member'] != section_name(item['number'], category)
                        or type(entry['records']) is not int or entry['records'] < 0):
                    raise ValueError('Некорректная категория в индексе.')
        return value

    def frame(self, number):
        frames = self.manifest['frames']
        if type(number) is not int or not 0 <= number < len(frames):
            raise ValueError('Такого снимка нет в исследовании.')
        entry = frames[number]
        def read(archive, member):
            meta = self.manifest['members'][member]
            with archive.open(member) as stream:
                body = stream.read(meta['bytes'] + 1)
            if len(body) != meta['bytes'] or hashlib.sha256(body).hexdigest() != meta['sha256']:
                raise ValueError('Контрольная сумма снимка не совпала.')
            return decode(body)

        sections = {}
        try:
            with bounded_zip(self.path) as archive:
                frame = read(archive, entry['member'])
                for category in section_categories(self.manifest['version']):
                    rows = read(archive, section_name(number, category))
                    verify_section(category, rows, self.index is not None)
                    sections[category] = rows
        except (BadZipFile, RuntimeError, EOFError) as exc:
            raise ValueError('Снимок в ZIP повреждён.') from exc
        verify_frame(frame)
        if descriptor(frame, number, entry['member'], entry['sha256']) != entry:
            raise ValueError('Сведения снимка не совпали с manifest.')
        if self.index:
            expected = self.index['snapshots'][number]
            if (any(len(frame[key]) != expected[key] for key in ('facts', 'deep_observations', 'source_status'))
                    or any(len(rows) != expected['categories'][category]['records'] for category, rows in sections.items())):
                raise ValueError('Счётчики снимка не совпали с индексом.')
        frame['sections'] = sections
        return frame

    def rows(self, name):
        if name not in (ADMIN, EVENTS):
            raise ValueError('Неизвестный поток архива.')
        expected = self.manifest['administrative_records' if name == ADMIN else 'events']
        meta = self.manifest['members'][name]
        digest = hashlib.sha256()
        count = size = 0
        limit = MAX_EVENT_LINE if name == EVENTS else MAX_LINE
        try:
            with bounded_zip(self.path) as archive, archive.open(name) as stream:
                while (line := stream.readline(limit + 1)):
                    if len(line) > limit or not line.endswith(b'\n') or count >= expected:
                        raise ValueError('Размер строки или число записей не совпали с manifest.')
                    count += 1
                    size += len(line)
                    if size > meta['bytes']:
                        raise ValueError('Размер записей превысил объявленный в manifest.')
                    digest.update(line)
                    value = decode(line)
                    if name == ADMIN:
                        verify_observation(value, ADMIN_KINDS)
                    else:
                        verify_event(value)
                    yield value
        except (BadZipFile, RuntimeError, EOFError) as exc:
            raise ValueError('Поток в ZIP повреждён.') from exc
        if count != expected or size != meta['bytes'] or digest.hexdigest() != meta['sha256']:
            raise ValueError('Контрольная сумма или число строк не совпали.')

    def validate(self):
        for frame in self.manifest['frames']:
            self.frame(frame['number'])
        for _ in self.rows(ADMIN):
            pass
        for index, event in enumerate(self.rows(EVENTS)):
            frames = self.manifest['frames']
            if event['before'] != frames[index]['time'] or event['after'] != frames[index + 1]['time']:
                raise ValueError('Время события не соответствует истории снимков.')
        return self


def changes(before, after):
    """Compare local state without including clocks in identity or treating failed sources as disappearance."""
    def provenance(frame):
        sources = {}
        for row in (*frame['source_status'], *frame.get('sections', {}).get('coverage', ())):
            sources.setdefault((row['category'], row['source']), set()).add(row['status'])
        return sources

    left, right = provenance(before), provenance(after)
    ready = lambda data: {key for key, statuses in data.items() if statuses <= {'available', 'empty'}}
    common = ready(left) & ready(right)

    def index(frame):
        rows = {}
        for row in frame['facts']:
            if (row['kind'], row['source']) in common and row['confidence'] != 'unknown':
                rows.setdefault((row['kind'], row['source'], row['via'], row['entity']), set()).add(row['detail'])
        for row in frame['deep_observations']:
            if row['kind'] in ('source_status', 'service_group'):
                continue
            category = {'linux_fdb': 'bridge_fdb', 'linux_lldp': 'local_lldp', 'tunnel': 'link_types',
                        'link_metadata': 'link_types', 'interface_statistics': 'interface_statistics',
                        'dhcp': 'local_dhcp'}.get(row['kind'], row['kind'])
            if (category, row['source']) not in common:
                continue
            key = row['kind'], row['source'], row['scope'], row.get('topic', row.get('port', row.get('ip', '')))
            rows.setdefault(key, set()).add(encode({k: v for k, v in row.items()
                                                   if k not in {'id', 'time', 'confidence', 'limitations'} | EXTRA_METADATA}))
        for row in frame['deep_observations']:
            if row['kind'] != 'service_group' or not (
                    ('service', row['source']) in common or ('socket_attribution', row['source']) in common):
                continue
            for bind in row['binds']:
                key = 'service_group', row['source'], row['scope'], f"{bind['protocol']}:{bind['address']}:{bind['port']}"
                rows.setdefault(key, set()).add((row['process'], row.get('owner_state', '')))
        for category in ('dns', 'network_policy', 'proxy', 'system_network', 'adapters'):
            for row in frame.get('sections', {}).get(category, ()):
                if (category, row['source']) not in common:
                    continue
                scope = row.get('interface', row.get('unit', row.get('component', '')))
                entity = row.get('type', row.get('protocol', ''))
                key = category, row['source'], scope, entity
                values = {k: v for k, v in row.items()
                          if k not in {'time', 'source', 'confidence', 'limitations', 'counters'} | EXTRA_METADATA}
                rows.setdefault(key, set()).add(encode(values))
        return rows

    first, second = index(before), index(after)
    summary = {}
    for category, keys in [('added', second.keys() - first.keys()), ('removed', first.keys() - second.keys()),
                           ('changed', {key for key in first.keys() & second.keys() if first[key] != second[key]})]:
        summary[category] = dict(Counter(key[0] for key in keys))
        summary[category + '_examples'] = [' · '.join(map(str, key))[:300] for key in sorted(keys)[:16]]
    summary['sources_changed'] = left != right
    summary['source_transitions'] = [
        {'category': key[0], 'source': key[1],
         'before': sorted(left.get(key, ())), 'after': sorted(right.get(key, ()))}
        for key in sorted(left.keys() | right.keys()) if left.get(key) != right.get(key)]
    earlier = interface_counters(before)
    later = interface_counters(after)
    summary['interface_counters'] = []
    for iface in sorted(earlier.keys() & later.keys()):
        previous, current = earlier[iface], later[iface]
        delta, reset = {}, []
        for key in sorted(previous.keys() & current.keys()):
            change = current[key] - previous[key]
            if change > 0:
                delta[key] = change
            elif change < 0:
                reset.append(key)
        if delta or reset:
            summary['interface_counters'].append({'interface': iface, 'delta': delta, 'reset': reset})
    return {'before': before['time'], 'after': after['time'], 'summary': summary}


def interface_counters(frame):
    rows = {row['scope'].removeprefix('if:'): {key: value for key, value in row.items()
            if key.startswith(('rx_', 'tx_')) or key in ('multicast', 'collisions')}
            for row in frame['deep_observations'] if row['kind'] == 'interface_statistics'}
    rows.update({row['interface']: row['counters'] for row in frame.get('sections', {}).get('adapters', ())
                 if 'counters' in row})
    return rows


def combine(output, paths, indexed=False, owner=None):
    if not 2 <= len(paths) <= 16:
        raise ValueError('Для объединения нужно от 2 до 16 архивов.')
    captures = [Capture(path).validate() for path in paths]
    meta = captures[0].manifest['identity']
    if any(identity(c.manifest['identity']) != identity(meta) for c in captures[1:]):
        raise ValueError('Архивы относятся к разным исследованиям, точкам сбора или режимам обезличивания.')
    inputs = {}
    for capture in captures:
        for frame in capture.manifest['frames']:
            members = capture.manifest['members']
            extensions = tuple(members.get(section_name(frame['number'], section), {}).get('sha256', '')
                               for section in ALL_SECTIONS)
            inputs.setdefault((frame['sha256'], extensions), (capture, frame))
    if len(inputs) > MAX_FRAMES:
        raise ValueError('В объединённом архиве больше 256 снимков.')
    limits = list(dict.fromkeys(limit for capture in captures for limit in capture.manifest['limits']))[:80]
    writer = CaptureWriter(output, meta, 'merge', limits,
                           indexed=indexed or any(c.index for c in captures), owner=owner)
    seen = set()

    def admin():
        for capture in captures:
            for row in capture.rows(ADMIN):
                if row['id'] not in seen:
                    seen.add(row['id'])
                    yield row

    with writer.open(), tempfile.TemporaryFile() as events:
        previous = None
        writer.administrative(admin())
        for capture, record in sorted(inputs.values(), key=lambda item: timestamp(item[1]['time'])):
            frame = capture.frame(record['number'])
            event = encode(changes(previous, frame)) + b'\n' if previous is not None else b''
            writer.reserve_events(events.tell(), event)
            writer.snapshot(frame)
            events.write(event)
            previous = frame
        events.seek(0)
        writer.changes(decode(line) for line in events)
    return writer
