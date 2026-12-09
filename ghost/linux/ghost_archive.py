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

from policy_records import CONFIDENCE, LIMITS, MAX_RECORDS, SECTIONS, SOURCES, valid_fields

FORMAT = 'ghost.capture'
VERSION = 2
MAX_ARCHIVE = 96 * 1024 * 1024
MAX_SNAPSHOT = 8 * 1024 * 1024
MAX_MANIFEST = 512 * 1024
MAX_LINE = 128 * 1024
MAX_FRAMES = 256
MAX_ADMIN = 100_000
MAX_ROWS = 100_000
ADMIN = 'administrative.jsonl'
EVENTS = 'changes.jsonl'
MANIFEST = 'manifest.json'
META = ('network', 'origin', 'privacy', 'mask_id')
STATES = {'available', 'empty', 'unavailable', 'error', 'not_provided'}
FACT_KINDS = {'interface', 'address', 'segment', 'route', 'neighbor', 'vendor', 'advertisement',
              'dns', 'dhcp', 'service'}
OBS_KINDS = {'service_group', 'source_status', 'linux_fdb', 'linux_lldp', 'dhcp', 'tunnel',
             'link_metadata', 'interface_statistics'}
ADMIN_KINDS = {'dhcp', 'router', 'router_empty', 'switch', 'lldp', 'inventory', 'source_status'}
IDENT = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,59}\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
EVIDENCE_ID = re.compile(r'E-[0-9a-f]{16}\Z')
SECTION_MEMBER = re.compile(r'snapshots/[0-9]{3}/(?:' + '|'.join(SECTIONS) + r')\.json\Z')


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
    if depth > 5:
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
                ipaddress.ip_address(data['ip'])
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
    if row['kind'] == 'source_status' and (not isinstance(row.get('status'), str) or row['status'] not in STATES):
        raise ValueError('Неизвестный статус наблюдения.')


def verify_frame(frame):
    if not isinstance(frame, dict) or set(frame) != {'time', 'facts', 'deep_observations', 'sources', 'source_status'}:
        raise ValueError('Неизвестная структура снимка.')
    timestamp(frame['time'])
    for key in ('facts', 'deep_observations', 'sources', 'source_status'):
        if not isinstance(frame[key], list) or len(frame[key]) > MAX_ROWS:
            raise ValueError('Размер снимка выше предела.')
    for row in frame['facts']:
        if (not isinstance(row, dict) or set(row) != {'kind', 'entity', 'source', 'detail', 'via', 'time', 'confidence'}
                or not all(string(value) for value in row.values()) or row['kind'] not in FACT_KINDS
                or row['confidence'] not in ('confirmed', 'inferred', 'unknown')):
            raise ValueError('Некорректное сетевое наблюдение.')
        timestamp(row['time'])
    for row in frame['deep_observations']:
        verify_observation(row, OBS_KINDS)
    for row in frame['sources']:
        if not isinstance(row, list) or len(row) != 2 or not all(string(value, 180) for value in row):
            raise ValueError('Некорректный список источников.')
    for row in frame['source_status']:
        if (not isinstance(row, dict) or set(row) != {'source', 'category', 'status', 'count', 'time', 'reason'}
                or not isinstance(row['status'], str) or row['status'] not in STATES
                or type(row['count']) is not int or row['count'] < 0
                or not all(string(row[k]) for k in ('source', 'category', 'reason'))):
            raise ValueError('Некорректный статус источника.')
        timestamp(row['time'])


def verify_section(category, rows):
    if not isinstance(rows, list) or len(rows) > MAX_RECORDS[category]:
        raise ValueError('Некорректный объём категории архива.')
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('Некорректная запись категории архива.')
        source, at = row.get('source'), row.get('time')
        confidence, limits = row.get('confidence'), row.get('limitations')
        if (not all(isinstance(value, str) for value in (source, at, confidence, limits))
                or source not in SOURCES or confidence not in CONFIDENCE or limits not in LIMITS
                or not valid_fields(category, {k: v for k, v in row.items()
                                              if k not in ('source', 'time', 'confidence', 'limitations')})):
            raise ValueError('Некорректные поля категории архива.')
        timestamp(at)


def section_name(number, category):
    return f'snapshots/{number:03d}/{category}.json'


def verify_event(event):
    if (not isinstance(event, dict) or set(event) != {'before', 'after', 'summary'}
            or not isinstance(event['summary'], dict) or not bounded_fields(event['summary'])):
        raise ValueError('Некорректная запись истории.')
    timestamp(event['before'])
    timestamp(event['after'])
    summary = event['summary']
    expected = {'added', 'removed', 'changed', 'added_examples', 'removed_examples', 'changed_examples', 'sources_changed'}
    if set(summary) != expected or type(summary['sources_changed']) is not bool:
        raise ValueError('Некорректная структура изменений.')
    for kind in ('added', 'removed', 'changed'):
        counts, examples = summary[kind], summary[kind + '_examples']
        if (not isinstance(counts, dict) or not all(string(key, 60) and type(count) is int and count >= 0
                for key, count in counts.items()) or not isinstance(examples, list) or len(examples) > 16
                or not all(string(example, 300) for example in examples)):
            raise ValueError('Показатели изменений не прошли проверку.')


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
        if (disk or directory_disk or disk_count != count or not 3 <= count <= MAX_FRAMES + 3
                or length > 128 * 1024 or start + length != offset + pos or pos + 22 + comment != len(tail)):
            raise ValueError('Недопустимый центральный каталог ZIP.')
        with ZipFile(file) as archive:
            yield archive


def zip_members(archive):
    infos = archive.infolist()
    if not 3 <= len(infos) <= MAX_FRAMES * (1 + len(SECTIONS)) + 3:
        raise ValueError('Некорректное число файлов ZIP.')
    result = {}
    size = 0
    for row in infos:
        if (row.filename in result or (row.filename not in (MANIFEST, ADMIN, EVENTS)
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
    return result


def descriptor(frame, number, name, sha):
    return {'number': number, 'member': name, 'sha256': sha, 'time': frame['time'],
            'records': len(frame['facts']) + len(frame['deep_observations']),
            'sources': len(frame['source_status'])}


class CaptureWriter:
    def __init__(self, path, meta, mode, limits):
        identity(meta)
        self.path, self.meta = Path(path), meta
        self.mode, self.limits = mode, limits
        self.frames, self.members = [], {}
        self.total, self.admin_count, self.event_count = 0, 0, 0

    @contextmanager
    def open(self):
        # Create data privately and publish via an atomic, no-overwrite link on the same filesystem.
        with tempfile.TemporaryDirectory(prefix='.ghost-capture-', dir=self.path.parent) as folder:
            stage = Path(folder) / 'capture'
            with stage.open('xb') as file:
                os.fchmod(file.fileno(), 0o600)
                with ZipFile(file, 'w', compression=ZIP_STORED) as archive:
                    self.zip = archive
                    yield self
                    if not self.frames:
                        raise ValueError('В архиве отсутствуют снимки.')
                    value = {'format': FORMAT, 'version': VERSION, 'created': utc(), 'identity': self.meta,
                             'mode': self.mode, 'frames': self.frames, 'members': self.members,
                             'administrative_records': self.admin_count, 'events': self.event_count,
                             'limits': self.limits}
                    body = encode(value)
                    if len(body) > MAX_MANIFEST:
                        raise ValueError('Manifest превышает допустимый размер.')
                    archive.writestr(MANIFEST, body)
            if stage.stat().st_size > MAX_ARCHIVE:
                raise ValueError('Архив превышает допустимый размер.')
            os.link(stage, self.path)

    def can_add(self, size):
        return self.total + size < MAX_ARCHIVE - MAX_MANIFEST - 65536

    def snapshot(self, frame):
        sections = frame.get('sections', {})
        if not isinstance(sections, dict) or not sections.keys() <= set(SECTIONS):
            raise ValueError('Неизвестная категория снимка.')
        frame = {key: value for key, value in frame.items() if key != 'sections'}
        verify_frame(frame)
        body = encode(frame)
        number = len(self.frames)
        name = f'snapshots/{number:03d}.json'
        members = {name: body}
        for category in SECTIONS:
            rows = sections.get(category, [])
            verify_section(category, rows)
            members[section_name(number, category)] = encode(rows)
        size = sum(map(len, members.values()))
        if size > MAX_SNAPSHOT:
            raise ValueError('Один снимок превысил 8 МиБ. Данные не обрезаны.')
        if len(self.frames) >= MAX_FRAMES or not self.can_add(size):
            raise ValueError('Достигнут предел размера или числа снимков в одном архиве.')
        if number and timestamp(frame['time']) < timestamp(self.frames[-1]['time']):
            raise ValueError('Снимки должны идти по времени.')
        for member, content in members.items():
            self.zip.writestr(member, content)
            self.members[member] = {'sha256': hashlib.sha256(content).hexdigest(), 'bytes': len(content)}
        self.frames.append(descriptor(frame, number, name, self.members[name]['sha256']))
        self.total += size

    def lines(self, name, values, validator, maximum):
        size, count = 0, 0
        digest = hashlib.sha256()
        with self.zip.open(name, 'w') as stream:
            for value in values:
                validator(value)
                line = encode(value) + b'\n'
                if count >= maximum or len(line) > MAX_LINE or not self.can_add(size + len(line)):
                    raise ValueError('Объём записей превышает предел формата. Архив не обрезан.')
                stream.write(line)
                digest.update(line)
                size += len(line)
                count += 1
        self.total += size
        self.members[name] = {'sha256': digest.hexdigest(), 'bytes': size}
        return count

    def administrative(self, rows):
        self.admin_count = self.lines(ADMIN, rows, lambda row: verify_observation(row, ADMIN_KINDS), MAX_ADMIN)

    def changes(self, rows):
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
        except (BadZipFile, NotImplementedError, OverflowError) as exc:
            raise ValueError('Повреждённый или неподдерживаемый ZIP.') from exc
        self.manifest = value

    @staticmethod
    def check_manifest(value, files):
        required = {'format', 'version', 'created', 'identity', 'mode', 'frames', 'members',
                    'administrative_records', 'events', 'limits'}
        if (not isinstance(value, dict) or set(value) != required or value['format'] != FORMAT
                or type(value['version']) is not int or value['version'] not in (1, VERSION)):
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
        categories = SECTIONS if value['version'] == VERSION else ()
        if (not isinstance(frames, list) or not 1 <= len(frames) <= MAX_FRAMES
                or len(frames) * (1 + len(categories)) != len(files) - 3):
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
                    or name not in files or files[name].file_size + sum(files[s].file_size for s in section_files) > MAX_SNAPSHOT
                    or frame['sha256'] != value['members'][name]['sha256']
                    or any(type(frame[key]) is not int or frame[key] < 0 for key in ('records', 'sources'))):
                raise ValueError('Некорректное описание снимка.')
            at = timestamp(frame['time'])
            if last and at < last:
                raise ValueError('Снимки ZIP не упорядочены по времени.')
            last = at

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
                if self.manifest['version'] == VERSION:
                    for category in SECTIONS:
                        rows = read(archive, section_name(number, category))
                        verify_section(category, rows)
                        sections[category] = rows
        except (BadZipFile, RuntimeError, EOFError) as exc:
            raise ValueError('Снимок в ZIP повреждён.') from exc
        verify_frame(frame)
        if descriptor(frame, number, entry['member'], entry['sha256']) != entry:
            raise ValueError('Сведения снимка не совпали с manifest.')
        frame['sections'] = sections
        return frame

    def rows(self, name):
        if name not in (ADMIN, EVENTS):
            raise ValueError('Неизвестный поток архива.')
        expected = self.manifest['administrative_records' if name == ADMIN else 'events']
        meta = self.manifest['members'][name]
        digest = hashlib.sha256()
        count = size = 0
        try:
            with bounded_zip(self.path) as archive, archive.open(name) as stream:
                while (line := stream.readline(MAX_LINE + 1)):
                    if len(line) > MAX_LINE or not line.endswith(b'\n') or count >= expected:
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
    ready = lambda frame: {(r['category'], r['source']) for r in frame['source_status']
                           if r['status'] in ('available', 'empty')}
    common = ready(before) & ready(after)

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
            rows.setdefault(key, set()).add(encode({k: v for k, v in row.items() if k not in ('id', 'time')}))
        for row in frame['deep_observations']:
            if row['kind'] != 'service_group' or ('socket_attribution', row['source']) not in common:
                continue
            for bind in row['binds']:
                key = 'service_group', row['source'], row['scope'], f"{bind['protocol']}:{bind['address']}:{bind['port']}"
                rows.setdefault(key, set()).add(row['process'])
        return rows

    first, second = index(before), index(after)
    summary = {}
    for category, keys in [('added', second.keys() - first.keys()), ('removed', first.keys() - second.keys()),
                           ('changed', {key for key in first.keys() & second.keys() if first[key] != second[key]})]:
        summary[category] = dict(Counter(key[0] for key in keys))
        summary[category + '_examples'] = [' · '.join(map(str, key))[:300] for key in sorted(keys)[:16]]
    summary['sources_changed'] = ready(before) != ready(after)
    return {'before': before['time'], 'after': after['time'], 'summary': summary}


def combine(output, paths):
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
                               for section in SECTIONS)
            inputs.setdefault((frame['sha256'], extensions), (capture, frame))
    if len(inputs) > MAX_FRAMES:
        raise ValueError('В объединённом архиве больше 256 снимков.')
    limits = list(dict.fromkeys(limit for capture in captures for limit in capture.manifest['limits']))[:80]
    writer = CaptureWriter(output, meta, 'merge', limits)
    seen = set()

    def admin():
        for capture in captures:
            for row in capture.rows(ADMIN):
                if row['id'] not in seen:
                    seen.add(row['id'])
                    yield row

    with writer.open():
        previous = None
        events = []
        writer.administrative(admin())
        for capture, record in sorted(inputs.values(), key=lambda item: timestamp(item[1]['time'])):
            frame = capture.frame(record['number'])
            writer.snapshot(frame)
            if previous is not None:
                events.append(changes(previous, frame))
            previous = frame
        writer.changes(events)
    return writer
