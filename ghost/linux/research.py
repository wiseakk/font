"""Private archive repository and offline analysis. No live collection belongs here."""
from collections import Counter
from functools import lru_cache
import hashlib
from html import escape
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import threading

from ghost_archive import ADMIN, EVENTS, MAX_ARCHIVE, Capture, combine, coverage_states, coverage_summary, socket_summary, timestamp
from infrastructure import CERTAINTY, ROLES, analyze, clean, compare, observation
from policy_view import attach, describe

KEY = re.compile(r'[a-f0-9]{24}\Z')
MAX_STUDIES = 24


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = path.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise ValueError('Каталог исследований должен принадлежать пользователю и иметь права 0700.')


def valid_id(value):
    if not isinstance(value, str) or not KEY.fullmatch(value):
        raise ValueError('Нет такого исследования.')
    return value


class StudyStore:
    def __init__(self, base):
        self.base, self.path = Path(base), Path(base) / 'studies'
        self.lock = threading.Lock()

    def prepare(self):
        private_directory(self.base)
        private_directory(self.path)

    def capture(self, token):
        token = valid_id(token)
        path = self.path / (token + '.ghost')
        try:
            meta = path.lstat()
        except FileNotFoundError as exc:
            raise ValueError('Нет такого исследования.') from exc
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
            raise ValueError('Архив исследования должен принадлежать пользователю и иметь права 0600.')
        return Capture(path)

    def description(self, token, capture=None):
        capture = capture or self.capture(token)
        manifest = capture.manifest
        title = manifest['identity']['network']
        try:
            with (self.path / (token + '.label')).open(encoding='utf-8') as file:
                title = clean(file.read(300), 90) or title
        except OSError:
            pass
        return {'id': token, 'title': title, 'identity': manifest['identity'], 'frames': manifest['frames'],
                'admin': manifest['administrative_records'], 'events': manifest['events'],
                'created': manifest['created'], 'bytes': capture.path.stat().st_size,
                'limits': manifest['limits']}

    def listing(self):
        if not self.path.exists():
            return []
        rows = []
        for path in sorted(self.path.glob('*.ghost'))[:MAX_STUDIES]:
            try:
                rows.append(self.description(path.stem))
            except (OSError, ValueError):
                continue
        return sorted(rows, key=lambda row: row['created'], reverse=True)

    def ingest(self, stream, length, label):
        if type(length) is not int or not 1 <= length <= MAX_ARCHIVE:
            raise ValueError('Размер .ghost должен быть от 1 байта до 96 МиБ.')
        self.prepare()
        with tempfile.TemporaryDirectory(prefix='.incoming-', dir=self.path) as work:
            stage = Path(work) / 'upload'
            digest = hashlib.sha256()
            remaining = length
            with stage.open('xb') as file:
                os.fchmod(file.fileno(), 0o600)
                while remaining:
                    block = stream.read(min(remaining, 65536))
                    if not block:
                        raise ValueError('Загрузка архива оборвалась.')
                    file.write(block)
                    digest.update(block)
                    remaining -= len(block)
            Capture(stage).validate()
            token = digest.hexdigest()[:24]
            finished = self.path / (token + '.ghost')
            with self.lock:
                if not finished.exists():
                    if sum(1 for _ in self.path.glob('*.ghost')) >= MAX_STUDIES:
                        raise ValueError('В хранилище уже 24 исследования.')
                    os.link(stage, finished)
                    title = clean(Path(label).stem, 90)
                    if title:
                        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                        try:
                            fd = os.open(self.path / (token + '.label'), flags, 0o600)
                        except FileExistsError:
                            pass
                        else:
                            with os.fdopen(fd, 'w', encoding='utf-8') as file:
                                file.write(title)
            return self.description(token)

    def add_path(self, path):
        path = Path(path)
        with path.open('rb') as file:
            return self.ingest(file, os.fstat(file.fileno()).st_size, path.name)

    def merge(self, identities, label):
        if not isinstance(identities, list) or not 2 <= len(identities) <= 16:
            raise ValueError('Выберите от 2 до 16 исследований для объединения.')
        tokens = [valid_id(item) for item in identities]
        if len(tokens) != len(set(tokens)):
            raise ValueError('Исследование выбрано несколько раз.')
        self.prepare()
        with tempfile.TemporaryDirectory(prefix='.merge-', dir=self.path) as work:
            path = Path(work) / 'combined.ghost'
            combine(path, [self.capture(token).path for token in tokens])
            with path.open('rb') as file:
                return self.ingest(file, path.stat().st_size, (clean(label, 90) or 'Объединённое исследование') + '.ghost')

    @lru_cache(maxsize=3)
    def report(self, token, frame):
        capture = self.capture(token)
        snapshot = capture.frame(frame)
        at = timestamp(snapshot['time'])
        admin = [row for row in capture.rows(ADMIN) if timestamp(row['time']) <= at]
        report = analyze({**snapshot, 'portable': True}, admin)
        description = self.description(token, capture)
        report['archive'] = {'id': token, 'frame': frame, 'title': description['title'],
                             'identity': description['identity'], 'admin': len(admin),
                             'limits': description['limits'], 'source_status': snapshot['source_status'],
                             **coverage_summary(coverage_states(snapshot))}
        sockets, owners = socket_summary(snapshot)
        if sockets:
            report['deep']['socket_counts'] = sockets
            report['deep']['process_attribution'] = dict(owners)
        report['deep']['interface_rows'] = [row['id'] for row in report['evidence'].values()
                                            if row['kind'] in ('link_metadata', 'interface_statistics')]
        attach(report, snapshot)
        return report

    def raw(self, token, frame, category='', term='', offset=0, limit=50):
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError('Недопустимый диапазон просмотра.')
        capture = self.capture(token)
        snapshot = capture.frame(frame)
        sections = snapshot['sections']
        if category == 'administrative':
            entries = capture.rows(ADMIN)
        elif category == 'changes':
            entries = capture.rows(EVENTS)
        elif category == 'sources':
            entries = iter(snapshot['source_status'])
        elif category in sections:
            entries = iter(sections[category])
        else:
            entries = (row for group in (snapshot['facts'], snapshot['deep_observations'],
                                         *(sections.values() if not category else ())) for row in group)
        needle = clean(term, 100).casefold()
        rows = []
        count = 0
        for row in entries:
            if category not in ('', 'administrative', 'changes', 'sources', *sections) and row.get('kind') != category:
                continue
            if needle and needle not in json.dumps(row, ensure_ascii=False).casefold():
                continue
            if offset <= count < offset + limit:
                rows.append(row)
            count += 1
        kinds = sorted({row['kind'] for key in ('facts', 'deep_observations') for row in snapshot[key]} | sections.keys())
        return {'rows': rows, 'total': count, 'offset': offset, 'limit': limit, 'categories': kinds}

    def compare(self, token, initial, current):
        previous, now = self.report(token, initial), self.report(token, current)
        result = compare(now, previous)
        names = {node['id']: node['label'] for node in previous['devices'] + now['devices']}
        result['names'] = {key: names[key] for key in result['only_current'] + result['only_previous'] + result['changed']}
        return result

    def series(self, token, frame):
        report = self.report(token, frame)
        archive = self.capture(token)
        frames = archive.manifest['frames']
        types = Counter()
        for event in archive.rows(EVENTS):
            for kind in ('added', 'removed', 'changed'):
                for category, count in event['summary'].get(kind, {}).items():
                    types[category] += count
        data = {'frames': len(frames), 'first': frames[0]['time'], 'last': frames[-1]['time'],
                'changes': dict(types.most_common(12))}
        item = observation('archive_timeline', 'История архива .ghost', report['time'], 'archive',
                           {'detail': f"Снимков: {data['frames']}. От {data['first']} до {data['last']}. "
                                      'История относится к изменениям локальных источников.'})
        return {**report, 'series': {**data, 'evidence': [item['id']]}, 'evidence': {**report['evidence'], item['id']: item}}


def export_report(report, media):
    if media not in ('html', 'md'):
        raise ValueError('Формат отчёта должен быть HTML или Markdown.')
    archive = report['archive']
    deep = report['deep']
    sources = deep['sources']
    steps = [(section['title'], [section['text']]) for section in deep['sections']]
    steps.append(('Устройства', [
        ' · '.join(part for part in (device['label'], ', '.join(device['addresses']),
             ', '.join(f"{ROLES[role['role']]} ({CERTAINTY[role['confidence']]})" for role in device['roles']),
             ', '.join(device.get('sources', []))) if part)
        for device in report['devices']]))
    steps.append(('Связи', []))
    devices = {row['id']: row['label'] for row in report['devices'] + report['subnets']}
    relations = {'configured_route': 'Маршрут', 'computed_subnet': 'Принадлежность к подсети по префиксу',
                 'learned_port': 'Порт из FDB', 'lldp': 'Соседство LLDP',
                 'declared_physical': 'Физический линк из инвентаря'}
    for edge in report['links']:
        steps[-1][1].append(f"{devices[edge['from']]} → {devices[edge['to']]} · {relations[edge['kind']]}")
    steps.append(('Локальные службы', [
        ' · '.join((row['process'] or 'Процесс не виден', row['application'] or 'Назначение неизвестно',
                    ', '.join(f"{bind['protocol']} {bind['address']}:{bind['port']} ({bind['reach']})"
                              for bind in row['binds'])))
        for row in (report['evidence'][item] for item in deep['services'])]))
    if sockets := deep.get('socket_counts'):
        steps[-1][1].insert(0, f"Строк источника {sockets['source_rows']} · уникальных привязок "
            f"{sockets['exported_bindings']} · исключено строк {sockets['excluded_rows']} "
            f"(повторы {sockets['duplicates']}, неподдерживаемые {sockets['excluded_invalid']}, "
            f"предел {sockets['excluded_limit']}).")
    missing = archive.get('uncollected_categories', {})
    if missing:
        steps.append(('Категории без данных', [
            f"{name} · {', '.join(states)}" for name, states in missing.items()]))
    steps.append(('Источники', [
        f"{row['source']} · {row['status']} · {row['time'] or 'время неизвестно'}"
        + (f" · {row['reason']}" if row.get('reason') else '') for row in sources]))
    for policy in report.get('policies', {}).values():
        ids = policy['refs']
        rows = [policy['guidance'], f"Записей в архиве: {policy['count']}."]
        rows.extend(f"{item['time']} · {item['source']} · {item['confidence']} · {describe(item)} · {ref}"
                    for ref in ids[:30] if (item := report['evidence'].get(ref)))
        if len(ids) > 30:
            rows.append('Полная выборка доступна в исходных записях архива.')
        steps.append((policy['title'], rows))
    if report.get('veyon_reference'):
        steps.append(('Документированная архитектура Veyon', [
            f"{item['title']} · {item['text']} · {item['url']}" for item in report['veyon_reference']]))
    steps.append(('Ограничения', archive['limits']))
    title = 'GHOST Intelligence · ' + archive['title']
    mode = 'Обезличенные адреса' if archive['identity']['privacy'] == 'masked' else 'Адреса из разрешённого архива'
    when = f"Снимок {report['time']} · {mode}"

    def md(text):
        return re.sub(r'([\\`*_{}\[\]<>#!])', r'\\\1', str(text)).replace('\n', ' ')

    if media == 'md':
        body = '# ' + md(title) + '\n\n' + md(when) + '\n'
        for heading, lines in steps:
            body += '\n## ' + md(heading) + '\n\n'
            body += ''.join('- ' + md(line) + '\n' for line in lines) if lines else 'Данные отсутствуют.\n'
        return body.encode('utf-8')
    pages = ['<!doctype html><html lang="ru"><meta charset="utf-8">'
             '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'">'
             f'<title>{escape(title)}</title><h1>{escape(title)}</h1><p>{escape(when)}</p>']
    for heading, lines in steps:
        pages.append('<h2>' + escape(heading) + '</h2>')
        pages.append('<ul>' + ''.join('<li>' + escape(line) + '</li>' for line in lines) + '</ul>'
                     if lines else '<p>Данные отсутствуют.</p>')
    pages.append('</html>')
    return '\n'.join(pages).encode('utf-8')
