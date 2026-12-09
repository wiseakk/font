#!/usr/bin/env python3
"""Local web analysis, administrative imports and optional Ollama."""
import argparse
from datetime import datetime, timezone
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time
from urllib.parse import parse_qs, unquote, urlsplit

from analyst_model import DEFAULT_CONTEXT, DEFAULT_LENGTH, Cancellation, LocalOllama, make_context, settings
from import_wizard import preview as preview_report
from infrastructure import MAX_IMPORT, analyze, clean, compare, import_report, observation
from local_sources import collect_deep
from ghost_archive import MAX_ARCHIVE
from research import StudyStore, export_report

ROOT = Path(__file__).resolve().parents[1]
ASSETS = {
    '/': (ROOT / 'linux/web/index.html', 'text/html; charset=utf-8'),
    '/analyst.js': (ROOT / 'linux/web/analyst.js', 'text/javascript; charset=utf-8'),
    '/analyst.css': (ROOT / 'linux/web/analyst.css', 'text/css; charset=utf-8'),
    '/style.css': (ROOT / 'firmware/data/style.css', 'text/css; charset=utf-8'),
    '/font': (ROOT / 'firmware/data/Reaver-Regular.otf', 'font/otf'),
}
MAX_SNAPSHOT = 8 * 1024 * 1024
MAX_ADMIN_ROWS = 3000
MAX_REQUEST = 1024 * 1024


def load_report(path):
    path = Path(path)
    with path.open('rb') as file:
        return import_report(path.name, file.read(MAX_IMPORT + 1))


class SnapshotStore:
    def __init__(self, path):
        self.path = Path(path)

    def verify(self, create=False):
        if create:
            self.path.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return False
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise OSError('Каталог снимков должен принадлежать пользователю и иметь права 0700.')
        return True

    def read(self, token):
        if not isinstance(token, str) or not re.fullmatch(r'[a-f0-9]{24}', token) or not self.verify():
            raise ValueError('Неизвестный снимок.')
        fd = os.open(self.path / (token + '.json'), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as file:
            body = file.read(MAX_SNAPSHOT + 1)
        if len(body) > MAX_SNAPSHOT:
            raise ValueError('Снимок выше предела.')
        snapshot = json.loads(body)
        if not isinstance(snapshot, dict) or snapshot.get('id') != token or not isinstance(snapshot.get('report'), dict):
            raise ValueError('Неверный формат снимка.')
        return snapshot

    def listing(self):
        if not self.verify():
            return []
        rows = []
        for path in sorted(self.path.glob('*.json'))[:60]:
            try:
                entry = self.read(path.stem)
                rows.append({key: entry[key] for key in ('id', 'label', 'saved_at', 'time')})
            except (OSError, ValueError, KeyError):
                continue
        return sorted(rows, key=lambda row: row['saved_at'], reverse=True)

    def save(self, label, report):
        self.verify(create=True)
        if sum(1 for _ in self.path.glob('*.json')) >= 20:
            raise ValueError('Достигнут предел в 20 сохранённых снимков.')
        token = secrets.token_hex(12)
        meta = {'id': token, 'label': clean(label, 60) or 'Снимок сети',
                'saved_at': datetime.now(timezone.utc).isoformat(timespec='seconds'), 'time': report['time']}
        body = json.dumps({**meta, 'report': report}, ensure_ascii=False).encode()
        if len(body) > MAX_SNAPSHOT:
            raise ValueError('Снимок выше предела.')
        tmp = self.path / (token + '.tmp')
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, 'wb') as file:
                file.write(body)
            tmp.rename(self.path / (token + '.json'))
        finally:
            tmp.unlink(missing_ok=True)
        return meta


class State:
    def __init__(self, directory, imports=(), ollama=None, collector=collect_deep, offline=False):
        self.store = SnapshotStore(directory)
        self.studies = StudyStore(directory)
        self.offline = offline
        self.imported = {row['id']: row for row in imports}
        self.report, self.snapshot = None, None
        self.ollama = ollama
        self.collect = collector
        self.analysis_lock = threading.Lock()
        self.lock = threading.RLock()
        self.generation = None
        self.recent = {}
        self.pending_import = None
        self.ollama_observation = None

    def build_report(self, snapshot, imported):
        observations = snapshot.get('deep_observations')
        item = self.ollama_observation
        if observations is not None and item and time.monotonic() - item[0] <= 300:
            snapshot = {**snapshot, 'deep_observations': [*observations, item[1]]}
        return analyze(snapshot, list(imported.values()))

    def available_models(self):
        if not self.ollama:
            return {'models': [], 'enabled': False}
        models = self.ollama.models()
        with self.lock:
            if self.ollama.port == 11434:
                now = datetime.now(timezone.utc).isoformat(timespec='seconds')
                local = observation('application_api', 'Локальный Ollama /api/tags', now, 'self',
                                    {'category': 'local_ai', 'application': 'Ollama · запуск локальных моделей',
                                     'detail': 'API ответил на 127.0.0.1:11434 при поиске установленных моделей.'})
                self.ollama_observation = time.monotonic(), local
                if self.snapshot is not None and 'deep_observations' in self.snapshot:
                    self.report = self.build_report(self.snapshot, self.imported)
            return {'models': models, 'enabled': True, 'report': self.report}

    def run_analysis(self):
        if self.offline:
            raise ValueError('Локальный сбор отключён. Откройте сохранённое исследование.')
        if not self.analysis_lock.acquire(blocking=False):
            raise ValueError('Анализ уже выполняется.')
        try:
            snapshot = self.collect()
            with self.lock:
                report = self.build_report(snapshot, self.imported)
                self.snapshot, self.report = snapshot, report
            return report
        finally:
            self.analysis_lock.release()

    def add_import(self, name, data):
        if not isinstance(name, str) or not isinstance(data, str):
            raise ValueError('Передайте имя и текст отчёта.')
        return self.add_records(import_report(name, data.encode()))

    def import_preview(self, name, data, options):
        with self.lock:
            existing = self.imported.copy()
        result, rows = preview_report(name, data, options, existing)
        with self.lock:
            token = secrets.token_hex(12)
            self.pending_import = (token, rows, time.monotonic() + 900)
        return {'token': token, **result}

    def commit_import(self, token):
        with self.lock:
            pending = self.pending_import
            if not pending or pending[0] != token or pending[2] <= time.monotonic():
                raise ValueError('Предпросмотр устарел. Проверьте таблицу ещё раз.')
            result = self.add_records(pending[1])
            self.pending_import = None
            return result

    def add_records(self, rows):
        if self.offline:
            raise ValueError('В режиме --offline импортируйте подготовленный архив .ghost.')
        with self.lock:
            incoming = {row['id']: row for row in rows}
            if len(self.imported.keys() | incoming.keys()) > MAX_ADMIN_ROWS:
                raise ValueError('Суммарный предел в 3000 административных записей.')
            if self.snapshot is not None:
                report = self.build_report(self.snapshot, self.imported | incoming)
                self.report = report
            before = len(self.imported)
            self.imported.update(incoming)
            return {'added': len(self.imported) - before, 'total': len(self.imported), 'report': self.report}

    def status(self):
        with self.lock:
            return {'report': self.report, 'imported': len(self.imported), 'analyzing': self.analysis_lock.locked(),
                    'ollama': self.ollama is not None, 'offline': self.offline}

    def start_answer(self, question, model, prior, preferences=None, previous_turns=None,
                     research=None, frame=None, prior_frame=None):
        if not isinstance(question, str) or not 1 <= len(question.strip()) <= 600:
            raise ValueError('Введите вопрос до 600 символов.')
        if not isinstance(model, str) or len(model) > 100:
            raise ValueError('Некорректная модель.')
        preferences = preferences if preferences is not None else {}
        if not isinstance(preferences, dict):
            raise ValueError('Настройки генерации должны быть объектом.')
        options = settings(preferences.get('context', DEFAULT_CONTEXT), preferences.get('length', DEFAULT_LENGTH),
                           preferences.get('privacy', 'masked'), preferences.get('device', ''))
        window = preferences.get('window', 'frame')
        if window not in ('frame', 'study'):
            raise ValueError('Неизвестный охват вопроса.')
        previous_turns = previous_turns if previous_turns is not None else []
        if not isinstance(previous_turns, list) or len(previous_turns) > 5 or any(
                not isinstance(token, str) or not re.fullmatch(r'[a-f0-9]{20}', token) for token in previous_turns):
            raise ValueError('Неверные ссылки на ходы диалога.')
        with self.lock:
            if self.generation and self.generation['state'] in ('running', 'cancelling'):
                raise ValueError('Дождитесь завершения предыдущего вопроса или отмените его.')
            if research:
                if prior:
                    raise ValueError('Сравнивайте архив только с его снимками или явно объедините исследования.')
                report = self.studies.series(research, frame) if window == 'study' else self.studies.report(research, frame)
                previous = self.studies.report(research, prior_frame) if prior_frame is not None else None
                conversation = (research, frame, window)
            else:
                if self.offline and (prior or options['device']):
                    raise ValueError('Выберите архив для вопроса об исследовании.')
                previous = self.store.read(prior)['report'] if prior else None
                report = self.report
                conversation = ('local', None)
            if options['device'] and not any(node['id'] == options['device'] for node in (report or {}).get('devices', [])):
                raise ValueError('Выбранного узла больше нет в текущей выборке.')
            history = [self.recent[token] for token in previous_turns if token in self.recent
                       and self.recent[token]['conversation'] == conversation]
            signal = Cancellation()
            task = {'id': secrets.token_hex(10), 'state': 'running', 'signal': signal,
                    'model': model, 'answer': {'items': []}, 'evidence': {}, 'conversation': conversation}
            self.generation = task
            threading.Thread(target=self.complete, args=(task, model, report, question, previous, options, history),
                             daemon=True).start()
            return task['id']

    def complete(self, task, model, report, question, previous, options, history):
        signal = task['signal']
        error = ''
        response = None
        evidence = (report or {}).get('evidence', {}) | (previous or {}).get('evidence', {})

        def proofs(items):
            refs = {ref for item in items for row in [item, *item.get('facts', [])] for ref in row['evidence']}
            return {ref: evidence[ref] for ref in refs if ref in evidence}

        def progress(items):
            with self.lock:
                if task['state'] == 'running':
                    task.update(answer={'items': items}, evidence=proofs(items))

        try:
            if not self.ollama or not model:
                error = 'Выберите локальную модель, чтобы получить объяснение на свой вопрос.'
            else:
                response = self.ollama.answer(model, report, question, previous, signal, options, history, progress)
        except (OSError, ValueError, TypeError, HTTPException) as exc:
            error = clean(str(exc), 260) or 'Ответ Ollama прервался.'
        if response is None and task['state'] != 'cancelling' and not task['answer']['items']:
            _, available = make_context(report, question, previous, options)
            facts = [{'text': row['text'], 'evidence': row['evidence']} for row in list(available.values())[:3]]
            response = {'status': 'fallback', 'items': [{'kind': 'fact', 'text': '', 'facts': facts, 'evidence': []}]
                        if facts else [{'kind': 'gap', 'text': 'Сетевого снимка пока нет. Для вопроса об этой сети откройте анализ.',
                                        'evidence': []}]}
        with self.lock:
            if task['state'] == 'cancelling':
                task.update(state='cancelled', error='')
                return
            response = response or task['answer']
            task.update(state='done', error=error, answer=response,
                        evidence=proofs(response['items']), model=model if response.get('status') != 'fallback' else '')
            if response.get('status') == 'answer':
                # Only general text is remembered verbatim. Network facts are retrieved from the selected snapshot again.
                general = ' '.join(item['text'] for item in response['items'] if item['kind'] == 'explanation')
                self.recent[task['id']] = {'question': question, 'answer': general[:550],
                                           'conversation': task['conversation']}
                while len(self.recent) > 16:
                    self.recent.pop(next(iter(self.recent)))

    def task(self, token, cancel=False):
        with self.lock:
            task = self.generation
            if not task or task['id'] != token:
                return None
            if cancel and task['state'] == 'running':
                task['state'] = 'cancelling'
                task['signal'].cancel()
            return {key: value for key, value in task.items() if key not in ('signal', 'conversation')}


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, fmt, *args):
        # URLs contain only endpoint identifiers; do not log questions or imported evidence.
        return

    @property
    def state(self):
        return self.server.state

    def send(self, code, body, content_type='application/json; charset=utf-8', download=''):
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        if download:
            self.send_header('Content-Disposition', f'attachment; filename="{download}"')
        self.send_header('Content-Security-Policy', "default-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def response(self, code, value):
        self.send(code, json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode())

    def check_origin(self, post=False):
        host = f'127.0.0.1:{self.server.server_port}'
        origin = self.headers.get('Origin')
        if self.headers.get('Host') != host or (origin and origin != 'http://' + host):
            self.response(403, {'error': 'Требуется локальный адрес GHOST.'})
            return False
        if post and self.headers.get('X-Ghost-Intel') != '1':
            self.response(403, {'error': 'Недопустимый источник запроса.'})
            return False
        return True

    def do_GET(self):
        if not self.check_origin():
            return
        address = urlsplit(self.path)
        path = address.path
        if path in ASSETS:
            asset, media = ASSETS[path]
            try:
                self.send(200, asset.read_bytes(), media)
            except OSError:
                self.response(404, {'error': 'Локальный файл недоступен.'})
            return
        try:
            if path == '/api/state':
                self.response(200, self.state.status())
            elif path == '/api/snapshots':
                self.response(200, {'snapshots': self.state.store.listing()})
            elif path == '/api/models':
                self.response(200, self.state.available_models())
            elif path == '/api/studies':
                self.response(200, {'studies': self.state.studies.listing()})
            elif path.startswith('/api/studies/'):
                self.study_read(path, parse_qs(address.query, max_num_fields=8))
            elif path.startswith('/api/answer/'):
                task = self.state.task(path.rsplit('/', 1)[1])
                self.response(200 if task else 404, task or {'error': 'Вопрос не найден.'})
            else:
                self.response(404, {'error': 'Страница не найдена.'})
        except (OSError, ValueError, HTTPException) as err:
            self.response(503, {'error': clean(str(err), 140) or 'Локальный источник недоступен.'})

    def study_read(self, path, query):
        _, _, _, token, action = path.split('/')

        def integer(key, default='0'):
            value = query.get(key, [default])[0]
            if not value.isascii() or not value.isdecimal() or len(value) > 8:
                raise ValueError('Неверный номер снимка или записи.')
            return int(value)

        frame = integer('frame')
        repo = self.state.studies
        if action == 'report':
            self.response(200, repo.report(token, frame))
        elif action == 'raw':
            self.response(200, repo.raw(token, frame, query.get('category', [''])[0], query.get('q', [''])[0],
                                        integer('offset'), integer('limit', '50')))
        elif action == 'compare':
            self.response(200, repo.compare(token, integer('prior'), frame))
        elif action in ('html', 'md'):
            content_type = 'text/html' if action == 'html' else 'text/markdown'
            self.send(200, export_report(repo.report(token, frame), action), content_type + '; charset=utf-8',
                      download='ghost-report.' + action)
        else:
            self.response(404, {'error': 'Действие недоступно.'})

    def do_POST(self):
        if not self.check_origin(post=True):
            return
        length = self.headers.get('Content-Length', '')
        if self.headers.get('Transfer-Encoding') or not length.isascii() or not length.isdecimal() or len(length) > 9:
            self.response(400, {'error': 'Неверная длина запроса.'})
            return
        size = int(length)
        path = urlsplit(self.path).path
        if path == '/api/studies/import':
            if size > MAX_ARCHIVE:
                self.response(413, {'error': 'Архив больше 96 МиБ.'})
                return
            try:
                label = unquote(self.headers.get('X-Ghost-Name', 'capture.ghost'))[:160]
                self.response(200, self.state.studies.ingest(self.rfile, size, label))
            except (OSError, ValueError, TypeError, KeyError) as exc:
                self.response(400, {'error': clean(str(exc), 160) or 'Архив не прочитан.'})
            return
        if size > MAX_REQUEST:
            self.response(413, {'error': 'Запрос выше предела.'})
            return
        try:
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise ValueError('Требуется объект JSON.')
            if path == '/api/analyze':
                result = self.state.run_analysis()
            elif path == '/api/import':
                result = self.state.add_import(body.get('name'), body.get('content'))
            elif path == '/api/import/preview':
                result = self.state.import_preview(body.get('name'), body.get('content'), body.get('options', {}))
            elif path == '/api/import/commit':
                result = self.state.commit_import(body.get('token'))
            elif path == '/api/save':
                with self.state.lock:
                    if not self.state.report:
                        raise ValueError('Сначала проанализируйте сеть.')
                    result = self.state.store.save(body.get('label'), self.state.report)
            elif path == '/api/compare':
                if not self.state.report:
                    raise ValueError('Сначала проанализируйте сеть.')
                old = self.state.store.read(body.get('id'))
                result = compare(self.state.report, old['report'])
                names = {node['id']: node['label'] for node in old['report']['devices'] + self.state.report['devices']}
                result['names'] = {key: names[key] for key in result['only_current'] + result['only_previous'] + result['changed']}
            elif path == '/api/ask':
                result = {'id': self.state.start_answer(body.get('question'), body.get('model', ''), body.get('prior'),
                                                        body.get('settings'), body.get('history'), body.get('research'),
                                                        body.get('frame'), body.get('prior_frame'))}
            elif path == '/api/studies/merge':
                result = self.state.studies.merge(body.get('ids'), body.get('title'))
            elif path == '/api/cancel':
                result = self.state.task(body.get('id'), cancel=True)
                if result is None:
                    raise ValueError('Вопрос не найден.')
            else:
                self.response(404, {'error': 'Действие недоступно.'})
                return
            self.response(200, result)
        except (ValueError, KeyError, TypeError, OSError) as exc:
            self.response(400, {'error': clean(str(exc), 160) or 'Не удалось обработать запрос.'})


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, state):
        self.state = state
        super().__init__(('127.0.0.1', port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--report', action='append', type=Path, default=[])
    parser.add_argument('--archive', action='append', type=Path, default=[], help='import a .ghost archive')
    parser.add_argument('--offline', action='store_true', help='disable collection and live import on this computer')
    parser.add_argument('--state-dir', type=Path, default=Path(os.environ.get(
        'XDG_STATE_HOME', Path.home() / '.local/state')) / 'ghost-intelligence')
    parser.add_argument('--ollama', dest='ollama', action=argparse.BooleanOptionalAction, default=True,
                        help='use the existing local Ollama API on 127.0.0.1:11434 (default)')
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error('Invalid port')
    reports = {}
    try:
        for path in args.report:
            reports.update((row['id'], row) for row in load_report(path))
            if len(reports) > MAX_ADMIN_ROWS:
                raise ValueError('Суммарный предел в 3000 административных записей.')
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if args.offline and args.report:
        parser.error('Для --offline используйте --archive, а не --report.')
    state = State(args.state_dir, reports.values(), LocalOllama() if args.ollama else None, offline=args.offline)
    try:
        for path in args.archive:
            entry = state.studies.add_path(path)
            print(f'Архив импортирован: {entry["title"]} · {len(entry["frames"])} снимков.', flush=True)
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.error(str(error))
    try:
        with Server(args.port, state) as server:
            print(f'GHOST Intelligence http://127.0.0.1:{server.server_port}/', flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        if state.generation:
            state.generation['signal'].cancel()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
