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
from urllib.parse import urlsplit

from analyst_model import Cancellation, LocalOllama, make_context
from ghost import collect
from infrastructure import MAX_IMPORT, analyze, clean, compare, import_report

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
    def __init__(self, directory, imports=(), ollama=None, collector=collect, ollama_problem=''):
        self.store = SnapshotStore(directory)
        self.imported = {row['id']: row for row in imports}
        self.report, self.snapshot = None, None
        self.ollama, self.ollama_problem = ollama, ollama_problem
        self.collect = collector
        self.analysis_lock = threading.Lock()
        self.lock = threading.RLock()
        self.generation = None

    def run_analysis(self):
        if not self.analysis_lock.acquire(blocking=False):
            raise ValueError('Анализ уже выполняется.')
        try:
            snapshot = self.collect()
            with self.lock:
                report = analyze(snapshot, list(self.imported.values()))
                self.snapshot, self.report = snapshot, report
            return report
        finally:
            self.analysis_lock.release()

    def add_import(self, name, data):
        if not isinstance(name, str) or not isinstance(data, str):
            raise ValueError('Передайте имя и текст отчёта.')
        rows = import_report(name, data.encode())
        with self.lock:
            incoming = {row['id']: row for row in rows}
            if len(self.imported.keys() | incoming.keys()) > MAX_ADMIN_ROWS:
                raise ValueError('Суммарный предел в 3000 административных записей.')
            if self.snapshot is not None:
                report = analyze(self.snapshot, list((self.imported | incoming).values()))
                self.report = report
            before = len(self.imported)
            self.imported.update(incoming)
            return {'added': len(self.imported) - before, 'total': len(self.imported), 'report': self.report}

    def status(self):
        with self.lock:
            return {'report': self.report, 'imported': len(self.imported), 'analyzing': self.analysis_lock.locked(),
                    'ollama': self.ollama is not None, 'ollama_problem': self.ollama_problem}

    def start_answer(self, question, model, prior):
        if not isinstance(question, str) or not 1 <= len(question.strip()) <= 600:
            raise ValueError('Введите вопрос до 600 символов.')
        if not isinstance(model, str) or len(model) > 100:
            raise ValueError('Некорректная модель.')
        with self.lock:
            if self.report is None:
                raise ValueError('Сначала проанализируйте сеть.')
            if self.generation and self.generation['state'] in ('running', 'cancelling'):
                raise ValueError('Дождитесь завершения предыдущего вопроса или отмените его.')
            previous = self.store.read(prior)['report'] if prior else None
            report = self.report
            signal = Cancellation()
            task = {'id': secrets.token_hex(10), 'state': 'running', 'signal': signal, 'started': time.monotonic()}
            self.generation = task
            threading.Thread(target=self.complete, args=(task, model, report, question, previous), daemon=True).start()
            return task['id']

    def complete(self, task, model, report, question, previous):
        signal = task['signal']
        error = ''
        response = None
        try:
            if not self.ollama or not model:
                error = 'Локальная модель не выбрана. Открыты детерминированные выводы.'
            else:
                response = self.ollama.answer(model, report, question, previous, signal)
        except (OSError, ValueError, TypeError, HTTPException):
            error = 'Ответ модели недоступен или не прошёл проверку.'
            if signal.event.is_set() and task['state'] != 'cancelling':
                error = 'Истёк тайм-аут локальной модели.'
        evidence = report['evidence'] | (previous['evidence'] if previous else {})
        if response is None and task['state'] != 'cancelling':
            _, available = make_context(report, question, previous)
            response = {'status': 'fallback', 'items': [
                {'text': value['text'], 'evidence': value['refs'],
                 'kind': 'hypothesis' if value['certainty'] in ('declared', 'inferred') else 'evidence'}
                for value in list(available.values())[:4]
            ]}
        with self.lock:
            if task['state'] == 'cancelling':
                task.update(state='cancelled', error='', evidence={}, answer=None)
                return
            refs = {ref for item in response['items'] for ref in item['evidence']}
            task.update(state='done', error=error, answer=response,
                        evidence={ref: evidence[ref] for ref in refs if ref in evidence},
                        model=model if response['status'] != 'fallback' else '')

    def task(self, token, cancel=False):
        with self.lock:
            task = self.generation
            if not task or task['id'] != token:
                return None
            if cancel and task['state'] == 'running':
                task['state'] = 'cancelling'
                task['signal'].cancel()
            return {key: value for key, value in task.items() if key not in ('signal', 'started')}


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

    def send(self, code, body, content_type='application/json; charset=utf-8'):
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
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
        path = urlsplit(self.path).path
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
                instance = self.state.ollama
                models = instance.models() if instance else []
                self.response(200, {'models': models, 'enabled': bool(instance)})
            elif path.startswith('/api/answer/'):
                task = self.state.task(path.rsplit('/', 1)[1])
                self.response(200 if task else 404, task or {'error': 'Вопрос не найден.'})
            else:
                self.response(404, {'error': 'Страница не найдена.'})
        except (OSError, ValueError, HTTPException) as err:
            self.response(503, {'error': clean(str(err), 140) or 'Локальный источник недоступен.'})

    def do_POST(self):
        if not self.check_origin(post=True):
            return
        length = self.headers.get('Content-Length', '')
        if self.headers.get('Transfer-Encoding') or not length.isascii() or not length.isdecimal() or len(length) > 8:
            self.response(400, {'error': 'Неверная длина запроса.'})
            return
        size = int(length)
        if size > MAX_REQUEST:
            self.response(413, {'error': 'Запрос выше предела.'})
            return
        try:
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise ValueError('Требуется объект JSON.')
            path = urlsplit(self.path).path
            if path == '/api/analyze':
                result = self.state.run_analysis()
            elif path == '/api/import':
                result = self.state.add_import(body.get('name'), body.get('content'))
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
                result = {'id': self.state.start_answer(body.get('question'), body.get('model', ''), body.get('prior'))}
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
    parser.add_argument('--state-dir', type=Path, default=Path(os.environ.get(
        'XDG_STATE_HOME', Path.home() / '.local/state')) / 'ghost-intelligence')
    parser.add_argument('--ollama', action='store_true', help='start a separate local-only Ollama process')
    parser.add_argument('--ollama-models', type=Path)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error('Invalid port')
    if args.ollama_models and not args.ollama:
        parser.error('--ollama-models requires --ollama')
    reports = {}
    try:
        for path in args.report:
            reports.update((row['id'], row) for row in load_report(path))
            if len(reports) > MAX_ADMIN_ROWS:
                raise ValueError('Суммарный предел в 3000 административных записей.')
    except (OSError, ValueError) as error:
        parser.error(str(error))
    ollama, problem = None, ''
    if args.ollama:
        try:
            ollama = LocalOllama.start(args.ollama_models)
        except OSError as error:
            problem = clean(str(error), 150)
            print(problem, flush=True)
    state = State(args.state_dir, reports.values(), ollama, ollama_problem=problem)
    try:
        with Server(args.port, state) as server:
            print(f'GHOST Intelligence http://127.0.0.1:{server.server_port}/', flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        if state.generation:
            state.generation['signal'].cancel()
        if ollama:
            ollama.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
