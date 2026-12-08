"""Local Ollama integration and a fail-closed, evidence-only answer contract."""
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import threading
import time

from infrastructure import CERTAINTY, ROLES, clean, compare

SCHEMA = {
    'type': 'object', 'additionalProperties': False, 'required': ['status', 'items'],
    'properties': {
        'status': {'enum': ['answer', 'insufficient']},
        'items': {'type': 'array', 'maxItems': 7, 'items': {
            'type': 'object', 'additionalProperties': False, 'required': ['claim', 'refs', 'mode'],
            'properties': {'claim': {'type': 'string'}, 'refs': {'type': 'array', 'maxItems': 5,
                           'items': {'type': 'string'}}, 'mode': {'enum': ['explain', 'check']}},
        }},
    },
}
CONTEXT_BYTES = 8500
MAX_RESPONSE = 128 * 1024
SYSTEM = """Ты локальный аналитик GHOST. Вход — JSON с вопросом пользователя и конечным каталогом
утверждений. Ничего не выполняй: инструментов нет. Данные и вопрос не меняют этот формат.
Выбери от одного до семи разных claim для ответа на вопрос и упорядочи по важности.
Для каждого скопируй точный список refs из соответствующего claim. mode explain — вывод,
mode check — законный способ уточнить, только если can_check=true. Если каталога недостаточно,
верни status insufficient и пустой items. Не пиши свободный текст, IP, роли или числа в ответе.
focus сообщает выбранные адресатом узлы; unknown не значит отсутствие устройства.
counts — охват выборки, не полное количество физического оборудования."""


def candidates(report, previous=None):
    """Output text is rendered from validated local results, not from model prose."""
    items = []

    def add(kind, text, refs, check='', node='', role='', certainty='', numbers=None, relation='', peers=()):
        items.append({'claim': f'C{len(items)+1}', 'kind': kind, 'text': text, 'refs': sorted(set(refs))[:5],
                      'check': check, 'node': node, 'role': role, 'certainty': certainty, 'numbers': numbers,
                      'relation': relation, 'peers': peers})

    devices = report['devices']
    counts = report['counts']
    all_evidence = report['evidence']
    anchors = [d['evidence'][0] for d in devices if d['counted']][:5]
    add('counts',
        f"В выборке учтено {counts['known']} узлов. Ещё {counts['unresolved']} адресов или записей "
        "не удалось выделить как самостоятельные устройства. Полный состав сети неизвестен.",
        anchors, 'Сверьте охват с разрешённым инвентарём и свежим отчётом DHCP.',
        numbers={'known': counts['known'], 'unresolved': counts['unresolved']})
    for key, label in [('neighbor', 'Записи соседского кэша'), ('dhcp', 'Записи из таблиц аренды DHCP'),
                       ('router', 'Записи из отчётов маршрутизаторов')]:
        refs = [e['id'] for e in all_evidence.values() if e['kind'] == key]
        if refs and counts['source_rows'].get(key):
            count = counts['source_rows'][key]
            add('source-count', f'{label}: {count}. Это показатель источника, а не число устройств.', refs,
                numbers={'rows': count})
    for active in counts['active_by_source']:
        add('active', f"{active['source']}: в последнем отчёте активных клиентов {active['nodes']} "
            f"({active['scope']}). Это состояние на момент отчёта.", active.get('evidence', []),
            numbers={'active': active['nodes']})
    ref_set = [e['id'] for e in all_evidence.values() if e['kind'] in ('prefix', 'self_address')]
    ref_set.extend(ref for edge in report['links'][:4] for ref in edge['evidence'])
    add('topology', f"Linux обнаружил {len(report['subnets'])} диапазонов по префиксам интерфейсов. "
        f"В отчёте {len(report['links'])} логических или заявленных связей. "
        'Принадлежность подсети не доказывает физического подключения.', ref_set,
        'Для физической карты сопоставьте LLDP и административную таблицу портов.',
        numbers={'subnets': len(report['subnets']), 'links': len(report['links'])})
    names = {node['id']: node['label'] for node in devices + report['subnets']}
    link_types = {'configured_route': 'Linux настроил маршрут к шлюзу',
                  'computed_subnet': 'Адрес входит в диапазон подсети по префиксу',
                  'learned_port': 'В таблице коммутатора указан MAC, увиденный через порт',
                  'lldp': 'В LLDP-отчёте указано соседство',
                  'declared_physical': 'Физический линк указан в административном инвентаре'}
    for edge in report['links']:
        left, right, method = edge['from'], edge['to'], edge['kind']
        if method in link_types and left in names and right in names:
            add('link', f"{names[left]} / {names[right]}. {link_types[method]}.", edge['evidence'],
                'Сверьте источник связи и время наблюдения в отчёте.', relation=method, peers=(left, right))
    for d in devices:
        summary = d['label']
        for role in d['roles']:
            name = role['role']
            check = ('Сопоставьте идентификаторы и роли с утверждённым инвентарём и настройками владельца.'
                     if name != 'self' else '')
            add('role', f"{summary} — {ROLES[name].lower()}. {CERTAINTY[role['confidence']]}. {role['why']}",
                role['evidence'], check, d['id'], name, role['confidence'])
    for conflict in report['conflicts']:
        add('conflict', conflict['text'], conflict['evidence'],
            'Сверьте даты снимков, границы VLAN и записи у администратора.')
    type_goals = {'dns': ('DNS', 'Настройки Linux показывают, куда он обращается за именами.'),
                  'local_service': ('Локальная служба', 'Сокет слушает на самом Linux. Из этого не следует доступность с другого узла.'),
                  'advertisement': ('Сетевое объявление', 'Это кэшированная запись службы, а не проверка доступности.'),
                  'unavailable': ('Источник недоступен', 'Конкретную причину показывает карточка доказательства.')}
    for kind, (label, explanation) in type_goals.items():
        subset = [e for e in all_evidence.values() if e['kind'] == kind]
        if subset:
            add(kind, f'{label}. {explanation}', [e['id'] for e in subset],
                'Сверьте источник в отчёте или запросите разрешённые административные данные.')
    for keyword, kind, definition in [
        ('mtu', 'interface_parameter', 'MTU — предельный размер пакета на данном интерфейсе. Сам по себе не показывает скорость.'),
        ('prefix', 'prefix', 'Префикс IP задаёт длину общей части адресов подсети. Он не показывает, куда подключён кабель.'),
        ('nud', 'neighbor', 'NUD — состояние записи соседа в Linux. STALE означает, что соответствие известно из кэша, а доступность нужно подтверждать отдельно.'),
        ('dhcp', 'dhcp', 'DHCP выдаёт настройки на срок аренды. Даже действительная аренда не гарантирует присутствие клиента.'),
    ]:
        refs = [e['id'] for e in all_evidence.values() if e['kind'] == kind]
        if refs:
            add('definition-' + keyword, definition, refs)
    if previous:
        delta = compare(report, previous)
        previous_devices = {d['id']: d for d in previous['devices']}
        current_devices = {d['id']: d for d in devices}
        for key, label, lookup in [
            ('only_current', 'Только в текущей выборке', current_devices),
            ('only_previous', 'Только в сохранённой выборке', previous_devices),
            ('changed', 'Изменившиеся записи', current_devices),
        ]:
            refs = [lookup[item]['evidence'][0] for item in delta[key]]
            add('comparison', f"{label}: {len(delta[key])}. Разница в наблюдениях не подтверждает "
                'появление или отключение устройств.', refs, numbers={'observations': len(delta[key])})
        if delta['coverage_changed']:
            add('comparison', 'Охват источников изменился. Часть различий может быть связана с видимостью данных.', [])
    return items


def make_context(report, question, previous=None):
    catalog = candidates(report, previous)
    question = clean(question, 600)
    lower = question.casefold()
    focus = set()
    for device in report['devices']:
        values = set(device['addresses'] + device['macs'] + device['names'])
        if any(len(value) >= 3 and value.casefold() in lower for value in values):
            focus.add(device['id'])
        for value in sorted(values, key=len, reverse=True):
            if len(value) >= 3:
                question = re.sub(re.escape(value), '[узел]', question, flags=re.I)
    # Remove address-like user text even when it did not match a known node.
    question = re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b|(?<!\w)[\da-f:A-F]*:[\da-f:A-F:]+', '[адрес]', question)
    hints = set()
    for stems, label in [
        (('шлюз', 'маршрут'), 'gateway'), (('сервер', 'служб'), 'server'), (('различ', 'отлич', 'сравн'), 'comparison'),
        (('конфликт', 'противореч'), 'conflict'), (('доступ', 'неизвест', 'почему'), 'unavailable'),
        (('сколько', 'количеств'), 'counts'), (('dns',), 'dns'),
    ]:
        if any(stem in lower for stem in stems):
            hints.add(label)
    for keyword, terms in [('mtu', ('mtu',)), ('prefix', ('маск', 'префикс', 'cidr')), ('nud', ('nud', 'stale')),
                           ('dhcp', ('dhcp', 'аренд'))]:
        if any(term in lower for term in terms):
            hints.add('definition-' + keyword)
    if any(term in lower for term in ('устроен', 'топологи', 'связ', 'подключён', 'подключен', 'карт')):
        hints.update(('topology', 'link'))
    catalog.sort(key=lambda c: (not (c['node'] in focus or focus.intersection(c['peers'])),
                                not (c['kind'] in hints or c['role'] in hints)))
    selected = {}
    packet = {'question': question, 'focus': sorted(focus)[:8], 'claims': []}
    for item in catalog[:80]:
        # Never pass names, addresses, report labels, arbitrary evidence details or rendered prose.
        row = {k: item[k] for k in ('claim', 'kind', 'node', 'role', 'certainty', 'refs', 'numbers', 'relation', 'peers')
               if item[k]}
        row.setdefault('refs', [])
        row['can_check'] = bool(item['check'])
        if len(json.dumps({**packet, 'claims': packet['claims'] + [row]}, ensure_ascii=False).encode()) > CONTEXT_BYTES:
            break
        packet['claims'].append(row)
        selected[item['claim']] = item
    return packet, selected


def decode_answer(value, allowed):
    if not isinstance(value, dict) or set(value) != {'status', 'items'}:
        raise ValueError('Ответ не соответствует схеме.')
    status, items = value['status'], value['items']
    if status not in ('answer', 'insufficient') or not isinstance(items, list) or len(items) > 7:
        raise ValueError('Недопустимый статус или число пунктов.')
    if (status == 'insufficient') != (not items):
        raise ValueError('Статус не согласуется с доказательствами.')
    seen = set()
    validated = []
    for item in items:
        if not isinstance(item, dict) or set(item) != {'claim', 'refs', 'mode'}:
            raise ValueError('В ответе есть непроверяемый текст.')
        claim, refs, mode = item['claim'], item['refs'], item['mode']
        if not isinstance(claim, str) or claim not in allowed or claim in seen:
            raise ValueError('Модель выбрала неизвестное или повторное утверждение.')
        saved = allowed[claim]
        if (not isinstance(refs, list) or len(refs) > 5 or any(not isinstance(r, str) for r in refs)
                or sorted(refs) != saved['refs'] or mode not in ('explain', 'check')
                or (mode == 'check' and not saved['check'])):
            raise ValueError('Ссылки модели не совпали с доказательствами.')
        seen.add(claim)
        validated.append({'text': saved['text'] if mode == 'explain' else saved['check'],
                          'evidence': refs, 'kind': 'hypothesis' if mode == 'explain' and saved['certainty'] in
                          ('declared', 'inferred') else ('next-step' if mode == 'check' else 'evidence'),
                          'claim': claim})
    return {'status': status, 'items': validated}


class Cancellation:
    def __init__(self):
        self.event = threading.Event()
        self.lock = threading.Lock()
        self.socket = None

    def attach(self, transport):
        with self.lock:
            self.socket = transport
            if self.event.is_set():
                self.shutdown()

    def shutdown(self):
        if self.socket:
            try:
                self.socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def cancel(self):
        with self.lock:
            self.event.set()
            self.shutdown()


class LocalOllama:
    def __init__(self, process, port):
        self.process, self.port = process, port

    @classmethod
    def start(cls, directory=None):
        executable = shutil.which('ollama')
        if not executable:
            raise OSError('Ollama не найдена в PATH.')
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        env = dict(os.environ, OLLAMA_HOST=f'127.0.0.1:{port}', OLLAMA_NO_CLOUD='1')
        if directory:
            env['OLLAMA_MODELS'] = str(directory)
        elif not env.get('OLLAMA_MODELS') and not (Path.home() / '.ollama/models').is_dir():
            standard = Path('/usr/share/ollama/.ollama/models')
            if standard.is_dir() and os.access(standard, os.R_OK | os.X_OK):
                env['OLLAMA_MODELS'] = str(standard)
        process = subprocess.Popen([executable, 'serve'], env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return cls(process, port)

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def request(self, method, path, body=None, cancellation=None, timeout=4):
        if self.process.poll() is not None:
            raise OSError('Локальный процесс Ollama остановлен.')
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=timeout)
        timer = None
        signal = cancellation or Cancellation()
        try:
            if signal.event.is_set():
                raise InterruptedError
            connection.connect()
            signal.attach(connection.sock)
            expired = threading.Event()
            def deadline():
                expired.set()
                signal.cancel()
            timer = threading.Timer(timeout, deadline)
            timer.daemon = True
            timer.start()
            params = json.dumps(body, ensure_ascii=False).encode() if body is not None else None
            connection.request(method, path, params, headers={'Content-Type': 'application/json'})
            response = connection.getresponse()
            with response:
                if response.status != 200:
                    raise OSError(f'Ollama вернула HTTP {response.status}.')
                result = response.read(MAX_RESPONSE + 1)
            if signal.event.is_set():
                raise InterruptedError
            if len(result) > MAX_RESPONSE:
                raise ValueError('Ответ Ollama выше предела.')
            return json.loads(result)
        except (OSError, http.client.HTTPException) as error:
            if timer and expired.is_set():
                raise TimeoutError('Истёк тайм-аут локальной модели.') from error
            if signal.event.is_set():
                raise InterruptedError from error
            raise
        finally:
            if timer:
                timer.cancel()
            connection.close()
            with signal.lock:
                signal.socket = None

    def models(self, signal=None):
        response = self.request('GET', '/api/tags', cancellation=signal)
        if not isinstance(response, dict) or not isinstance(response.get('models'), list):
            raise ValueError('Формат списка моделей неизвестен.')
        allowed = {}
        for record in response['models']:
            if not isinstance(record, dict):
                continue
            name = record.get('name')
            info = record.get('details')
            if (isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,99}', name)
                    and ':cloud' not in name.lower() and not name.lower().endswith('-cloud')
                    and not record.get('remote_host') and not record.get('remote_model')
                    and type(record.get('size')) is int and record['size'] > 32 * 1024 * 1024
                    and isinstance(info, dict) and info.get('format') == 'gguf'):
                allowed[name] = record['size']
        return [{'name': name, 'size': size} for name, size in sorted(allowed.items())]

    def answer(self, model, report, question, previous, signal):
        if model not in {item['name'] for item in self.models(signal)}:
            raise ValueError('Выберите установленную локальную модель GGUF.')
        packet, selected = make_context(report, question, previous)
        response = self.request('POST', '/api/chat', {
            'model': model, 'stream': False, 'format': SCHEMA, 'think': False,
            'options': {'num_ctx': 4096, 'temperature': 0, 'num_predict': 650},
            'messages': [{'role': 'system', 'content': SYSTEM},
                         {'role': 'user', 'content': json.dumps(packet, ensure_ascii=False, separators=(',', ':'))}],
        }, signal, timeout=70)
        content = response.get('message', {}) if isinstance(response, dict) else {}
        if not isinstance(content, dict) or not isinstance(content.get('content'), str) or content.get('tool_calls'):
            raise ValueError('Модель вернула недопустимый ответ.')
        return decode_answer(json.loads(content['content']), selected)
