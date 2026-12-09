#!/usr/bin/env python3
"""GHOST Collector. Portable passive Linux capture, without GUI, Ollama or ESP."""
import argparse
from collections import Counter, defaultdict
import csv
import json
import os
from pathlib import Path
import resource
import re
import secrets
import signal
import stat
import sys
import tempfile
import threading
import time
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from diagnostics import diagnose, endpoint
from ghost_archive import Capture, CaptureWriter, MAX_FRAMES, MAX_LINE, combine, changes, decode, encode, identity, timestamp, utc
from ghost_archive import coverage_states, coverage_summary, socket_summary, verify_section
from import_wizard import infer_mapping, normalize
from infrastructure import KINDS, clean, date, import_report, observation, scope
from portable_sources import BoundedSources, Privacy, gather
from policy_records import record, valid_fields
from session_context import read_context, write_context

LIMITS = [
    'Пассивная выборка локальных системных источников. Полного состава сети она не устанавливает.',
    'Сетевые запросы выполняются только для явно согласованных целей отдельной диагностики.',
    'Имена пользователей, имена устройств из файлов и объявлений, параметры процесса и данные аутентификации не экспортируются.',
    'Неизвестный владелец сокета и непрочитанный источник остаются неизвестными; область привязки не доказывает доступность.',
    'Один источник ограничен 6 МиБ и четырьмя секундами. Один снимок — 16 МиБ, один архив — 96 МиБ и 256 снимков.',
]
BUNDLE = ('collector', 'ghost_archive', 'portable_sources', 'ghost', 'local_sources', 'intelligence', 'wire',
          'infrastructure', 'import_wizard', 'policy_records', 'network_sources', 'firewall_sources', 'veyon_sources',
          'diagnostics', 'address_labels', 'max_sources', 'nft_details', 'session_context')
MAX_CSV = 32 * 1024 * 1024
MAX_JSON = 8 * 1024 * 1024
MAX_JSONL = 64 * 1024 * 1024


def say(message, file=sys.stderr):
    print(message, file=file, flush=True)


def inspect(path):
    capture = Capture(path).validate()
    info = capture.manifest
    counts = Counter()
    categories = Counter()
    sockets, owners = Counter(), Counter()
    coverage = defaultdict(set)
    measurements = {}
    for entry in info['frames']:
        frame = capture.frame(entry['number'])
        for row in frame['source_status']:
            counts[row['status']] += 1
        account(frame, sockets, owners, coverage)
        measure(frame, measurements)
        categories.update({name: len(rows) for name, rows in frame['sections'].items()})
    return {'version': info['version'], 'identity': info['identity'], 'created': info['created'],
            'frames': info['frames'], 'administrative_records': info['administrative_records'],
            'changes': info['events'], 'source_status': dict(counts), 'categories': dict(categories),
            'socket_counts': dict(sockets), 'process_attribution': dict(owners), **coverage_summary(coverage),
            'indexed': capture.index is not None, 'source_table': table_rows(measurements),
            'bytes': capture.path.stat().st_size,
            'limits': info['limits']}


def jsonl(stream):
    while (line := stream.readline(MAX_LINE + 1)):
        if len(line) > MAX_LINE:
            raise ValueError('Строка JSONL превышает допустимый размер.')
        if not line.strip():
            continue
        value = decode(line.encode())
        if not isinstance(value, dict) or len(value) > 80:
            raise ValueError('Строка JSONL должна содержать объект до 80 полей.')
        yield value


def record_stream(path, args, privacy, warnings):
    file_size = path.stat().st_size
    streaming_json = path.suffix.casefold() in ('.jsonl', '.ndjson')
    if not path.is_file() or file_size > (MAX_JSONL if streaming_json else MAX_CSV):
        raise ValueError('Ожидается обычный файл отчёта допустимого размера.')
    defaults = {'kind': args.report_kind or '', 'scope': args.report_scope or '',
                'observed_at': args.report_time or '', 'source': clean(path.stem, 60)}
    with path.open(encoding='utf-8-sig', newline='') as file:
        if streaming_json:
            incoming, header = jsonl(file), []
        elif path.suffix.casefold() == '.json':
            if file_size > MAX_JSON:
                raise ValueError(f'{path.name}: для отчёта свыше 8 МиБ используйте потоковый CSV или TSV.')
            data = json.load(file)
            if isinstance(data, dict):
                for key in defaults:
                    defaults[key] = data.get(key) or defaults[key]
                for key, kind in [('rows', ''), ('clients', 'router'), ('leases', 'dhcp'), ('neighbors', 'lldp'),
                                  ('entries', ''), ('devices', 'inventory'), ('access_points', 'ap')]:
                    if isinstance(data.get(key), list):
                        defaults['kind'] = defaults['kind'] or kind
                        data = data[key]
                        break
            if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
                raise ValueError(f'{path.name}: ожидается массив записей JSON.')
            header = list(dict.fromkeys(key for row in data for key in row))
            incoming = iter(data)
        elif path.suffix.casefold() in ('.csv', '.tsv'):
            csv.field_size_limit(4096)
            sample = file.read(32768)
            file.seek(0)
            try:
                dialect = csv.Sniffer().sniff(sample, delimiters=',;\t|')
            except csv.Error:
                dialect = 'excel-tab' if path.suffix.lower() == '.tsv' else 'excel'
            incoming = csv.DictReader(file, dialect=dialect)
            header = incoming.fieldnames or []
        else:
            raise ValueError('Поддерживаются CSV, TSV, JSON и JSONL.')
        if len(header) > 80 or len(set(header)) != len(header):
            raise ValueError(f'{path.name}: ожидаются уникальные колонки, не более 80.')
        mapping = infer_mapping(header)
        first = True
        for number, row in enumerate(incoming, 1):
            first = False
            if None in row:
                raise ValueError(f'{path.name}, строка {number}: число полей не совпало с заголовком.')
            shaped = normalize(row, infer_mapping(list(row)) if streaming_json else mapping)
            for key, value in defaults.items():
                if value:
                    shaped.setdefault(key, value)
            vlan = shaped.pop('vlan', '')
            if vlan.isdecimal() and 1 <= int(vlan) <= 4094 and 'scope' not in mapping:
                shaped['scope'] = shaped.get('scope', '') + '/vlan:' + str(int(vlan))
            if shaped.get('kind') == 'dhcp' and shaped.get('expires_at') and 'state' not in shaped:
                shaped['state'] = 'bound'
            try:
                rows = import_report('import.json', encode({'rows': [shaped]}))
            except ValueError as exc:
                warnings['invalid'] += 1
                if warnings['invalid'] <= 8:
                    say(f'{path.name}, строка {number}: {exc}')
                continue
            yield privacy.record(rows[0], administrative=True)
        if first and defaults['kind'] in KINDS and scope(defaults['scope']) and date(defaults['observed_at']):
            for row in import_report('import.json', encode({**defaults, 'rows': []})):
                yield privacy.record(row, administrative=True)


def private_key(path):
    with open(path, 'rb') as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('Файл ключа должен принадлежать пользователю и иметь права 0600.')
        key = file.read(65)
    if len(key) != 32:
        raise ValueError('Файл ключа должен содержать 32 случайных байта.')
    return key


def bundle(path):
    base = Path(__file__).parent
    if not (base / 'collector.py').is_file():
        raise ValueError('Сборка переносимого файла выполняется из исходников.')
    if path.exists():
        raise FileExistsError(path)
    with tempfile.TemporaryDirectory(prefix='.ghost-build-', dir=path.parent) as tmp:
        target = Path(tmp) / 'collector.pyz'
        with target.open('wb') as file:
            file.write(b'#!/usr/bin/env python3\n')
        with ZipFile(target, 'a', ZIP_DEFLATED, compresslevel=6) as archive:
            for name in (*BUNDLE, '__main__'):
                entry = ZipInfo(name + '.py', (2026, 1, 1, 0, 0, 0))
                entry.compress_type = ZIP_DEFLATED
                data = b'from collector import main\nraise SystemExit(main())\n' if name == '__main__' else (base / (name + '.py')).read_bytes()
                archive.writestr(entry, data)
        target.chmod(0o755)
        os.link(target, path)
    say(f'{path.name} · {path.stat().st_size} байт.', sys.stdout)


def account(frame, sockets, owners, coverage):
    counts, states = socket_summary(frame)
    sockets.update(counts)
    owners.update(states)
    for category, values in coverage_states(frame).items():
        coverage[category].update(values)


def measure(frame, output):
    for row in (*frame['source_status'], *frame['sections'].get('coverage', ())):
        key = row['category'], row['source']
        data = output.setdefault(key, {'category': key[0], 'source': key[1], 'statuses': set(), 'reasons': set(),
                                       'count': 0, 'excluded': 0, 'duration_ms': 0})
        data['statuses'].add(row['status'])
        if row.get('reason') not in ('', 'none', None):
            data['reasons'].add(row['reason'])
        for field in ('count', 'excluded', 'duration_ms'):
            data[field] += row.get(field, 0)


def table_rows(source_table):
    return [{**row, 'statuses': sorted(row['statuses']), 'reasons': sorted(row['reasons'])}
            for _, row in sorted(source_table.items())]


def print_table(measurements):
    say('Источник\tСтатус\tЗаписей\tИсключено\tПричина неполноты\tЧтение, мс')
    for row in table_rows(measurements):
        say('\t'.join((f"{row['category']} · {row['source']}", ', '.join(row['statuses']), str(row['count']),
                       str(row['excluded']), ', '.join(row['reasons']) or '—', str(row['duration_ms']))))


def output_owner(value):
    if value is None:
        return None
    if os.geteuid() != 0:
        raise ValueError('--export-owner доступен при явно привилегированном запуске.')
    if not re.fullmatch(r'[0-9]{1,10}:[0-9]{1,10}', value):
        raise ValueError('--export-owner ожидает числовые UID:GID.')
    owner = tuple(map(int, value.split(':')))
    if any(n >= 2**32 - 1 for n in owner):
        raise ValueError('UID или GID вне допустимого диапазона.')
    return owner


def export_preview(frame, admin_counts, privacy):
    sockets, owners = socket_summary(frame)
    measurements = {}
    measure(frame, measurements)
    return {'очищенные_наблюдения': len(frame['facts']) + len(frame['deep_observations']),
            'административные_записи': dict(admin_counts), 'обезличивание': bool(privacy.key),
            'имена_процессов_удалены': privacy.remove_processes,
            'категории': {name: {'записей': len(rows), 'примеры': rows[:3]}
                          for name, rows in frame['sections'].items()},
            'socket_counts': sockets, 'process_attribution': dict(owners), **coverage_summary(coverage_states(frame)),
            'source_table': table_rows(measurements),
            'состояния_источников': {state: sum(row['status'] == state for row in frame['source_status'])
                                   for state in ('available', 'empty', 'error', 'unavailable', 'not_provided')}}


def policy_report(path):
    with path.open('rb') as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError('Административный отчёт о политике превышает 1 МиБ.')
    report = decode(raw)
    if not isinstance(report, dict) or set(report) != {'category', 'observed_at', 'rows'}:
        raise ValueError('Ожидаются category, observed_at и rows.')
    category, at, fields = (report[key] for key in ('category', 'observed_at', 'rows'))
    if category not in ('firewall', 'network_policy', 'diagnostics', 'veyon') or not isinstance(fields, list):
        raise ValueError('Неизвестный тип административного отчёта.')
    timestamp(at)
    if not all(isinstance(row, dict) and not row.keys() & {'source', 'time', 'confidence', 'limitations'} for row in fields):
        raise ValueError('Строки отчёта должны содержать только разрешённые поля категории.')
    if category == 'veyon' and any(row.get('type') != 'lab' for row in fields):
        raise ValueError('В отчёте Veyon допускаются только результаты лабораторных проверок.')
    source = 'Veyon lab' if category == 'veyon' else 'Administrative report'
    rows = [record(source, at, row, 'administrator', 'inferred') for row in fields]
    verify_section(category, rows)
    return category, rows


def policy_stream(path, privacy, warnings):
    if not path.is_file() or path.stat().st_size > MAX_JSONL:
        raise ValueError('Поток отчёта о политике должен быть обычным файлом до 64 МиБ.')
    with path.open(encoding='utf-8-sig') as file:
        for row in jsonl(file):
            if set(row) != {'category', 'source', 'observed_at', 'scope', 'value'}:
                raise ValueError('Строка политики должна содержать category, source, observed_at, scope и value.')
            category, source, at, segment, values = (row[key] for key in ('category', 'source', 'observed_at', 'scope', 'value'))
            if (category not in ('firewall', 'network_policy', 'diagnostics', 'veyon')
                    or not valid_fields(category, values)
                    or category == 'veyon' and values.get('type') != 'lab'
                    or not scope(segment) or not date(at) or not isinstance(source, str)
                    or not re.fullmatch(r'[A-Za-z0-9_.-]{1,60}', source)):
                warnings['invalid_policy'] += 1
                continue
            masked = privacy.sections({category: [values]})[category][0]
            row = observation('policy_report', 'Отчёт · ' + source, at, segment,
                              {'record_category': category, 'provenance': 'administrator', 'value': masked})
            yield privacy.record(row, administrative=True)


def capture(args, mode):
    if args.third_party and not args.authorized:
        raise ValueError('Для сторонней сети укажите явное разрешение владельца (--authorized).')
    if not args.preview and args.output is None:
        raise ValueError('Укажите выходной архив через -o.')
    if args.output and args.output.exists() and not args.preview:
        raise FileExistsError(args.output)
    if args.key_file and not (args.redact or args.third_party):
        raise ValueError('--key-file используется вместе с --redact.')
    key = private_key(args.key_file) if args.key_file else secrets.token_bytes(32) if args.redact or args.third_party else None
    privacy = Privacy(key, args.strip_processes)
    meta = {'network': args.network or secrets.token_hex(12), 'origin': args.origin or secrets.token_hex(12),
            'privacy': 'masked' if key else 'local', 'mask_id': privacy.mask_id}
    identity(meta)
    if args.report_time:
        timestamp(args.report_time)
    owner = output_owner(args.export_owner)
    if args.max and args.target:
        raise ValueError('Режим MAX пассивный. Для согласованных проверок используйте snapshot --target отдельно.')
    if not args.max and (args.journal or args.session_context):
        raise ValueError('--journal и --session-context используются с --max.')
    session = read_context(args.session_context) if args.session_context else None
    if (args.target or args.policy_report) and not args.authorized:
        raise ValueError('Диагностика и отчёты о сетевых политиках требуют --authorized.')
    targets = [endpoint(value, {'http', 'https', 'tcp'}) for value in args.target]
    streams = [path for path in args.policy_report if path.suffix.casefold() in ('.jsonl', '.ndjson')]
    supplied_policy = [policy_report(path) for path in args.policy_report if path not in streams]
    start = time.monotonic()
    stop = threading.Event()
    signals = {signum: signal.signal(signum, lambda *_: stop.set()) for signum in (signal.SIGINT, signal.SIGTERM)}
    counts, warnings, seen, admin_sources = Counter(), Counter(), set(), {}
    last_journal = None

    def admin():
        for number, path in enumerate((*args.report, *streams), 1):
            say(f'Читаю предоставленный отчёт {number}.')
            started = time.monotonic()
            excluded = sum(warnings.values())
            accepted = 0
            rows = policy_stream(path, privacy, warnings) if path in streams else record_stream(path, args, privacy, warnings)
            for row in rows:
                if row['id'] not in seen:
                    seen.add(row['id'])
                    key = row.get('topic', row['kind']) if row['kind'] == 'source_status' else row.get('record_category', row['kind'])
                    category = 'router' if key == 'router_empty' else key
                    count = int(row['kind'] not in ('source_status', 'router_empty'))
                    counts[category] += count
                    entry = admin_sources.setdefault((category, row['source']), {'category': category, 'source': row['source'],
                        'status': 'empty', 'count': 0, 'time': row['time'], 'reason': ''})
                    accepted += count
                    entry['count'] += count
                    if entry['count']:
                        entry['status'] = 'available'
                    if timestamp(row['time']) > timestamp(entry['time']):
                        entry['time'] = row['time']
                    yield row
                else:
                    warnings['duplicate'] += 1
            admin_sources['admin_input', str(number)] = {
                'category': 'admin_input', 'source': f'Отчёт {number}', 'status': 'available' if accepted else 'empty',
                'count': accepted, 'time': utc(), 'reason': '', 'excluded': sum(warnings.values()) - excluded,
                'duration_ms': round((time.monotonic() - started) * 1000),
            }

    def snapshot(number):
        nonlocal last_journal
        say(f'Снимок {number}. Читаю локальные источники.')
        window = None
        if args.journal:
            until = int(time.time())
            window = (last_journal if last_journal is not None else until - 300, until)
            last_journal = until
        raw = gather(lambda label: say('  ' + label), maximal=args.max, session=session, journal_since=window)
        sections = raw['sections']
        if targets:
            for index, target in enumerate(targets, 1):
                say(f'  Проверяю согласованную цель target-{index}.')
                sections['diagnostics'].extend(diagnose(target, index, sections, utc()))
            coverage = sections['coverage']
            coverage[:] = [row for row in coverage if row['source'] != 'Network diagnostic']
            coverage.append(record('Network diagnostic', raw['time'], {'category': 'diagnostics',
                                   'status': 'available', 'count': len(sections['diagnostics']),
                                   'reason': 'none'}, 'coverage'))
        for category, rows in supplied_policy:
            sections[category].extend(row for row in rows if timestamp(row['time']) <= timestamp(raw['time']))
            if rows:
                sections['coverage'].append(record(rows[0]['source'], raw['time'], {'category': category,
                    'status': 'available' if timestamp(rows[0]['time']) <= timestamp(raw['time']) else 'empty',
                    'count': sum(timestamp(row['time']) <= timestamp(raw['time']) for row in rows),
                    'reason': 'none'}, 'coverage', 'inferred'))
        data = privacy.frame(raw, counts.keys(), admin_sources.values())
        for row in data['source_status']:
            say(f"  {row['category']} · {row['source']} · {row['status']} · {row['count']}"
                + (f" · {row['reason']}" if row['reason'] else ''))
        for row in data['sections'].get('coverage', ()):
            say(f"  {row['category']} · {row['source']} · {row['status']} · {row['count']} · {row['reason']}")
        extra = sum(map(len, data['sections'].values()))
        say(f"Записей в снимке: {len(data['facts']) + len(data['deep_observations'])}.")
        say(f'Записей по сетевым политикам и охвату: {extra}.')
        sockets, _ = socket_summary(data)
        if sockets:
            say(f"TCP/UDP · строк источника: {sockets['source_rows']} · сохранено уникальных привязок: "
                f"{sockets['exported_bindings']} · исключено строк: {sockets['excluded_rows']} "
                f"(повторы {sockets['duplicates']}, неподдерживаемые {sockets['excluded_invalid']}, "
                f"предел {sockets['excluded_limit']}).")
        return data

    try:
        if args.preview:
            for _ in admin():
                pass
            data = snapshot(1)
            result = export_preview(data, counts, privacy)
            result['предупреждения_импорта'] = dict(warnings)
            if args.max:
                measures = {}
                measure(data, measures)
                print_table(measures)
            say(json.dumps(result, ensure_ascii=False, indent=2), sys.stdout)
            return
        limits = LIMITS[:]
        if key:
            limits.append('IPv4-псевдонимы имеют вид ip4~xxxxxxxx. Маски и длины префиксов сохранены.')
        if args.max:
            limits.append('MAX: счётчики ядра и журнальные агрегаты относятся к точке сбора. Привязка владельца требует явного UID источника.')
        writer = CaptureWriter(args.output, meta, mode, limits, indexed=True, owner=owner)
        with writer.open(), tempfile.TemporaryFile() as events:
            writer.administrative(admin())
            if warnings:
                limits.append('Административные записи: ' + ', '.join(f'{key}={value}' for key, value in warnings.items()))
            previous = None
            policy_observations = 0
            sockets, owners = Counter(), Counter()
            coverage = defaultdict(set)
            measurements = {}
            schedule = time.monotonic()
            deadline = schedule + (args.duration if mode == 'watch' else 0)
            while True:
                data = snapshot(len(writer.frames) + 1)
                try:
                    event = encode(changes(previous, data)) + b'\n' if previous is not None else b''
                    writer.reserve_events(events.tell(), event)
                    writer.snapshot(data)
                except ValueError as exc:
                    if not writer.frames or mode != 'watch':
                        raise
                    limits.append(str(exc))
                    say(str(exc))
                    break
                policy_observations += sum(len(rows) for name, rows in data['sections'].items() if name != 'coverage')
                account(data, sockets, owners, coverage)
                measure(data, measurements)
                events.write(event)
                previous = data
                if mode == 'snapshot' or stop.is_set() or time.monotonic() >= deadline:
                    break
                schedule += args.interval
                now = time.monotonic()
                if schedule < now:
                    schedule = now + args.interval
                if schedule >= deadline:
                    stop.wait(max(0., deadline - now))
                    break
                if stop.wait(max(0., schedule - now)):
                    break
            if stop.is_set():
                limits.append('Сбор остановлен пользователем. Завершённые снимки сохранены.')
            events.seek(0)
            writer.changes(decode(line) for line in events)
        own = resource.getrusage(resource.RUSAGE_SELF)
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        summary = coverage_summary(coverage)
        if summary['uncollected_categories']:
            say('Категории без данных · ' + ', '.join(
                f"{name} ({', '.join(states)})" for name, states in summary['uncollected_categories'].items()))
        if args.max:
            print_table(measurements)
        result = {'archive': args.output.name, 'bytes': args.output.stat().st_size, 'frames': len(writer.frames),
                  'observations': sum(frame['records'] for frame in writer.frames), 'admin': writer.admin_count,
                  'policy_observations': policy_observations,
                  'socket_counts': dict(sockets), 'process_attribution': dict(owners), **summary,
                  'source_table': table_rows(measurements),
                  'seconds': round(time.monotonic() - start, 3),
                  'peak_rss_kib': own.ru_maxrss,
                  'cpu_seconds': round(own.ru_utime + own.ru_stime, 3),
                  'cpu_total_seconds': round(own.ru_utime + own.ru_stime + children.ru_utime + children.ru_stime, 3),
                  'peak_child_rss_kib': children.ru_maxrss}
        say(json.dumps(result, ensure_ascii=False), sys.stdout)
    finally:
        for signum, handler in signals.items():
            signal.signal(signum, handler)


def main(argv=None):
    if sys.version_info < (3, 10):
        say('Требуется Python 3.10+.')
        return 2
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', action='version', version='GHOST Collector 6.1')
    sub = parser.add_subparsers(dest='operation', required=True)
    for mode in ('snapshot', 'watch'):
        command = sub.add_parser(mode, help='сбор локальных наблюдений')
        command.add_argument('-o', '--output', type=Path)
        command.add_argument('--network', help='постоянный технический ID исследования')
        command.add_argument('--origin', help='постоянный технический ID точки сбора')
        command.add_argument('--redact', action='store_true')
        command.add_argument('--strip-processes', action='store_true')
        command.add_argument('--key-file', type=Path)
        command.add_argument('--preview', action='store_true')
        command.add_argument('--third-party', action='store_true')
        command.add_argument('--authorized', action='store_true')
        command.add_argument('--max', action='store_true', help='расширенные пассивные данные для локального анализа')
        command.add_argument('--journal', action='store_true', help='собирать только агрегаты разрешённых сетевых журналов')
        command.add_argument('--session-context', type=Path, help='разрешённый JSON из команды session-context')
        command.add_argument('--export-owner', help='числовые UID:GID получателя архива при запуске от root')
        command.add_argument('--report', action='append', type=Path, default=[])
        command.add_argument('--report-kind', choices=sorted(KINDS))
        command.add_argument('--report-scope')
        command.add_argument('--report-time')
        command.add_argument('--policy-report', action='append', type=Path, default=[],
                             help='утверждённый администратором нормализованный JSON')
        command.set_defaults(target=[])
        if mode == 'snapshot':
            command.add_argument('--target', action='append', default=[],
                                 help='отдельно проверить согласованный http(s)://хост или tcp://хост:порт')
        if mode == 'watch':
            command.add_argument('--duration', type=int, required=True, help='секунд')
            command.add_argument('--interval', type=int, required=True, help='секунд')
    check = sub.add_parser('inspect', help='проверить архив и показать сводку без исходных адресов')
    check.add_argument('archive', type=Path)
    merge = sub.add_parser('merge', help='объединить совместимые архивы')
    merge.add_argument('-o', '--output', type=Path, required=True)
    merge.add_argument('archives', type=Path, nargs='+')
    merge.add_argument('--export-owner', help='числовые UID:GID получателя архива при запуске от root')
    session = sub.add_parser('session-context', help='экспортировать признаки прокси из текущего сеанса')
    session.add_argument('-o', '--output', type=Path, required=True)
    build = sub.add_parser('bundle', help='собрать один переносимый файл .pyz')
    build.add_argument('-o', '--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.operation == 'inspect':
            say(json.dumps(inspect(args.archive), ensure_ascii=False, indent=2), sys.stdout)
        elif args.operation == 'bundle':
            bundle(args.output)
        elif args.operation == 'session-context':
            write_context(args.output, BoundedSources())
        elif args.operation == 'merge':
            if args.output.exists():
                raise FileExistsError(args.output)
            writer = combine(args.output, args.archives, indexed=True, owner=output_owner(args.export_owner))
            say(f'Сохранено снимков: {len(writer.frames)}. Архив: {args.output.stat().st_size} байт.', sys.stdout)
        else:
            if len(args.report) > 32 or len(args.policy_report) > 8:
                raise ValueError('Допустимо 32 отчёта об инфраструктуре и восемь отчётов о политиках.')
            if len(args.target) > 8:
                raise ValueError('Укажите не более восьми согласованных целей.')
            if args.operation == 'watch' and (not 1 <= args.interval <= args.duration <= 86400
                                               or (args.duration - 1) // args.interval + 1 > MAX_FRAMES):
                raise ValueError('Укажите период до 24 часов и интервал от 1 секунды, не больше 256 снимков.')
            capture(args, args.operation)
    except (OSError, ValueError, TypeError, UnicodeError, csv.Error, RecursionError) as exc:
        say(f'GHOST Collector: {exc}')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
