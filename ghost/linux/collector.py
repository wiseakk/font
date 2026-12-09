#!/usr/bin/env python3
"""GHOST Collector. Portable passive Linux capture, without GUI, Ollama or ESP."""
import argparse
from collections import Counter
import csv
import json
import os
from pathlib import Path
import resource
import secrets
import signal
import stat
import sys
import tempfile
import threading
import time
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from diagnostics import diagnose, endpoint
from ghost_archive import Capture, CaptureWriter, MAX_FRAMES, combine, changes, decode, encode, identity, timestamp, utc
from ghost_archive import verify_section
from import_wizard import infer_mapping, normalize
from infrastructure import KINDS, clean, date, import_report, scope
from portable_sources import Privacy, gather
from policy_records import record

LIMITS = [
    'Пассивная выборка локальных системных источников. Полного состава сети она не устанавливает.',
    'Сетевые запросы выполняются только для явно согласованных целей отдельной диагностики.',
    'Имена пользователей, имена устройств из файлов и объявлений, параметры процесса и данные аутентификации не экспортируются.',
    'Неизвестный владелец сокета и непрочитанный источник остаются неизвестными; область привязки не доказывает доступность.',
    'Один источник ограничен 6 МиБ и четырьмя секундами. Один снимок — 8 МиБ, один архив — 96 МиБ и 256 снимков.',
]
BUNDLE = ('collector', 'ghost_archive', 'portable_sources', 'ghost', 'local_sources', 'intelligence', 'wire',
          'infrastructure', 'import_wizard', 'policy_records', 'network_sources', 'firewall_sources', 'veyon_sources',
          'diagnostics')
MAX_CSV = 32 * 1024 * 1024
MAX_JSON = 8 * 1024 * 1024


def say(message, file=sys.stderr):
    print(message, file=file, flush=True)


def inspect(path):
    capture = Capture(path).validate()
    info = capture.manifest
    counts = Counter()
    categories = Counter()
    for entry in info['frames']:
        frame = capture.frame(entry['number'])
        for row in frame['source_status']:
            counts[row['status']] += 1
        categories.update({name: len(rows) for name, rows in frame['sections'].items()})
    return {'version': info['version'], 'identity': info['identity'], 'created': info['created'],
            'frames': info['frames'], 'administrative_records': info['administrative_records'],
            'changes': info['events'], 'source_status': dict(counts), 'categories': dict(categories),
            'bytes': capture.path.stat().st_size,
            'limits': info['limits']}


def record_stream(path, args, privacy, warnings):
    file_size = path.stat().st_size
    if not path.is_file() or file_size > MAX_CSV:
        raise ValueError(f'{path.name}: нужен обычный файл до 32 МиБ.')
    defaults = {'kind': args.report_kind or '', 'scope': args.report_scope or '',
                'observed_at': args.report_time or '', 'source': clean(path.stem, 60)}
    with path.open(encoding='utf-8-sig', newline='') as file:
        if path.suffix.casefold() == '.json':
            if file_size > MAX_JSON:
                raise ValueError(f'{path.name}: для отчёта свыше 8 МиБ используйте потоковый CSV или TSV.')
            data = json.load(file)
            if isinstance(data, dict):
                for key in defaults:
                    defaults[key] = data.get(key) or defaults[key]
                for key, kind in [('rows', ''), ('clients', 'router'), ('leases', 'dhcp'), ('neighbors', 'lldp'),
                                  ('entries', ''), ('devices', 'inventory')]:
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
            raise ValueError(f'{path.name}: поддерживаются CSV, TSV и JSON.')
        if len(header) > 80 or len(set(header)) != len(header):
            raise ValueError(f'{path.name}: ожидаются уникальные колонки, не более 80.')
        mapping = infer_mapping(header)
        first = True
        for number, row in enumerate(incoming, 1):
            first = False
            if None in row:
                raise ValueError(f'{path.name}, строка {number}: число полей не совпало с заголовком.')
            shaped = normalize(row, mapping)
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


def export_preview(frame, admin_counts, privacy):
    return {'очищенные_наблюдения': len(frame['facts']) + len(frame['deep_observations']),
            'административные_записи': dict(admin_counts), 'обезличивание': bool(privacy.key),
            'имена_процессов_удалены': privacy.remove_processes,
            'категории': {name: {'записей': len(rows), 'примеры': rows[:3]}
                          for name, rows in frame['sections'].items()},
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
    if (args.target or args.policy_report) and not args.authorized:
        raise ValueError('Диагностика и отчёты о сетевых политиках требуют --authorized.')
    targets = [endpoint(value, {'http', 'https', 'tcp'}) for value in args.target]
    supplied_policy = [policy_report(path) for path in args.policy_report]
    start = time.monotonic()
    stop = threading.Event()
    signals = {signum: signal.signal(signum, lambda *_: stop.set()) for signum in (signal.SIGINT, signal.SIGTERM)}
    counts, warnings, seen, admin_sources = Counter(), Counter(), set(), {}

    def admin():
        for path in args.report:
            say('Читаю предоставленный отчёт ' + path.name)
            for row in record_stream(path, args, privacy, warnings):
                if row['id'] not in seen:
                    seen.add(row['id'])
                    key = row.get('topic', row['kind']) if row['kind'] == 'source_status' else row['kind']
                    category = 'router' if key == 'router_empty' else key
                    count = int(row['kind'] not in ('source_status', 'router_empty'))
                    counts[category] += count
                    entry = admin_sources.setdefault((category, row['source']), {'category': category, 'source': row['source'],
                        'status': 'empty', 'count': 0, 'time': row['time'], 'reason': ''})
                    entry['count'] += count
                    if entry['count']:
                        entry['status'] = 'available'
                    if timestamp(row['time']) > timestamp(entry['time']):
                        entry['time'] = row['time']
                    yield row
                else:
                    warnings['duplicate'] += 1

    def snapshot(number):
        say(f'Снимок {number}. Читаю локальные источники.')
        raw = gather(lambda label: say('  ' + label))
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
        return data

    try:
        if args.preview:
            for _ in admin():
                pass
            data = snapshot(1)
            result = export_preview(data, counts, privacy)
            result['предупреждения_импорта'] = dict(warnings)
            say(json.dumps(result, ensure_ascii=False, indent=2), sys.stdout)
            return
        limits = LIMITS[:]
        if key:
            limits.append('Адреса и MAC заменены псевдонимами. Сохраняются семейство, длина префикса и логическая принадлежность диапазону.')
        writer = CaptureWriter(args.output, meta, mode, limits)
        with writer.open():
            writer.administrative(admin())
            if warnings:
                limits.append('Административные записи: ' + ', '.join(f'{key}={value}' for key, value in warnings.items()))
            previous, events = None, []
            policy_observations = 0
            schedule = time.monotonic()
            deadline = schedule + (args.duration if mode == 'watch' else 0)
            while True:
                data = snapshot(len(writer.frames) + 1)
                try:
                    writer.snapshot(data)
                except ValueError as exc:
                    if not writer.frames or mode != 'watch':
                        raise
                    limits.append(str(exc))
                    say(str(exc))
                    break
                policy_observations += sum(len(rows) for name, rows in data['sections'].items() if name != 'coverage')
                if previous is not None:
                    events.append(changes(previous, data))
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
            writer.changes(events)
        own = resource.getrusage(resource.RUSAGE_SELF)
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        result = {'archive': args.output.name, 'bytes': args.output.stat().st_size, 'frames': len(writer.frames),
                  'observations': sum(frame['records'] for frame in writer.frames), 'admin': writer.admin_count,
                  'policy_observations': policy_observations,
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
    build = sub.add_parser('bundle', help='собрать один переносимый файл .pyz')
    build.add_argument('-o', '--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.operation == 'inspect':
            say(json.dumps(inspect(args.archive), ensure_ascii=False, indent=2), sys.stdout)
        elif args.operation == 'bundle':
            bundle(args.output)
        elif args.operation == 'merge':
            if args.output.exists():
                raise FileExistsError(args.output)
            writer = combine(args.output, args.archives)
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
