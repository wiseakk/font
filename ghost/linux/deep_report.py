"""Reproducible coverage, application grouping and interpretation rules."""
from collections import defaultdict
from datetime import datetime
import ipaddress

from address_labels import numeric_address
from infrastructure import ROLES, observation

LOCAL_KINDS = {'self', 'gateway', 'neighbor', 'local_name', 'advertisement', 'linux_fdb', 'linux_lldp'}
ADMIN_KINDS = {'router': 'Список клиентов маршрутизатора', 'dhcp': 'Таблица аренд DHCP',
               'lldp': 'Отчёт LLDP', 'switch': 'Таблица коммутатора', 'inventory': 'Инвентарь'}
RULES = {
    'address_families': 'IPv4 и IPv6 на одном интерфейсе описывают два семейства адресов. Эти данные не устанавливают сегментацию, VLAN или изоляцию.',
    'host_role': 'Сокеты показывают привязки приложений в Linux. Их наличие само по себе не подтверждает серверную роль компьютера.',
    'topology': 'Настроенный маршрут описывает выбор следующего узла. Физическое подключение требует независимых данных о портах и связях.',
    'port_reuse': 'Повторяющийся порт может быть привязан к разным адресам, семействам или процессам. Это не признак динамического протокола.',
    'privacy': 'Обезличивание скрывает исходные адреса в запросе к модели. Оно не означает, что в локальном отчёте отсутствуют IP.',
    'coverage': 'Счётчики относятся к видимым источникам в момент наблюдения. Полное число устройств и текущая доступность вне этой выборки не установлены.',
}


def instant(value):
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00')) if value else None
    except (ValueError, AttributeError):
        return None


def current_observations(rows, kinds):
    """Select the latest export per source, scope and report kind."""
    batches = defaultdict(list)
    for row in rows:
        kind = ('router' if row['kind'] == 'router_empty' else row.get('topic')
                if row['kind'] == 'source_status' and row.get('status') == 'available' else row['kind'])
        if row['kind'] == 'dhcp' and not any(row.get(field) for field in ('ip', 'mac', 'asset')):
            # Resolver and gateway parameters from the local DHCP client do not describe a lease roster.
            continue
        if kind in kinds:
            batches[kind, row['source'], row['scope']].append(row)
    for (kind, source, segment), records in batches.items():
        valid = [(when, row) for row in records if (when := instant(row['time'])) is not None]
        if valid:
            latest = max(when for when, _ in valid)
            yield kind, source, segment, latest, [row for when, row in valid if when == latest]


def categorize(report, node_by_ref):
    rows = list(report['evidence'].values())
    reference = instant(report['time'])
    sets = {key: {} for key in ('local', 'router', 'lease', 'lease_without_expiry', 'active', 'unidentified')}
    reports = []
    counted = {device['id'] for device in report['devices'] if device['counted']}

    def add(key, row, require_identity=True):
        node = node_by_ref.get(row['id'])
        if node and (node in counted or not require_identity):
            sets[key].setdefault(node, []).append(row['id'])

    for row in rows:
        if row['kind'] in LOCAL_KINDS:
            add('local', row)
        states = row.get('state', '').split(',')
        if row['kind'] == 'neighbor' and row.get('linked') and row.get('mac') and 'REACHABLE' in states:
            add('active', row)
    for kind, source, segment, latest, records in current_observations(rows, ('router', 'dhcp')):
        devices = set()
        for row in records:
            node = node_by_ref.get(row['id'])
            if not node or node not in counted:
                continue
            devices.add(node)
            if kind == 'router':
                add('router', row)
                # Reports are historical. Only a recent explicit access point association qualifies.
                if (row.get('observed_association') and row.get('state') == 'active' and reference
                        and 0 <= (reference - latest).total_seconds() <= 300):
                    if not any(other.get('state') == 'inactive' and node_by_ref.get(other['id']) == node
                               for other in records):
                        add('active', row)
            elif row.get('state') in ('bound', 'active'):
                expiry = instant(row.get('expires_at'))
                if row.get('lease_indefinite') or (expiry and reference and expiry > reference):
                    add('lease', row)
                elif not expiry:
                    add('lease_without_expiry', row)
        reports.append({'kind': kind, 'source': source, 'scope': segment, 'time': latest.isoformat(),
                        'nodes': len(devices), 'rows': sum(r['kind'] in ('router', 'dhcp') for r in records),
                        'evidence': [r['id'] for r in records[:20]]})
    for device in report['devices']:
        if not device['counted']:
            sets['unidentified'][device['id']] = device['evidence'][:3]
    for node in sets['lease']:
        sets['lease_without_expiry'].pop(node, None)
    counts = {key: {'nodes': len(values), 'evidence': list(dict.fromkeys(
                  ref for refs in values.values() for ref in refs))[:20]} for key, values in sets.items()}
    for key in ('router', 'lease', 'lease_without_expiry', 'active'):
        for node, refs in sets[key].items():
            counts[key].setdefault('members', {})[node] = refs[:6]
    return counts, reports


def source_coverage(evidence, snapshot):
    summaries = {}
    for entry in evidence.values():
        topic = entry.get('topic') if entry['kind'] in ('source_status', 'unavailable') else entry['kind']
        status = entry.get('status') or ('unavailable' if entry['kind'] == 'unavailable' else 'available')
        key = entry['source'], entry['scope'], topic, status
        record = summaries.setdefault(key, {'source': entry['source'], 'scope': entry['scope'], 'topic': topic,
                                            'status': status, 'time': entry['time'], 'rows': 0, 'evidence': []})
        record['rows'] += 1
        if entry['time'] > record['time']:
            record['time'] = entry['time']
        if len(record['evidence']) < 6:
            record['evidence'].append(entry['id'])
        if entry['kind'] in ('source_status', 'unavailable'):
            record['reason'] = entry.get('detail', '')
    supplied = {row['topic'] for row in summaries.values()
                if row['source'].startswith('Отчёт · ') and row['status'] == 'available'}
    for topic, source in snapshot.get('sources', []):
        if not any(row['source'] == source and row['status'] == 'available' and row['topic'] == topic
                   for row in summaries.values()):
            summaries[source, '', topic] = {'source': source, 'scope': '', 'topic': topic, 'status': 'available',
                                              'time': snapshot['time'], 'rows': 0, 'evidence': []}
    for topic, label in ADMIN_KINDS.items():
        if topic not in supplied and not (topic == 'router' and 'router_empty' in supplied):
            summaries[label, '', topic, 'missing'] = {'source': label, 'scope': '', 'topic': topic, 'status': 'missing',
                                                       'time': '', 'rows': 0, 'evidence': [],
                                                       'reason': 'Административный отчёт не предоставлен.'}
    return sorted(summaries.values(), key=lambda row: (row['status'] != 'available', row['source'], row['topic'] or ''))


def enrich(report, by_evidence, sid, snapshot):
    from ghost import eligible_oui, oui_matches

    evidence = report['evidence']
    nodes = report['devices']
    node_by_ref = {ref: sid('N-', key) for ref, key in by_evidence.items()}
    counts, sources = categorize(report, node_by_ref)
    groups = [row for row in evidence.values() if row['kind'] == 'service_group']
    tunnels = [row for row in evidence.values() if row['kind'] == 'tunnel']
    local_apis = [row for row in evidence.values() if row['kind'] == 'application_api']
    signatures = {prefix for node in nodes for address in node['macs'] if (prefix := eligible_oui(address))}
    database, vendors = oui_matches(signatures) if signatures and not snapshot.get('portable') else (None, {})
    for node in nodes:
        rows = [evidence[ref] for ref in node['evidence']]
        manufacturers = {row['vendor'] for row in rows if row.get('vendor')}
        candidates = {vendors[prefix] for address in node['macs'] if (prefix := eligible_oui(address)) in vendors}
        for row in rows:
            if row['kind'] == 'vendor' and ': ' in row.get('detail', ''):
                candidates.add(row['detail'].split(': ', 1)[1])
        node['manufacturers'] = sorted(manufacturers) or sorted(candidates)
        node['manufacturer_basis'] = 'По административному отчёту' if manufacturers else (
            'Владелец префикса MAC по локальному реестру OUI' if candidates else '')
        if database and candidates and not manufacturers and not any(row['kind'] == 'vendor' for row in rows):
            owner = observation('vendor', str(database), report['time'], node['scope'],
                                {'detail': 'Владельцы префиксов MAC: ' + ', '.join(sorted(candidates))})
            evidence[owner['id']] = owner
            node['evidence'].append(owner['id'])
            rows.append(owner)
        node['sources'] = sorted({row['source'] for row in rows})
        node['last_observed'] = max((row['time'] for row in rows), default='')
        node['functions'] = [ROLES[role['role']] for role in node['roles'] if role['confidence'] == 'confirmed']
        if node['roles'][0]['role'] == 'self' and groups:
            node['functions'].append('Ядро показало привязки приложений')
        node['observed_active'] = counts['active'].get('members', {}).get(node['id'], [])
        node['lease_valid'] = counts['lease'].get('members', {}).get(node['id'], [])
    families = defaultdict(dict)
    for row in evidence.values():
        if row['kind'] == 'self_address':
            families[row['scope']].setdefault(ipaddress.ip_address(numeric_address(row['ip'])).version, row['id'])
    dual = [ref for vals in families.values() if len(vals) > 1 for ref in vals.values()]
    binds = defaultdict(set)
    bind_refs = defaultdict(set)
    for group in groups:
        for row in group['binds']:
            key = row['protocol'], row['port']
            binds[key].add(row['address'])
            bind_refs[key].add(group['id'])
    repeats = [ref for key, addresses in binds.items() if len(addresses) > 1 for ref in sorted(bind_refs[key])]
    routes = [e['id'] for e in evidence.values() if e['kind'] == 'gateway']
    known = counts['local']['nodes']
    host_services = len([g for g in groups if g['process']])
    rule_refs = {'address_families': dual, 'host_role': [row['id'] for row in groups], 'topology': routes,
                 'port_reuse': repeats, 'privacy': [], 'coverage': counts['local']['evidence']}
    rules = {key: {'text': value, 'applicable': bool(rule_refs[key]) or key in ('coverage', 'privacy'),
                  'evidence': list(dict.fromkeys(rule_refs[key]))[:12]} for key, value in RULES.items()}
    coverage = source_coverage(evidence, snapshot)
    missing = [row for row in coverage if row['status'] != 'available']
    availability = {
        'router': any(row['kind'] == 'router' for row in sources),
        'lease': any(row['kind'] == 'dhcp' for row in sources) or any(row['topic'] == 'local_dhcp' and
                 row['status'] == 'available' for row in coverage),
        'active': any(row['topic'] == 'neighbor' and row['source'] == 'ip -j neigh' and row['status'] == 'available'
                      for row in coverage) or any(row.get('observed_association') for row in evidence.values()),
    }
    count_text = lambda key: str(counts[key]['nodes']) if availability[key] else 'нет данных'
    count = report['counts']['known']
    sections = [
        {'id': 'overview', 'title': 'Краткое заключение', 'text': f'В общей выборке различимо узлов: {count}. '
         + ('Источники Linux в архиве' if snapshot.get('portable') else 'Источники этого Linux')
         + f' описывают {known} из них. Охват всей сети остаётся неизвестным.',
         'evidence': counts['local']['evidence']},
        {'id': 'devices', 'title': 'Обнаруженные устройства',
         'text': f'Клиенты по отчётам маршрутизатора: {count_text("router")}. Подтверждена действующая аренда: '
                 f'{count_text("lease")}. Признаки недавней активности: {count_text("active")}.',
         'evidence': (counts['router']['evidence'] + counts['lease']['evidence'] + counts['active']['evidence'])[:20]},
        {'id': 'topology', 'title': 'Устройство инфраструктуры',
         'text': ('Настроен маршрут через известный шлюз. ' if routes else 'Маршрут через шлюз в доступных сведениях не найден. ')
                 + ('На карте есть записи о физических связях или соседстве портов.' if any(
                    row['kind'] in ('declared_physical', 'lldp') for row in report['links']) else
                    'Физическую схему соединений по этим источникам установить нельзя.'), 'evidence': routes[:8]},
        {'id': 'services', 'title': 'Назначение известных служб',
         'text': f'У {host_services} групп привязок виден процесс. Область привязки показывает, где ядро слушает, '
                 'а доступность по сети зависит в том числе от настроек фильтрации.',
         'evidence': [row['id'] for row in groups if row['process']][:12]},
        {'id': 'observations', 'title': 'Интересные наблюдения',
         'text': ('Подтверждён тип туннельного или виртуального интерфейса. ' if tunnels else '') +
                 ('Есть повторяющиеся привязки одного порта на разных адресах. ' if repeats else '') +
                 ('Обнаружены расхождения между источниками.' if report['conflicts'] else
                  'Явных противоречий в доступных идентификаторах не обнаружено.'),
         'evidence': (dual + repeats + [row['id'] for row in tunnels])[:12]},
        {'id': 'unknown', 'title': 'Неизвестные сведения',
         'text': f'Без самостоятельной идентификации: {counts["unidentified"]["nodes"]} записей. '
                 + ('Часть источников отсутствует или недоступна. Причины перечислены в охвате.' if missing else
                    'Границы наблюдений перечислены в охвате.'), 'evidence': counts['unidentified']['evidence']},
    ]
    report['deep'] = {'counts': counts, 'client_reports': sources, 'services': [row['id'] for row in groups],
                      'local_apis': [row['id'] for row in local_apis],
                      'tunnels': [row['id'] for row in tunnels], 'sources': coverage, 'rules': rules,
                      'sections': sections, 'availability': availability}
