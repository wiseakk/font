"""Deterministic, scoped infrastructure inventory from authorized observations."""
import csv
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import re
import unicodedata

from address_labels import ipv4_label, is_pseudonym, numeric_address

from intelligence import default_route, field, gateway, neighbor_link

MAX_IMPORT = 512 * 1024
MAX_ROWS = 1500
KINDS = {'dhcp', 'router', 'switch', 'lldp', 'inventory', 'ap'}
ROLES = {
    'self': 'Собственный компьютер', 'gateway': 'Маршрутизатор или шлюз',
    'switch': 'Коммутатор', 'ap': 'Точка доступа', 'server': 'Сервер',
    'workstation': 'Рабочая станция', 'mobile': 'Мобильное устройство',
    'printer': 'Принтер', 'other': 'Другое сетевое устройство', 'unknown': 'Неизвестный узел',
}
CERTAINTY = {'confirmed': 'Подтверждено в источнике', 'inferred': 'Вывод по нескольким признакам',
             'declared': 'Заявлено в отчёте', 'unknown': 'Роль не установлена'}
CAPABILITIES = {'bridge': 'switch', 'router': 'gateway', 'wlan': 'ap', 'station': 'workstation'}
SERVICE_ROLES = {'_ipp._tcp': 'printer', '_ipps._tcp': 'printer', '_printer._tcp': 'printer',
                 '_smb._tcp': 'server', '_nfs._tcp': 'server', '_ldap._tcp': 'server'}


def clean(value, size=120):
    if not isinstance(value, str):
        return ''
    # Drop controls and bidi overrides. All remaining text is untrusted display data.
    return ''.join(c for c in value if not unicodedata.category(c).startswith('C')).strip()[:size]


def sid(prefix, value):
    body = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
    return prefix + hashlib.sha256(body.encode()).hexdigest()[:16]


def ip(value, allow_pseudonym=False):
    value = clean(value, 80).split('%', 1)[0]
    if allow_pseudonym and is_pseudonym(value):
        return value
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return ''
    return str(address) if not address.is_unspecified and not address.is_multicast and str(address) != '255.255.255.255' else ''


def mac(value):
    value = clean(value, 24).lower().replace('-', ':')
    if not re.fullmatch(r'(?:[\da-f]{2}:){5}[\da-f]{2}', value) or value == '00:00:00:00:00:00':
        return ''
    return value if not int(value[:2], 16) & 1 else ''


def date(value):
    value = clean(value, 32)
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return ''
    return value if parsed.tzinfo is not None else ''


def scope(value):
    value = clean(value, 64)
    return value if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}', value) else ''


def observation(kind, source, at, segment, attrs):
    result = {'kind': kind, 'source': source, 'time': at, 'scope': segment, **attrs}
    return {'id': sid('E-', result), **result}


def node_fields(row, prefix=''):
    def get(key, size=120):
        return clean(row.get(prefix + key), size)

    role = get('role', 20)
    values = row.get(prefix + 'capabilities')
    items = values[:12] if isinstance(values, list) else re.split(r'[, ]+', get('capabilities', 100))
    capabilities = {CAPABILITIES[item] for raw in items if (item := clean(raw, 30)) in CAPABILITIES}
    return {
        'ip': ip(get('ip', 80)), 'mac': mac(get('mac', 24)), 'asset': get('asset', 60),
        'name': get('name', 100),
        'vendor': get('vendor', 100),
        'role': role if role in ROLES and role not in ('self', 'unknown') else '',
        'capabilities': sorted(capabilities),
        'service': get('service', 64).lower().split('.local', 1)[0],
    }


def import_report(filename, content):
    """JSON envelope or UTF-8 CSV with a per-row kind, scope and observed_at."""
    if len(content) > MAX_IMPORT:
        raise ValueError('Файл больше 512 КиБ.')
    label = clean(Path(filename).name, 80) or 'report'
    text = content.decode('utf-8-sig')
    if label.lower().endswith('.csv'):
        source_rows = list(csv.DictReader(io.StringIO(text)))
        envelope = {}
    elif label.lower().endswith('.json'):
        envelope = json.loads(text)
        if not isinstance(envelope, dict) or not isinstance(envelope.get('rows'), list):
            raise ValueError('JSON должен содержать объект и массив rows.')
        source_rows = envelope['rows']
    else:
        raise ValueError('Поддерживаются только файлы CSV и JSON.')
    if len(source_rows) > MAX_ROWS:
        raise ValueError('В отчёте больше 1500 строк.')
    kind_override = envelope.get('kind')
    records = {}
    if not source_rows and kind_override in ('router', 'dhcp', 'lldp', 'switch', 'inventory'):
        segment, at = scope(envelope.get('scope')), date(envelope.get('observed_at'))
        if not segment or not at:
            raise ValueError('Для пустого отчёта нужны scope и observed_at с часовым поясом.')
        source = 'Отчёт · ' + (clean(envelope.get('source'), 60) or label)
        kind = 'router_empty' if kind_override == 'router' else 'source_status'
        return [observation(kind, source, at, segment, {'topic': kind_override, 'status': 'available',
                                                       'detail': 'Источник предоставил пустой список.'})]
    for number, row in enumerate(source_rows, 1):
        if not isinstance(row, dict):
            raise ValueError(f'Строка {number} должна быть объектом.')
        kind = clean(kind_override or row.get('kind'), 20)
        segment = scope(envelope.get('scope') or row.get('scope'))
        at = date(envelope.get('observed_at') or row.get('observed_at'))
        if kind not in KINDS or not segment or not at:
            raise ValueError(f'Строка {number}: нужны корректные kind, scope и observed_at с часовым поясом.')
        source = 'Отчёт · ' + (clean(envelope.get('source') or row.get('source'), 60) or label)
        attrs = node_fields(row)
        if kind == 'ap':
            attrs['role'] = attrs['role'] or 'ap'
        if not any(attrs[key] for key in ('ip', 'mac', 'asset')):
            raise ValueError(f'Строка {number}: нужен корректный IP, MAC или административный asset.')
        state = clean(row.get('state'), 16).lower()
        if kind in ('router', 'dhcp') and state in ('active', 'inactive', 'expired', 'offered', 'bound'):
            attrs['state'] = state
        if kind == 'dhcp':
            attrs['expires_at'] = date(row.get('expires_at'))
            if row.get('lease_indefinite') is True:
                attrs['lease_indefinite'] = True
        if kind == 'router' and row.get('observed_association') is True:
            attrs['observed_association'] = True
        relation = ''
        if kind in ('switch', 'lldp', 'inventory'):
            attrs['port'] = clean(row.get('port'), 40)
            attrs['peer_port'] = clean(row.get('peer_port'), 40)
            peer = node_fields(row, 'peer_')
            if any(peer[key] for key in ('ip', 'mac', 'asset')):
                attrs['peer'] = peer
                if kind in ('switch', 'lldp'):
                    relation = kind
                elif row.get('relation') == 'physical' and attrs['port'] and attrs['peer_port']:
                    relation = 'physical'
                if relation:
                    attrs['relation'] = relation
        record = observation(kind, source, at, segment, attrs)
        records.setdefault(record['id'], record)
    return list(records.values())


def linux_observations(snapshot):
    at = clean(snapshot.get('time'), 32)
    self_record = observation('self', 'Сборщик Linux', at, 'self', {})
    records = [self_record]
    for fact in snapshot.get('facts', []):
        kind = fact['kind']
        source = clean(fact['source'])
        observed = clean(fact['time'], 32)
        via = clean(fact['via'], 60)
        segment = scope('if:' + via) if via else None
        segment = segment or 'linux-unscoped'
        entity = clean(fact['entity'], 190)
        detail = clean(fact['detail'], 280)
        addr = ip(entity.split('/')[0] if kind == 'address' else entity, allow_pseudonym=True)
        if fact['confidence'] == 'unknown':
            records.append(observation('unavailable', source, observed, segment, {'topic': kind, 'detail': detail}))
            continue
        if kind == 'interface':
            records.append(observation('interface_parameter', source, observed, segment,
                                       {'topic': entity, 'detail': detail}))
        elif kind == 'address':
            if addr and (is_pseudonym(addr) or not ipaddress.ip_address(addr).is_loopback):
                records.append(observation('self_address', source, observed, segment, {'ip': addr, 'detail': entity}))
        elif kind == 'neighbor' and addr:
            attrs = {'ip': addr, 'mac': mac(field(fact, 'MAC')) if neighbor_link(fact) else '',
                     'state': clean(field(fact, 'NUD'), 40), 'linked': neighbor_link(fact)}
            if source == '/etc/hosts':
                attrs['name'] = clean(field(fact, 'name'), 100)
            records.append(observation('local_name' if source == '/etc/hosts' else 'neighbor',
                                       source, observed, segment, attrs))
        elif kind == 'route' and default_route(fact) and gateway(fact):
            records.append(observation('gateway', source, observed, segment,
                                       {'ip': ip(gateway(fact), allow_pseudonym=True), 'detail': detail}))
        elif kind == 'segment':
            try:
                network = ipaddress.ip_network(numeric_address(entity), strict=False)
            except ValueError:
                continue
            prefix = f'{ipv4_label(network.network_address)}/{network.prefixlen}' if is_pseudonym(entity) else str(network)
            records.append(observation('prefix', source, observed, segment, {'prefix': prefix}))
        elif kind == 'advertisement' and addr and field(fact, 'service'):
            records.append(observation('advertisement', source, observed, segment,
                                       {'ip': addr, 'service': clean(field(fact, 'service'), 64),
                                        'name': clean(field(fact, 'host'), 100), 'detail': detail}))
        elif kind in ('dns', 'dhcp', 'service', 'advertisement'):
            observation_kind = {'service': 'local_service'}.get(kind, kind)
            if kind == 'service' and entity == 'Local sockets':
                observation_kind = 'local_service_empty'
            records.append(observation(observation_kind, source, observed, segment,
                                       {'topic': entity, 'detail': detail}))
        elif kind == 'vendor' and addr:
            records.append(observation('vendor', source, observed, segment,
                                       {'ip': addr, 'detail': detail}))
    return records


def roles_for(items):
    evidence = lambda rows: sorted({e['id'] for e in rows})
    if any(e['kind'] == 'self' for e in items):
        return [{'role': 'self', 'confidence': 'confirmed', 'evidence': evidence([e for e in items if e['kind'] == 'self']),
                 'why': 'Это компьютер, на котором запущен сборщик.'}]
    roles = []
    gateway_rows = [e for e in items if e['kind'] == 'gateway']
    if gateway_rows:
        roles.append({'role': 'gateway', 'confidence': 'confirmed', 'evidence': evidence(gateway_rows),
                      'why': 'Linux указывает адрес как следующий узел маршрута по умолчанию.'})
    signals = defaultdict(dict)
    for e in items:
        if e.get('role'):
            signals[e['role']][e['source'], 'declared'] = e
        for role in e.get('capabilities', []):
            signals[role][e['source'], 'capability'] = e
        if e.get('service') in SERVICE_ROLES:
            signals[SERVICE_ROLES[e['service']]][e['source'], 'service'] = e
        if e.get('switch_peer'):
            signals['switch'][e['source'], 'switch_table'] = e
    declared = {e['role'] for e in items if e.get('role')}
    for role, signal_map in sorted(signals.items()):
        if role == 'gateway' and gateway_rows:
            continue
        supporting = list(signal_map.values())
        sources = {e['source'] for e in supporting}
        evidence_types = {e['kind'] for e in supporting}
        independent = len(sources) >= 2 and len(evidence_types) >= 2
        if independent:
            roles.append({'role': role, 'confidence': 'inferred', 'evidence': evidence(supporting),
                          'why': 'Совпали признаки из независимых источников.'})
        elif role in declared:
            roles.append({'role': role, 'confidence': 'declared', 'evidence': evidence(supporting),
                          'why': 'Роль указана администратором в отчёте. Независимого подтверждения нет.'})
    return roles or [{'role': 'unknown', 'confidence': 'unknown',
                      'evidence': evidence(items)[:4],
                      'why': 'Идентификаторы и записи кэша не определяют назначение оборудования.'}]


def analyze(snapshot, imported=()):
    all_items = {e['id']: e for e in (*linux_observations(snapshot), *snapshot.get('deep_observations', ()), *imported)}
    # Project both ends of a reported link into the same scope before resolving identity.
    subjects = list(all_items.values())
    peer_ids = {}
    for e in list(subjects):
        if 'peer' not in e:
            continue
        attrs = {**e['peer'], 'of': e['id']}
        if e.get('relation') == 'switch':
            attrs['switch_peer'] = True
        peer = observation('peer', e['source'], e['time'], e['scope'], attrs)
        all_items[peer['id']] = peer
        peer_ids[e['id']] = peer['id']
        subjects.append(peer)

    assets_by_mac = defaultdict(set)
    subjects_with_addr = [e for e in subjects
                          if any(e.get(k) for k in ('ip', 'mac', 'asset'))
                          and e['kind'] not in ('self_address',)]
    for e in subjects_with_addr:
        if e.get('mac') and e.get('asset'):
            assets_by_mac[e['scope'], e['mac']].add(e['asset'])

    strong_by_ip = defaultdict(set)
    groups = defaultdict(list)
    by_evidence = {}
    issues = []
    for (segment, hardware), assets in sorted(assets_by_mac.items()):
        if len(assets) > 1:
            refs = [e['id'] for e in subjects_with_addr if e['scope'] == segment and e.get('mac') == hardware]
            issues.append({'code': 'mac-conflict', 'scope': segment, 'value': hardware, 'evidence': sorted(refs),
                           'text': 'Один MAC указан у разных административных устройств. Записи сохранены отдельно.'})

    def add(key, record):
        groups[key].append(record)
        by_evidence[record['id']] = key

    local_key = ('self', 'self', 'linux')
    for e in subjects:
        if e['kind'] in ('self', 'self_address', 'local_service', 'service_group', 'tunnel'):
            add(local_key, e)
            if e['kind'] == 'self_address' and e.get('ip'):
                strong_by_ip[e['scope'], e['ip']].add(local_key)

    for e in subjects_with_addr:
        segment, hardware, asset = e['scope'], e.get('mac'), e.get('asset')
        candidates = assets_by_mac[segment, hardware] if hardware else set()
        if not asset and len(candidates) == 1:
            asset = next(iter(candidates))
        if asset:
            key = ('asset', segment, asset)
        elif hardware:
            key = ('collision' if len(candidates) > 1 else 'mac', segment, hardware)
        else:
            continue
        add(key, e)
        if e.get('ip'):
            strong_by_ip[segment, e['ip']].add(key)

    for (segment, addr), candidates in sorted(strong_by_ip.items()):
        if len(candidates) > 1:
            refs = [e['id'] for key in candidates for e in groups[key] if e.get('ip') == addr]
            issues.append({'code': 'ip-conflict', 'scope': segment, 'value': addr, 'evidence': sorted(refs),
                           'text': 'Разные идентичности сообщили один IP. Возможна смена аренды; записи не объединены.'})

    for e in subjects_with_addr:
        if e['id'] in by_evidence:
            continue
        segment, addr = e['scope'], e.get('ip')
        candidates = strong_by_ip[segment, addr]
        if len(candidates) == 1:
            add(next(iter(candidates)), e)
        else:
            add(('ambiguous' if candidates else 'ip', segment, addr), e)

    devices = []
    for key, items in sorted(groups.items()):
        roles = roles_for(items)
        priority = {'inventory': 0, 'local_name': 1, 'dhcp': 2, 'router': 3}
        preferred = sorted((priority.get(e['kind'], 4), e['name']) for e in items if e.get('name'))
        names = list(dict.fromkeys(name for _, name in preferred))
        address_set = sorted({e['ip'] for e in items if e.get('ip')})
        hardware = sorted({e['mac'] for e in items if e.get('mac')})
        device = {'id': sid('N-', key), 'identity': key[0], 'scope': key[1],
                  'label': names[0] if names else (address_set[0] if address_set else hardware[0] if hardware else key[2]),
                  'names': names, 'addresses': address_set, 'macs': hardware,
                  'roles': roles, 'evidence': sorted(e['id'] for e in items),
                  'counted': key[0] not in ('collision', 'ambiguous') and any(
                      e['kind'] in ('self', 'dhcp', 'router', 'switch', 'lldp', 'inventory', 'ap', 'peer', 'advertisement',
                                    'linux_fdb', 'linux_lldp')
                      or (e['kind'] == 'gateway' and 'deep_observations' in snapshot)
                      or e.get('linked') for e in items)}
        # Multiple names can be aliases; contradictory declared roles need an explicit review.
        declared_roles = sorted({e['role'] for e in items if e.get('role')})
        if len(declared_roles) > 1:
            issues.append({'code': 'roles-differ', 'scope': key[1], 'value': device['id'],
                           'evidence': sorted(e['id'] for e in items if e.get('role')),
                           'text': 'Отчёты указывают разные роли. Устройство может совмещать функции; вывод требует сверки.'})
        devices.append(device)

    relationships, seen = [], set()

    def link(left, right, kind, evidence, ports=None):
        token = (left, right, kind, tuple(ports or []))
        if left != right and token not in seen:
            relationships.append({'from': left, 'to': right, 'kind': kind,
                                  'evidence': sorted(set(evidence)), 'ports': ports or []})
            seen.add(token)

    own_id = sid('N-', local_key)
    for e in subjects:
        key = by_evidence.get(e['id'])
        if e['kind'] == 'gateway' and key:
            link(own_id, sid('N-', key), 'configured_route', [e['id']])
        if e['kind'] in ('linux_fdb', 'linux_lldp') and key:
            link(own_id, sid('N-', key), 'learned_port' if e['kind'] == 'linux_fdb' else 'lldp',
                 [e['id']], [e.get('port', ''), e.get('peer_port', '')])
        peer = by_evidence.get(peer_ids.get(e['id']))
        if key and peer and e.get('relation'):
            left, right = sid('N-', key), sid('N-', peer)
            kind = {'switch': 'learned_port', 'lldp': 'lldp', 'physical': 'declared_physical'}[e['relation']]
            link(left, right, kind, [e['id']], [e.get('port', ''), e.get('peer_port', '')])

    prefixes = defaultdict(list)
    for e in subjects:
        if e['kind'] == 'prefix':
            prefixes[e['scope'], e['prefix']].append(e['id'])
    subnets = []
    for (segment, prefix), refs in sorted(prefixes.items()):
        ident = sid('S-', [segment, prefix])
        subnets.append({'id': ident, 'label': prefix, 'scope': segment, 'evidence': refs})
        net = ipaddress.ip_network(numeric_address(prefix))
        for key, rows in groups.items():
            for e in rows:
                address = e.get('ip')
                if (e['scope'] == segment and address
                        and (net.prefixlen == 0 or is_pseudonym(address) == is_pseudonym(prefix))
                        and ipaddress.ip_address(numeric_address(address)) in net):
                    link(sid('N-', key), ident, 'computed_subnet', refs + [e['id']])
                    break

    observed_counts = Counter()
    latest_reports = {}
    for e in all_items.values():
        if e['kind'] in ('router', 'router_empty'):
            key = e['source'], e['scope']
            observed = datetime.fromisoformat(e['time'].replace('Z', '+00:00'))
            latest_reports[key] = max(observed, latest_reports.get(key, observed))
    for e in all_items.values():
        if e['kind'] in ('neighbor', 'dhcp', 'router', 'switch', 'lldp', 'inventory'):
            if e['kind'] != 'dhcp' or any(e.get(key) for key in ('asset', 'ip', 'mac')):
                observed_counts[e['kind']] += 1
    # An active state applies to that report, never to the union of past observations.
    active_sets = {key: set() for key in latest_reports}
    active_rows = Counter()
    active_proofs = defaultdict(list)
    latest_clients = defaultdict(list)
    for e in all_items.values():
        if e['kind'] in ('router', 'router_empty'):
            key = e['source'], e['scope']
            time = datetime.fromisoformat(e['time'].replace('Z', '+00:00'))
            if time != latest_reports.get(key):
                continue
            active_proofs[key].append(e['id'])
            if e['kind'] == 'router' and e['id'] in by_evidence:
                latest_clients[key, by_evidence[e['id']]].append(e)
    for (key, node), rows in latest_clients.items():
        states = {e.get('state') for e in rows}
        if 'active' in states:
            if 'inactive' in states:
                issues.append({'code': 'state-conflict', 'scope': key[1], 'value': sid('N-', node),
                               'evidence': sorted(e['id'] for e in rows),
                               'text': 'Один отчёт одновременно помечает узел активным и неактивным.'})
            else:
                active_sets[key].add(node)
                active_rows[key] += sum(e.get('state') == 'active' for e in rows)
    counts = {'known': sum(d['counted'] for d in devices),
              'unresolved': sum(not d['counted'] for d in devices),
              'unknown_roles': sum(d['roles'][0]['role'] == 'unknown' for d in devices),
              'source_rows': dict(observed_counts),
              'active_by_source': [{'source': key[0], 'scope': key[1], 'nodes': len(values), 'rows': active_rows[key],
                                    'evidence': sorted(active_proofs[key])}
                                   for key, values in sorted(active_sets.items())]}
    coverage = sorted({(e['source'], e['scope'], e['kind']) for e in all_items.values()})
    report = {'time': snapshot.get('time'), 'counts': counts, 'devices': devices, 'subnets': subnets,
              'links': relationships, 'conflicts': issues, 'evidence': all_items,
              'coverage': [list(row) for row in coverage]}
    if 'deep_observations' in snapshot:
        from deep_report import enrich
        enrich(report, by_evidence, sid, snapshot)
    return report


def compare(current, previous):
    a = {d['id']: d for d in current['devices']}
    b = {d['id']: d for d in previous['devices']}
    changed = []
    for ident in sorted(a.keys() & b.keys()):
        signature = lambda d: (d['addresses'], d['macs'], [(r['role'], r['confidence']) for r in d['roles']])
        if signature(a[ident]) != signature(b[ident]):
            changed.append(ident)
    return {'only_current': sorted(a.keys() - b.keys()), 'only_previous': sorted(b.keys() - a.keys()),
            'changed': changed,
            'coverage_changed': {tuple(row) for row in current['coverage']} != {tuple(row) for row in previous['coverage']},
            'previous_time': previous['time']}


def brief(report):
    """The compact ESP payload fits a single v1 snapshot line."""
    counts = report['counts']
    grouped = Counter(node['roles'][0]['role'] for node in report['devices'] if node['counted'])
    gateways = [node['addresses'][0] for node in report['devices'] if node['addresses'] and
                any(role['role'] == 'gateway' and role['confidence'] == 'confirmed' for role in node['roles'])]
    return dict(known=counts['known'], unresolved=counts['unresolved'],
                neighbors=counts['source_rows'].get('neighbor', 0), leases=counts['source_rows'].get('dhcp', 0),
                active_sources=len(counts['active_by_source']), unknown=counts['unknown_roles'],
                conflicts=len(report['conflicts']), gateways=gateways[:1], roles=dict(grouped))


def compact_note(report):
    from intelligence import note
    return note('intel5:overview', 'Анализ выборки Linux',
                json.dumps(brief(report), separators=(',', ':'), ensure_ascii=False), report['time'])


def compact_page(report, cursor):
    devices = report['devices']
    if not 0 <= cursor < max(1, len(devices)):
        return [('error', 'cursor')]
    rows = [('snapshot', report['time']), ('total', str(len(devices)))]
    for node in devices[cursor:cursor + 5]:
        role = node['roles'][0]
        record = report['evidence'].get(role['evidence'][0] if role['evidence'] else node['evidence'][0], {})
        data = {'id': node['id'], 'label': clean(node['label'], 30), 'address': next(iter(node['addresses']), ''),
                'role': role['role'], 'confidence': role['confidence'], 'ref': record.get('id', ''),
                'source': clean(record.get('source'), 42), 'time': record.get('time', '')}
        value = json.dumps(data, ensure_ascii=False, separators=(',', ':'))
        if len(value.encode()) > 412:
            data['source'] = clean(record.get('source'), 18)
            data['label'] = clean(node['label'], 19)
            value = json.dumps(data, ensure_ascii=False, separators=(',', ':'))
        if len(value.encode()) <= 412:
            rows.append(('node', value))
    rows.append(('next', str(cursor + 5) if cursor + 5 < len(devices) else ''))
    return rows
