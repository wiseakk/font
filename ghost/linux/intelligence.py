"""Explain observations and turn stable changes into events without sending probes."""
from collections import defaultdict, deque
import ipaddress
import re

from address_labels import is_pseudonym, numeric_address

ENGINE = 'GHOST Intelligence 2'
EMPTY = {'Neighbor table', 'Local sockets'}
LINK_STATES = {'REACHABLE', 'STALE', 'DELAY', 'PROBE', 'PERMANENT', 'NOARP'}
SOURCE_LABELS = {
    'address': 'Адреса интерфейсов', 'route': 'Таблица маршрутов',
    'neighbor': 'Таблица соседей', 'dns': 'Настройки DNS',
    'dhcp': 'Данные DHCP', 'service': 'Локальные сокеты',
}


def observed(snapshot, kind):
    return [f for f in snapshot['facts']
            if f['kind'] == kind and f['confidence'] == 'confirmed' and f['entity'] not in EMPTY]


def field(fact, key):
    match = re.search(r'(?:^| · )' + key + r'=([^\s]+)', fact['detail'])
    return match[1] if match else ''


def ip(value):
    try:
        return ipaddress.ip_address(numeric_address(value))
    except ValueError:
        return None


def gateway(fact):
    value = field(fact, 'gateway')
    address = ip(value)
    return value if address and (is_pseudonym(value) or not address.is_unspecified and not address.is_multicast) else ''


def default_route(fact):
    return fact['entity'] in {'IPv4 default', 'IPv6 default', '0.0.0.0/0', '::/0'}


def neighbor_link(fact):
    address = ip(fact['entity'])
    mac = field(fact, 'MAC')
    if not (address and (is_pseudonym(fact['entity']) or not address.is_multicast and not address.is_unspecified) and
            fact['via'] and re.fullmatch(r'(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}', mac) and
            mac != '00:00:00:00:00:00' and not int(mac[:2], 16) & 1):
        return False
    if fact['source'] == '/proc/net/arp':
        try:
            return bool(int(field(fact, 'ARP flags'), 16) & 2)
        except ValueError:
            return False
    return bool(LINK_STATES.intersection(field(fact, 'NUD').split(',')))


def note(code, title, detail, now, source='', confidence='confirmed'):
    return dict(kind='event', via=code, entity=title, detail=detail, time=now,
                source=f'{ENGINE} · {source}' if source else ENGINE, confidence=confidence)


def summaries(data):
    now = data['time']
    facts = observed(data, 'address')
    adapters = {f['via'] for f in facts if f['via'] and f['via'] != 'lo'}
    neighbors = [f for f in observed(data, 'neighbor') if neighbor_link(f)]
    peers = {(f['via'], f['entity']) for f in neighbors}
    routes = [f for f in observed(data, 'route') if default_route(f) and gateway(f)]
    resolvers = [f for f in observed(data, 'dns') if ip(f['detail'].split('%')[0])]
    if not adapters:
        result = [note('summary:local', 'Локальные подключения пока не видны',
                       'В снимке нет адресов внешних интерфейсов Linux. Причины указаны ниже.',
                       now, confidence='unknown')]
    else:
        result = [note('summary:local', 'У Linux настроены IP-адреса',
                       f'Интерфейсов с IP-адресом, кроме loopback: {len(adapters)}. Это точки подключения Linux.',
                       now)]
    if routes:
        distinct = sorted({(f['via'], gateway(f)) for f in routes})
        detail = f'{distinct[0][1]}' + (f' через {distinct[0][0]}' if distinct[0][0] else '')
        if len(distinct) == 1:
            detail += '. Linux настроен передавать туда трафик за пределы известных сетей.'
        else:
            detail = f'Настроено путей через шлюзы: {len(distinct)}. Один из них: {detail}.'
        result.append(note('summary:gateway', 'Есть маршрут по умолчанию', detail, now))
    else:
        result.append(note('summary:gateway', 'Шлюз по умолчанию не виден',
                           'В снимке нет записи маршрута по умолчанию с адресом следующего узла.',
                           now, confidence='unknown'))
    if peers:
        result.append(note('summary:peer', 'Соседи известны по кэшу Linux',
                           f'Записей IP на интерфейсе с известным MAC: {len(peers)}. Доступность узлов сейчас не проверялась.',
                           now))
    else:
        result.append(note('summary:peer', 'Подтверждённых записей соседей пока нет',
                           'Кэш мог быть пуст, содержать незавершённые записи или оказаться недоступным.',
                           now, confidence='unknown'))
    if resolvers and all(ip(f['detail'].split('%')[0]).is_loopback for f in resolvers):
        result.append(note('summary:dns', 'Linux обращается к локальному DNS',
                           'Все найденные адреса DNS относятся к этой машине. Адрес вышестоящего сервера из них не следует.',
                           now))
    return result


def semantic_events(previous, current):
    if previous is None:
        return []
    now = current['time']
    before_sources = set(map(tuple, previous['sources']))
    after_sources = set(map(tuple, current['sources']))
    shared = before_sources & after_sources
    result = []
    for kind, source in sorted(before_sources ^ after_sources):
        if kind not in SOURCE_LABELS:
            continue
        unavailable = any(f['kind'] == kind and f['source'] == source and f['confidence'] == 'unknown'
                          for f in (current if (kind, source) in before_sources else previous)['facts'])
        if unavailable:
            lost = (kind, source) in before_sources
            result.append(note('log:source', f'{SOURCE_LABELS[kind]} — ' +
                               ('сведения больше не доступны' if lost else 'источник снова доступен'),
                               'По этой смене нельзя судить об исчезновении устройств.',
                               now, source, 'unknown' if lost else 'confirmed'))

    def compare_groups(kind, key, valid=lambda fact: True):
        group = []
        for snapshot in (previous, current):
            index = defaultdict(set)
            for fact in observed(snapshot, kind):
                source = fact['source']
                if (kind, source) in shared and valid(fact):
                    identity, value = key(fact)
                    index[source, identity].add(value)
            group.append(index)
        old, new = group
        for source, identity in sorted(old.keys() | new.keys()):
            prior, latest = old[source, identity], new[source, identity]
            if prior != latest:
                yield source, identity, prior, latest

    prior_links = {row['entity']: row for row in previous.get('health', [])}
    for row in current.get('health', []):
        old = prior_links.get(row['entity'])
        now_carrier = field(row, 'carrier')
        if old and now_carrier in ('0', '1') and field(old, 'carrier') in ('0', '1') and field(old, 'carrier') != now_carrier:
            detail = 'Появилась несущая' if now_carrier == '1' else 'Пропала несущая'
            result.append(note('log:link', 'Изменилось состояние канала', f"{row['entity']} · {detail}", now, row['source']))
    for source, (family, table), old, new in compare_groups(
        'route', lambda f: (('IPv6' if ':' in gateway(f) else 'IPv4', field(f, 'table')),
                            f"{gateway(f)} ({f['via'] or 'интерфейс неизвестен'})"),
        lambda f: default_route(f) and gateway(f),
    ):
        result.append(note('log:gateway', f'Изменился маршрут через шлюз · {family}',
                           f"{', '.join(sorted(old)) or 'не было записи'} → "
                           f"{', '.join(sorted(new)) or 'нет записи'}" + (f' · таблица {table}' if table else ''),
                           now, source))
    for source, (dev, address), old, new in compare_groups(
        'address', lambda f: ((f['via'], f['entity']), 'present'), lambda f: f['via'] != 'lo',
    ):
        result.append(note('log:address', 'В конфигурации Linux появился IP-адрес' if new else 'Адрес исчез из настроек Linux',
                           f'{dev} · {address}', now, source))
    for source, (dev, address), old, new in compare_groups(
        'neighbor', lambda f: ((f['via'], f['entity']), field(f, 'MAC').lower()), neighbor_link,
    ):
        title = 'Изменился MAC в записи соседа' if old and new else (
            'В кэше появилось сопоставление IP и MAC' if new
            else 'Сопоставление соседа больше не подтверждается кэшем')
        detail = f'{address} · {dev}. Запись кэша не подтверждает, что устройство вошло в сеть или ушло из неё.'
        result.append(note('log:peer', title, detail, now, source))
    for source, (dev, name), old, new in compare_groups(
        'dns', lambda f: ((f['via'], f['entity'].split('[', 1)[0]), f['detail']),
    ):
        result.append(note('log:dns', 'Обновились настройки DNS',
                           f"{dev or name} · {', '.join(sorted(old)) or '∅'} → {', '.join(sorted(new)) or '∅'}",
                           now, source))
    return result


class Intelligence:
    def __init__(self):
        self.previous = None
        self.journal = deque(maxlen=6)

    def update(self, snapshot):
        events = semantic_events(self.previous, snapshot)
        priority = {'log:gateway': 0, 'log:source': 1, 'log:address': 2, 'log:dns': 3, 'log:link': 4, 'log:peer': 5}
        events.sort(key=lambda event: priority[event['via']])
        for event in reversed(events[:4]):
            self.journal.appendleft(event)
        # Keep the original facts independent of synthetic notes or explicit tests.
        self.previous = {**snapshot, 'facts': list(snapshot['facts'])}
        return summaries(snapshot) + list(self.journal)[:4]
