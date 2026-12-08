"""Preview and normalize common administrative CSV and JSON exports."""
import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import re
import unicodedata

from infrastructure import KINDS, MAX_IMPORT, MAX_ROWS, clean, date, import_report, scope, sid

LABELS = {'ip': 'IP-адрес', 'mac': 'MAC-адрес', 'name': 'Имя устройства', 'asset': 'ID устройства',
          'role': 'Назначение', 'vendor': 'Производитель', 'state': 'Состояние', 'expires_at': 'Срок аренды',
          'scope': 'Сегмент', 'observed_at': 'Время наблюдения', 'source': 'Название источника',
          'port': 'Локальный порт', 'peer_port': 'Удалённый порт', 'peer_ip': 'IP второй стороны',
          'peer_mac': 'MAC второй стороны', 'peer_asset': 'ID второй стороны', 'peer_name': 'Имя второй стороны',
          'relation': 'Тип связи', 'capabilities': 'Возможности', 'peer_capabilities': 'Возможности второй стороны',
          'service': 'Служба', 'kind': 'Тип отчёта', 'observed_association': 'Ассоциация с AP',
          'lease_indefinite': 'Бессрочная аренда', 'vlan': 'VLAN'}
ALIASES = {
    'ip': 'ip,ip address,ip_address,address,ipv4,ipv6,ipaddr,client ip,lease address,ip адрес,адрес ip',
    'mac': 'mac,mac address,mac_address,macaddr,client mac,hardware address,hwaddr,address mac,mac адрес',
    'name': 'hostname,host name,name,client name,device name,computer name,host,имя,имя устройства,имя клиента',
    'asset': 'asset,asset id,id,device id,serial,inventory id,local device,local chassis,инвентарный номер',
    'role': 'role,device type,type of equipment,тип устройства,роль,назначение',
    'vendor': 'vendor,manufacturer,oui,производитель,вендор',
    'state': 'state,status,lease state,online,active,connected,состояние,статус,активен',
    'expires_at': 'expires at,expires,expiration,expiry,lease expires,lease expiration,expiration time,valid until,истекает,срок аренды',
    'scope': 'scope,segment,network scope,network,сегмент,область',
    'observed_at': 'observed at,timestamp,observed,collected at,created at,updated at,время наблюдения,дата',
    'source': 'source,report source,источник',
    'port': 'port,local port,local interface,port id,interface,порт,локальный порт',
    'peer_port': 'peer port,remote port,remote port id,neighbor port,удалённый порт',
    'peer_ip': 'peer ip,management address,remote ip,neighbor ip,mgmt ip,удалённый ip',
    'peer_mac': 'peer mac,remote mac,neighbor mac,chassis mac,chassis id,удалённый mac',
    'peer_asset': 'peer asset,remote device,remote id,neighbor id,switch id,switch,удалённое устройство',
    'peer_name': 'peer name,remote system,system name,neighbor name,remote system name,имя соседа',
    'relation': 'relation,link type,тип связи',
    'capabilities': 'capabilities,enabled capabilities,возможности',
    'peer_capabilities': 'peer capabilities,remote capabilities,neighbor capabilities',
    'service': 'service,service type,служба',
    'kind': 'kind,report kind,тип отчёта',
    'observed_association': 'observed association',
    'lease_indefinite': 'lease indefinite',
    'vlan': 'vlan,vlan id,vlan number,vid',
}
TYPES = {'dhcp': 'Аренды DHCP', 'router': 'Клиенты маршрутизатора', 'lldp': 'Соседство LLDP',
         'switch': 'Таблица коммутатора', 'inventory': 'Инвентарь', '': 'Из колонки «Тип отчёта»'}
STATUS = {'online': 'active', 'connected': 'active', 'up': 'active', 'true': 'active', 'yes': 'active', '1': 'active',
          'активен': 'active', 'подключён': 'active', 'подключен': 'active', 'да': 'active',
          'offline': 'inactive', 'disconnected': 'inactive', 'false': 'inactive', 'no': 'inactive',
          '0': 'inactive', 'нет': 'inactive', 'выключен': 'inactive', 'leased': 'bound', 'действует': 'bound'}
ROLE = {'router': 'gateway', 'wireless access point': 'ap', 'access point': 'ap', 'computer': 'workstation',
        'pc': 'workstation', 'phone': 'mobile', 'маршрутизатор': 'gateway', 'шлюз': 'gateway',
        'коммутатор': 'switch', 'точка доступа': 'ap', 'рабочая станция': 'workstation', 'сервер': 'server',
        'мобильное устройство': 'mobile', 'принтер': 'printer'}


def heading(value):
    return re.sub(r'[\W_]+', '', unicodedata.normalize('NFKC', str(value)).casefold())


def infer_mapping(columns):
    normalized = {heading(col): col for col in columns}
    mapping = {}
    used = set()
    for field in LABELS:
        for alias in (field, *ALIASES[field].split(',')):
            match = normalized.get(heading(alias))
            if match is not None and match not in used:
                mapping[field] = match
                used.add(match)
                break
    return mapping


def parse_table(name, data):
    if not isinstance(name, str) or not isinstance(data, str):
        raise ValueError('Передайте имя и текст отчёта.')
    if len(data.encode()) > MAX_IMPORT:
        raise ValueError('Файл больше 512 КиБ.')
    data = data.lstrip('\ufeff')
    suffix = Path(name).suffix.lower()
    defaults = {}
    if suffix == '.json' or data.lstrip().startswith(('{', '[')):
        decoded = json.loads(data)
        if isinstance(decoded, dict):
            defaults = {k: decoded[k] for k in ('kind', 'scope', 'observed_at', 'source') if k in decoded}
            for key, kind in [('rows', ''), ('clients', 'router'), ('leases', 'dhcp'), ('neighbors', 'lldp'),
                              ('entries', ''), ('devices', 'inventory'), ('data', '')]:
                if isinstance(decoded.get(key), list):
                    decoded = decoded[key]
                    if kind:
                        defaults.setdefault('kind', kind)
                    break
        if not isinstance(decoded, list) or not all(isinstance(row, dict) for row in decoded):
            raise ValueError('Нужен массив объектов JSON или массив rows, clients, leases, neighbors, devices.')
        rows = list(decoded)
    elif suffix == '.leases':
        rows = []
        defaults = {'kind': 'dhcp'}
        for line in data.splitlines():
            fields = line.split()
            if len(fields) >= 4 and fields[0].isdecimal():
                expiry, hardware, address, name_value = fields[:4]
                rows.append({'expires_at': expiry if expiry != '0' else '', 'lease_indefinite': expiry == '0',
                             'mac': hardware, 'ip': address, 'name': '' if name_value == '*' else name_value, 'state': 'bound'})
    else:
        try:
            dialect = csv.Sniffer().sniff(data[:7000], delimiters=',;\t|')
            reader = csv.DictReader(io.StringIO(data), dialect=dialect)
            if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
                raise ValueError('Названия столбцов CSV должны быть уникальными.')
            rows = list(reader)
        except csv.Error as exc:
            raise ValueError('Не удалось определить разделитель CSV/TSV.') from exc
        if any(None in row for row in rows):
            raise ValueError('Некоторые строки CSV содержат лишние столбцы.')
    if len(rows) > MAX_ROWS:
        raise ValueError('В отчёте больше 1500 строк.')
    columns = list(dict.fromkeys(key for row in rows for key in row))
    if len(columns) > 80:
        raise ValueError('В таблице больше 80 столбцов.')
    return rows, columns, defaults


def expiry(value):
    normalized = date(str(value))
    if normalized:
        return normalized
    if isinstance(value, (str, int)) and str(value).isdigit() and 1 <= len(str(value)) <= 10:
        return datetime.fromtimestamp(int(value), timezone.utc).isoformat()
    return ''


def normalize(row, mapping):
    result = {}
    for key, column in mapping.items():
        value = row.get(column)
        if key in ('lease_indefinite', 'observed_association'):
            if value is True:
                result[key] = True
        elif key == 'expires_at':
            result[key] = expiry(value)
        elif key in ('mac', 'peer_mac') and isinstance(value, str):
            compact = re.sub(r'[:.\-]', '', value.strip())
            result[key] = ':'.join(compact[i:i + 2] for i in range(0, 12, 2)) if re.fullmatch(r'[0-9a-fA-F]{12}', compact) else value
        elif key in ('state', 'role', 'kind') and isinstance(value, (str, int, bool)):
            code = clean(str(value), 60).lower()
            result[key] = (STATUS if key == 'state' else ROLE if key == 'role' else {}).get(code, code)
        elif key in ('capabilities', 'peer_capabilities') and isinstance(value, list):
            result[key] = [clean(item, 30) for item in value[:12]]
        elif isinstance(value, (str, int)):
            result[key] = clean(str(value), 180)
    return result


def preview(name, data, options, existing):
    if not isinstance(options, dict):
        raise ValueError('Настройки импорта должны быть объектом.')
    rows, columns, defaults = parse_table(name, data)
    mapping = options.get('mapping')
    if mapping is None:
        mapping = infer_mapping(columns)
    elif (not isinstance(mapping, dict) or any(key not in LABELS or not isinstance(col, str) or col not in columns
                                              for key, col in mapping.items())):
        raise ValueError('Некорректное сопоставление колонок.')
    kind = clean(options.get('kind', defaults.get('kind')), 20)
    segment = clean(options.get('scope', defaults.get('scope')), 64)
    observed = clean(options.get('observed_at', defaults.get('observed_at')), 32)
    source = clean(options.get('source', defaults.get('source')), 60) or clean(Path(name).stem, 60)
    segment = segment or 'report:' + sid('', source)[:12]
    switch_asset = clean(options.get('switch_asset'), 60)
    if not kind and 'kind' not in mapping:
        kind = ('dhcp' if 'expires_at' in mapping else 'lldp' if any(k in mapping for k in ('peer_port', 'peer_name'))
                else 'inventory' if 'role' in mapping or 'asset' in mapping else 'router')
    if kind and kind not in KINDS:
        kind = ''
    shaped = []
    example = []
    errors = []
    normalized = {}
    duplicates = 0
    for number, row in enumerate(rows, 1):
        output = normalize(row, mapping)
        output.setdefault('kind', kind)
        if kind:
            output['kind'] = kind
        explicit_scope = scope(output.get('scope'))
        output['scope'] = explicit_scope or scope(segment)
        vlan = output.pop('vlan', '')
        if not explicit_scope and vlan.isdecimal() and 1 <= int(vlan) <= 4094:
            output['scope'] = scope(output['scope'] + '/vlan:' + str(int(vlan)))
        output['observed_at'] = date(output.get('observed_at')) or date(observed)
        output['source'] = clean(output.get('source'), 60) or source
        if output['kind'] == 'switch' and switch_asset and not output.get('peer_asset'):
            output['peer_asset'] = switch_asset
            output.setdefault('peer_port', output.get('port', ''))
            output.pop('port', None)
        if output['kind'] == 'lldp' and not any(output.get(k) for k in ('ip', 'mac', 'asset')):
            # A list exported without the local device identifies the peer only.
            for key in ('ip', 'mac', 'asset', 'name', 'capabilities'):
                if 'peer_' + key in output:
                    output[key] = output.pop('peer_' + key)
        if output['kind'] == 'dhcp' and output.get('expires_at') and not output.get('state'):
            output['state'] = 'bound'
        if len(example) < 8:
            example.append({key: value for key, value in output.items() if isinstance(value, str) and value})
        try:
            records = import_report('preview.json', json.dumps({'rows': [output]}, ensure_ascii=False).encode())
        except ValueError as exc:
            if len(errors) < 12:
                errors.append(f'Запись {number}: {str(exc).partition(": ")[2] or str(exc)}')
            continue
        row = records[0]
        if row['id'] in normalized or row['id'] in existing:
            duplicates += 1
        else:
            shaped.append(row)
        normalized[row['id']] = row
    if not rows and kind and scope(segment) and date(observed):
        for row in import_report('preview.json', json.dumps({'kind': kind, 'scope': segment, 'observed_at': observed,
                                                           'source': source, 'rows': []}).encode()):
            if row['id'] not in existing:
                shaped.append(row)
            else:
                duplicates += 1
    identity = {}
    conflicts = set()
    for row in normalized.values():
        if row.get('ip') and row.get('mac'):
            key = row['scope'], row['ip']
            if key in identity and identity[key] != row['mac']:
                conflicts.add(key)
            identity[key] = row['mac']
    return {'columns': columns, 'mapping': mapping, 'labels': LABELS, 'types': TYPES, 'sample': example,
            'defaults': {'kind': kind, 'scope': segment, 'observed_at': observed, 'source': source,
                         'switch_asset': switch_asset},
            'rows': len(rows), 'ready': len(shaped), 'duplicates': duplicates, 'conflicts': len(conflicts),
            'invalid': max(0, len(rows) - len(shaped) - duplicates), 'errors': errors}, shaped
