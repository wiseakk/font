"""Presentation of portable observations and their evidentiary limits."""
from infrastructure import observation
from policy_records import LIMITS, SECTIONS

TITLES = {
    'firewall': 'Firewall Intelligence', 'network_policy': 'Сетевые политики и маршрутизация',
    'dns': 'DNS', 'proxy': 'Прокси и PAC', 'diagnostics': 'Диагностика доступности',
    'veyon': 'Veyon Intelligence', 'coverage': 'Охват сетевых политик',
}
VEYON_REFERENCE = [
    ('Компоненты', 'Master подключается к Veyon Server. Service запускает Server для пользовательской сессии, '
     'а Server делегирует отдельные функции Worker.', 'https://docs.veyon.io/en/latest/admin/introduction.html#components'),
    ('Аутентификация', 'Veyon проверяет системную учётную запись или подпись, созданную ключом Master. '
     'В режиме ключей стоит проверить доступ к закрытому ключу и порядок его замены.',
     'https://docs.veyon.io/en/latest/admin/configuration.html#authentication'),
    ('Авторизация', 'Клиент применяет свой режим допуска после аутентификации. '
     'Администратору следует проверить настроенные группы или порядок правил и испытать разрешённый и запрещённый вход.',
     'https://docs.veyon.io/en/latest/admin/access-control-rules.html'),
    ('Сеть и функции', 'Veyon Server обычно слушает TCP 11100. Внутренний VNC работает на loopback. '
     'Master может предоставлять просмотр, демонстрацию и управление в рамках настройки клиента. '
     'Администратору следует проверить доступность порта только из нужного сегмента и список отключённых функций.',
     'https://docs.veyon.io/en/latest/admin/reference.html#network-port-numbers'),
]
GUIDANCE = {
    'firewall': 'Порядок и условия учитываются внутри конкретной цепочки. Источники ядра и менеджера могут пересекаться. '
                'Проверяйте охват перед выводами о действующей политике.',
    'network_policy': 'Маршруты и правила выбора таблиц отражают состояние локальной машины. Доступность узла проверяется отдельно.',
    'dns': 'Это локальные настройки резолвинга. Для вывода о DNS-фильтрации нужны дополнительные доказательства.',
    'proxy': 'Вывод показывает наблюдаемые настройки среды и управляемых политик. PAC и выбор маршрута приложения требуют проверки.',
    'diagnostics': 'DNS относится к разрешению имени, TCP к соединению, TLS к защищённому сеансу, HTTP к ответу. '
                   'При использовании прокси первые этапы относятся к нему. Тайм-аут, DNS-ошибка или HTTP 403 '
                   'сами по себе оставляют причину неопределённой. HTTP 503 фиксируется как ответ о недоступности.',
    'veyon': 'Локальные наблюдения показывают установленные компоненты и доступные поля. '
             'Удалённые ACL, доступность функций и результаты входа подтверждаются отдельным испытанием.',
    'coverage': 'Пустой источник прочитан, недоступный источник требует проверки прав или наличия утилиты.',
}


def describe(row):
    fields = ('mechanism', 'type', 'family', 'table', 'chain', 'hook', 'order', 'policy', 'action', 'target', 'service',
              'translated_address', 'translated_port', 'interface_type', 'interface', 'implementation', 'address',
              'browser', 'mode', 'target_id', 'stage', 'path', 'result', 'signal', 'code', 'status', 'reason',
              'component', 'version', 'authentication', 'access', 'port', 'check')
    parts = [f'{key}={row[key]}' for key in fields if key in row]
    parts.extend(f'{item.get("selector", item["field"])} {item["op"]} '
                 + (item['value'] if 'value' in item else ', '.join(item['values']))
                 for item in row.get('conditions', ()))
    if row.get('features'):
        parts.append('features=' + ', '.join(row['features']))
    for key in ('packets', 'bytes', 'entry_count', 'count', 'installed', 'enabled', 'localhost_only', 'multi_session',
                'disabled_feature_count',
                'proxy_present', 'pac_present', 'configured_bypass', 'passed'):
        if key in row:
            parts.append(f'{key}={row[key]}')
    return ' · '.join(parts)


def attach(report, snapshot):
    sections = snapshot.get('sections', {})
    if not sections:
        return
    policies = {}
    evidence = report['evidence']
    for category in SECTIONS:
        refs = []
        for row in sections[category]:
            details = describe(row)
            values = {key: value for key, value in row.items() if key not in ('source', 'time')}
            item = observation(category, row['source'], row['time'], 'self', {
                **values, 'topic': TITLES[category], 'detail': ' · '.join(x for x in (details, LIMITS[row['limitations']]) if x),
            })
            evidence[item['id']] = item
            refs.append(item['id'])
        unique = list(dict.fromkeys(refs))
        policies[category] = {'title': TITLES[category], 'guidance': GUIDANCE[category], 'refs': unique,
                              'count': len(refs)}
    report['policies'] = policies
    report['veyon_reference'] = [{'title': title, 'text': text, 'url': url} for title, text, url in VEYON_REFERENCE]
    configs = [evidence[ref] for ref in policies['veyon']['refs'] if evidence[ref].get('type') == 'configuration'
               and 'port' in evidence[ref]]
    if configs:
        port = configs[-1]['port']
        refs = [ref for ref in report['deep']['services'] if any(
            x['protocol'] == 'tcp' and x['port'] == port for x in evidence[ref]['binds'])]
        report['veyon_binding'] = {'port': port, 'refs': [configs[-1]['id'], *refs],
                                   'binding_observed': bool(refs)}
