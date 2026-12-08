#!/usr/bin/env python3
"""Export a single authorized OpenWrt client source through read-only ubus calls."""
import argparse
from datetime import datetime, timedelta, timezone
from getpass import getpass
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import sys

from infrastructure import MAX_IMPORT, MAX_ROWS, clean, ip, mac, scope, sid

LOCAL = [ipaddress.ip_network(value) for value in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7')]
IFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$')


def target(address):
    parsed = ipaddress.ip_address(address)
    if '%' in address or not any(parsed in network for network in LOCAL):
        raise ValueError('Укажите числовой частный адрес собственного маршрутизатора.')
    return str(parsed)


def command(kind, interface):
    if not IFACE.fullmatch(interface):
        raise ValueError('Некорректное имя интерфейса.')
    values = {'association': ('hostapd.' + interface, 'get_clients'),
              'ipv4': ('dhcp', 'ipv4leases'), 'ipv6': ('dhcp', 'ipv6leases')}
    if kind not in values:
        raise ValueError('Неподдерживаемый тип отчёта OpenWrt.')
    return values[kind]


def call(address, port, context, session, kind, interface):
    address = target(address)
    obj, action = command(kind, interface)
    if not re.fullmatch(r'[0-9a-fA-F]{32}', session) or int(session, 16) == 0:
        raise ValueError('Требуется действующий идентификатор разрешённой сессии RPC.')
    if not 1 <= port <= 65535:
        raise ValueError('Недопустимый порт HTTPS.')
    connection = http.client.HTTPSConnection(address, port, timeout=5, context=context)
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'call', 'params': [session, obj, action, {}]})
    try:
        # Fixed path, no redirects and no proxy support.
        connection.request('POST', '/ubus', body, {'Content-Type': 'application/json'})
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError(f'OpenWrt вернул HTTP {response.status}. Проверьте endpoint /ubus и права сессии.')
            raw = response.read(MAX_IMPORT + 1)
    finally:
        connection.close()
    if len(raw) > MAX_IMPORT:
        raise ValueError('Ответ OpenWrt превысил 512 КиБ.')
    data = json.loads(raw)
    result = data.get('result', []) if isinstance(data, dict) and data.get('id') == 1 else []
    if not isinstance(result, list) or not result or type(result[0]) is not int:
        raise ValueError('OpenWrt вернул неожиданный ответ JSON-RPC.')
    if result[0] != 0:
        raise ValueError(f'OpenWrt отклонил {obj}.{action} (код {result[0]}). Проверьте доступность метода и права чтения.')
    if len(result) != 2 or not isinstance(result[1], dict):
        raise ValueError('В ответе OpenWrt отсутствует объект данных.')
    return result[1]


def lease_mac(value):
    value = clean(value, 20)
    if re.fullmatch(r'[0-9a-fA-F]{12}', value):
        value = ':'.join(value[pos:pos + 2] for pos in range(0, 12, 2))
    return mac(value)


def make_report(payload, kind, interface, segment, timestamp, source):
    rows = []
    if kind == 'association':
        if not isinstance(payload.get('clients'), dict):
            raise ValueError('В ответе hostapd нет словаря clients.')
        for address, item in payload['clients'].items():
            if mac(address) and isinstance(item, dict) and item.get('assoc') is True:
                authorized = item.get('authorized') is True
                rows.append({'mac': mac(address), 'state': 'active' if authorized else 'inactive',
                             'observed_association': authorized})
        report_kind = 'router'
    else:
        domains = payload.get('interface', {})
        domain = domains.get(interface, {}) if isinstance(domains, dict) else {}
        leases = domain.get('leases') if isinstance(domain, dict) else None
        if not isinstance(leases, list):
            raise ValueError('Указанный интерфейс отсутствует в DHCP-ответе. Проверьте имя и конфигурацию odhcpd.')
        for lease in leases:
            if not isinstance(lease, dict):
                continue
            flags = lease.get('flags', [])
            if not isinstance(flags, list) or 'bound' not in flags or 'removing' in flags:
                continue
            hardware = lease_mac(lease.get('mac'))
            duid = clean(lease.get('duid'), 120)
            asset = 'dhcp6-' + sid('', duid) if not hardware and duid and re.fullmatch(r'[0-9a-fA-F]+', duid) else ''
            addresses = ([{'address': lease.get('address'), 'valid-lifetime': lease.get('valid')}]
                         if kind == 'ipv4' else lease.get('ipv6-addr', []))
            for item in addresses if isinstance(addresses, list) else ():
                host = ip(item.get('address')) if isinstance(item, dict) else ''
                if not host or ipaddress.ip_address(host).version != (4 if kind == 'ipv4' else 6):
                    continue
                valid = item.get('valid-lifetime')
                expiry = (timestamp + timedelta(seconds=valid)).isoformat() if type(valid) is int and 0 <= valid < 0xffffffff else ''
                rows.append({'ip': host, 'mac': hardware, 'asset': asset, 'name': clean(lease.get('hostname'), 100),
                             'state': 'bound', 'expires_at': expiry, 'lease_indefinite': valid == 0xffffffff})
        report_kind = 'dhcp'
    if len(rows) > MAX_ROWS:
        raise ValueError('Ответ содержит больше 1500 подходящих записей.')
    return {'kind': report_kind, 'scope': segment, 'observed_at': timestamp.isoformat(),
            'source': source, 'rows': rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--address', required=True, type=target)
    parser.add_argument('--port', type=int, default=443)
    parser.add_argument('--ca-file', type=Path)
    parser.add_argument('--scope', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source', help='distinguish routers when importing exports')
    parser.add_argument('--authorized', action='store_true', required=True)
    method = parser.add_mutually_exclusive_group(required=True)
    method.add_argument('--association-interface')
    method.add_argument('--lease4-interface')
    method.add_argument('--lease6-interface')
    args = parser.parse_args()
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        parser.error('Для ввода сессии без эха нужен терминал.')
    if not scope(args.scope) or args.output.suffix.lower() != '.json':
        parser.error('Укажите корректный scope и новый выходной файл .json.')
    if args.output.exists():
        parser.error('Выходной файл уже существует. Выберите новый путь.')
    kind, interface = ('association', args.association_interface) if args.association_interface else (
        ('ipv4', args.lease4_interface) if args.lease4_interface else ('ipv6', args.lease6_interface))
    try:
        obj, action = command(kind, interface)
        context = ssl.create_default_context(cafile=args.ca_file)
        session = getpass(f'Сессия на чтение для {args.address}, {obj}.{action}: ').strip()
        timestamp = datetime.now(timezone.utc)
        payload = call(args.address, args.port, context, session, kind, interface)
        label = clean(args.source, 24) or f'OpenWrt {args.address}'
        report = make_report(payload, kind, interface, args.scope, timestamp, f'{label} {kind}/{interface}'[:60])
        data = json.dumps(report, ensure_ascii=False).encode()
        if len(data) > MAX_IMPORT:
            raise ValueError('Отчёт не помещается в предел 512 КиБ.')
        fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as file:
            file.write(data)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        parser.exit(1, f'{exc}\n')
    print(f'Записей в локальном отчёте: {len(report["rows"])}.')


if __name__ == '__main__':
    main()
