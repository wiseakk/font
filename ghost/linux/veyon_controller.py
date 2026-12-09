#!/usr/bin/env python3
"""Opt-in controller for an isolated Veyon lab. No web or model command interface."""
import argparse
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
from tempfile import TemporaryDirectory

from policy_records import is_int
from veyon_sources import component

PRIVATE = tuple(IPv4Network(value) for value in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
IDENTIFIER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,31}\Z')
INTERFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z')
BUILTIN_DIRECTORY = '14bacaaa-ebe5-449c-b881-5b382f952571'


def lab_config(path):
    if path is None:
        raise ValueError('Controller отключён. Укажите файл конфигурации лаборатории.')
    with path.open('rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('Файл лаборатории должен принадлежать пользователю и иметь права 0600.')
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError('Файл лаборатории слишком велик.')
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) != {'enabled', 'interface', 'subnet', 'devices'} or data['enabled'] is not True:
        raise ValueError('Controller отключён или конфигурация неполна.')
    network = IPv4Network(data['subnet'])
    iface = data['interface']
    if (network.prefixlen < 24 or not any(network.subnet_of(parent) for parent in PRIVATE)
            or not isinstance(iface, str) or not INTERFACE.fullmatch(iface) or iface == 'lo'):
        raise ValueError('Нужны отдельный интерфейс и лабораторная частная подсеть IPv4 от /24.')
    devices = data['devices']
    if not isinstance(devices, dict) or not 1 <= len(devices) <= 16:
        raise ValueError('Нужен список от одного до 16 лабораторных устройств.')
    allowed = {}
    for name, device in devices.items():
        if not IDENTIFIER.fullmatch(name) or not isinstance(device, dict) or set(device) != {'address', 'port'}:
            raise ValueError('Неверная запись устройства.')
        address, port = IPv4Address(device['address']), device['port']
        if address not in network or address in (network.network_address, network.broadcast_address) or not is_int(port, 1, 65535):
            raise ValueError('Устройство должно находиться в лабораторной подсети и иметь допустимый порт.')
        allowed[name] = (str(address), port)
    if len(set(allowed.values())) != len(allowed):
        raise ValueError('Адреса лабораторных устройств должны различаться.')
    return iface, network, allowed


def ip_query(*args):
    result = subprocess.run(['ip', '-j', *args], check=True, capture_output=True, timeout=4)
    return json.loads(result.stdout)


def verify_isolation(iface, network, devices):
    links = ip_query('link', 'show')
    active = {item['ifname'] for item in links if item['ifname'] != 'lo' and 'UP' in item.get('flags', [])}
    if active != {iface}:
        raise ValueError('В ВМ Master должен быть включён один лабораторный интерфейс.')
    local = set()
    for item in ip_query('address', 'show', 'dev', iface):
        for addr in item['addr_info']:
            if addr['family'] == 'inet':
                local.add(IPv4Address(addr['local']))
            elif addr['family'] == 'inet6' and addr['scope'] == 'global':
                raise ValueError('Глобальная IPv6-маршрутизация в ВМ Master недопустима.')
    if not local or not all(address in network for address in local):
        raise ValueError('Адрес ВМ Master должен принадлежать лабораторной подсети.')
    for family in ('-4', '-6'):
        routes = ip_query(family, 'route', 'show', 'table', 'all')
        if any(route.get('dst') == 'default' or route.get('gateway') or route.get('multipath') for route in routes):
            raise ValueError('У изолированной ВМ Master не должно быть шлюза.')
    for address, _ in devices.values():
        routes = ip_query('-4', 'route', 'get', address)
        if (IPv4Address(address) in local or len(routes) != 1 or routes[0].get('dev') != iface
                or routes[0].get('gateway') or routes[0].get('type') in ('local', 'blackhole', 'unreachable', 'prohibit')):
            raise ValueError('Маршрут к Client должен идти напрямую по лабораторному интерфейсу.')


def require(component_name):
    path = component(component_name)
    if path is None:
        raise ValueError(f'Компонент Veyon {component_name} недоступен.')
    return path


def verify_master_objects(cli, devices):
    # The graphical Master is only opened for the built-in laboratory directory.
    env = {**os.environ, 'LC_ALL': 'C'}
    result = subprocess.run([cli, 'config', 'get', 'NetworkObjectDirectory/Plugin'], env=env,
                            capture_output=True, timeout=5, stdin=subprocess.DEVNULL)
    selected = result.stdout.decode('utf-8', 'replace').strip().strip('{}').lower()
    absent = b'Specified key does not exist in current configuration!' in result.stdout + result.stderr
    if not (result.returncode == 0 and selected in (BUILTIN_DIRECTORY, '00000000-0000-0000-0000-000000000000')
            or result.returncode != 0 and absent):
        raise ValueError('Открытие Master требует встроенного каталога лаборатории.')
    plugins = subprocess.run([cli, 'plugin', 'list'], env=env, check=True, capture_output=True,
                             timeout=5, stdin=subprocess.DEVNULL).stdout.lower()
    if b'networkdiscovery' in plugins or b'network discovery' in plugins:
        raise ValueError('Отключите дополнение обнаружения устройств в лабораторном Master.')
    with TemporaryDirectory(prefix='ghost-veyon-') as folder:
        path = Path(folder, 'hosts.txt')
        subprocess.run([cli, 'networkobjects', 'export', str(path), 'format', '%host%'],
                       check=True, timeout=5, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        with path.open(encoding='utf-8-sig') as file:
            body = file.read(16385)
        if len(body) > 16384:
            raise ValueError('Каталог Veyon слишком велик.')
        expected = {f'{ip}:{port}' for ip, port in devices.values()}
        actual = {line.strip() for line in body.splitlines() if line.strip()}
        actual = {ip if ':' in ip else f'{ip}:11100' for ip in actual}
        if actual != expected:
            raise ValueError('Устройства в каталоге Master должны совпадать с лабораторным списком.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path)
    sub = parser.add_subparsers(dest='operation', required=True)
    for name in ('features', 'service', 'open-master'):
        sub.add_parser(name)
    for name in ('status', 'view', 'message'):
        command = sub.add_parser(name)
        command.add_argument('device')
    args = parser.parse_args(argv)
    try:
        iface, network, devices = lab_config(args.config)
        verify_isolation(iface, network, devices)
        if args.operation == 'status':
            address, port = devices[args.device]
            with socket.create_connection((address, port), timeout=3):
                print('TCP-привязка доступна с Master. Аутентификация проверяется официальным Veyon.')
        elif args.operation == 'open-master':
            cli = require('cli')
            verify_master_objects(cli, devices)
            return subprocess.call([require('master')], stdin=subprocess.DEVNULL)
        elif args.operation in ('features', 'service'):
            cmd = ['feature', 'list'] if args.operation == 'features' else ['service', 'status']
            return subprocess.call([require('cli'), *cmd], stdin=subprocess.DEVNULL, timeout=10)
        else:
            address, port = devices[args.device]
            target = f'{address}:{port}'
            cmd = (['remoteaccess', 'view', target] if args.operation == 'view'
                   else ['feature', 'start', target, 'TextMessage', '{"text":"GHOST Veyon Research Lab"}'])
            timeout = None if args.operation == 'view' else 15
            return subprocess.call([require('cli'), *cmd], stdin=subprocess.DEVNULL, timeout=timeout)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f'GHOST Veyon Controller · {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
