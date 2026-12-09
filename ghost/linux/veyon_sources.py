"""Allowlisted inspection of the local Veyon installation."""
from pathlib import Path
import re
from shutil import which
import time

from policy_records import VERSION, VEYON_FEATURES, is_int

COMPONENTS = ('master', 'service', 'server', 'worker', 'configurator', 'cli')
BINARIES = ('/usr/bin', '/usr/sbin', '/usr/lib/veyon', '/usr/libexec/veyon', '/usr/local/bin', '/opt/veyon/bin')
BOOLS = {'true': True, '1': True, 'false': False, '0': False}
AUTH = {'0': 'logon', '1': 'key_file', 'logonauthentication': 'logon', 'keyfileauthentication': 'key_file'}

# Field names come from VeyonConfigurationProperties.h. Only values typed below can leave the process.
CONFIG_KEYS = {'Authentication/Method': 'authentication', 'AccessControl/AccessRestrictedToUserGroups': 'groups',
               'AccessControl/AccessControlRulesProcessingEnabled': 'rules', 'Network/LocalConnectOnly': 'localhost_only',
               'Network/VeyonServerPort': 'port', 'Service/MultiSession': 'multi_session'}
MAX_KEYS = {'Network/VncServerPort': 'vnc_port', 'Network/DemoServerPort': 'demo_port',
            'Service/FailedAuthenticationNotifications': 'notify_auth_failure',
            'Service/RemoteConnectionNotifications': 'notify_remote_connection'}


def component(name):
    binary = f'veyon-{name}'
    return which(binary) or next((str(Path(base, binary)) for base in BINARIES
                                  if Path(base, binary).is_file()), None)


def systemd_status(raw):
    values = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
    if values.get('LoadState') == 'loaded':
        status = values.get('ActiveState')
        yield {'type': 'service', 'installed': True,
               'status': status if status in ('active', 'inactive', 'failed') else 'unknown'}, 'runtime'


def service_status(raw):
    match = re.search(r'(?im)^(?:(?:Veyon )?Service\s+(?:is\s+)?|Status:\s*)?'
                      r'(not running|running|stopped|active|inactive|failed)\.?\s*$', raw)
    if match:
        status = {'running': 'active', 'not running': 'inactive',
                  'stopped': 'inactive'}.get(match[1].lower(), match[1].lower())
        yield {'type': 'service', 'installed': True, 'status': status}, 'runtime'


def scalar(text):
    return text.strip().strip('"').split('::')[-1].lower() if len(text) <= 128 else ''


def collect_veyon(sources):
    installed = {name: component(name) for name in COMPONENTS}
    sources.add('veyon', 'Veyon components', [
        ({'type': 'component', 'component': name, 'installed': bool(path)}, 'configuration')
        for name, path in installed.items()])
    observed = sources.rows['veyon']
    sources.observe('veyon', 'Veyon systemd', ['systemctl', 'show', '--no-ask-password', '-p', 'LoadState',
                                              '-p', 'ActiveState', 'veyon.service'], systemd_status)
    service_found = any(row['type'] == 'service' for row in observed)
    if sources.maximal and (any(installed.values()) or service_found):
        sources.add('veyon', 'Veyon documentation', [
            ({'type': 'documentation', 'features': sorted(VEYON_FEATURES)}, 'documented')])
    sources.add('veyon', 'Veyon components', [
        ({'type': 'installation', 'installed': True}, 'configuration')] if any(installed.values()) or service_found else [])
    cli = installed['cli']
    if not cli:
        sources.status('veyon', 'Veyon CLI', 'unavailable', reason='missing')
        return
    if not service_found:
        sources.observe('veyon', 'Veyon CLI', [cli, 'service', 'status'], service_status)
    sources.observe('veyon', 'Veyon CLI', [cli, '--version'], lambda text: [
        ({'type': 'installation', 'installed': True, 'version': part}, 'configuration')
        for part in re.findall(r'(?<![\w.])[0-9]+\.[0-9]+(?:\.[0-9]+){0,2}(?![\w.])', text)[:1]
        if VERSION.fullmatch(part)])
    sources.observe('veyon', 'Veyon CLI', [cli, 'feature', 'list'], lambda text: [
        ({'type': 'features', 'features': sorted({line.strip() for line in text.splitlines()} & VEYON_FEATURES)},
         'configuration')])
    disabled, _ = sources.sources.run([cli, 'config', 'get', 'Features/DisabledFeatures'])
    if disabled is not None:
        uids = disabled.strip().split(';') if disabled.strip() else []
        if all(re.fullmatch(r'\{?[0-9a-fA-F-]{36}\}?', item) for item in uids):
            sources.add('veyon', 'Veyon CLI', [
                ({'type': 'configuration', 'disabled_feature_count': len(uids)}, 'configuration')])
    fields = {}
    keys = CONFIG_KEYS | MAX_KEYS if sources.maximal else CONFIG_KEYS
    missing, denied = 0, False
    started = time.monotonic()
    for key, name in keys.items():
        raw, reason = sources.sources.run([cli, 'config', 'get', key])
        value = scalar(raw) if raw is not None else ''
        denied |= 'Недостаточно прав' in (reason or '')
        is_port = name == 'port' or name.endswith('_port')
        if name == 'authentication' and value in AUTH:
            fields[name] = AUTH[value]
        elif is_port and value.isascii() and value.isdecimal() and is_int(int(value), 1, 65535):
            fields[name] = int(value)
        elif not is_port and name != 'authentication' and value in BOOLS:
            fields[name] = BOOLS[value]
        else:
            missing += 1
    groups = fields.pop('groups', None)
    rules = fields.pop('rules', None)
    if groups is not None and rules is not None:
        fields['access'] = 'groups' if groups else 'rules' if rules else 'authenticated'
    if fields:
        sources.add('veyon', 'Veyon CLI', [({'type': 'configuration', **fields},
                    'partial' if missing else 'configuration')], excluded=missing,
                    reason='permission' if denied else 'partial' if missing else 'none',
                    duration_ms=round((time.monotonic() - started) * 1000))
    else:
        sources.status('veyon', 'Veyon CLI', 'unavailable', excluded=missing,
                       reason='permission' if denied else 'failed', duration_ms=round((time.monotonic() - started) * 1000))
