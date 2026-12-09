"""Export selected proxy presence flags from the consenting user's session."""
import os
import stat

from ghost_archive import decode, encode, timestamp, utc
from network_sources import environment_proxy
from policy_records import MODES, valid_fields

FORMAT = 'ghost.session/1'
MAX_BYTES = 16384
STATUSES = {'available', 'unavailable', 'not_provided'}


def write_context(path, sources):
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError('Создайте контекст от обычного пользователя внутри его сеанса.')
    proxy = [fields for fields, _ in environment_proxy(os.environ)]
    status = 'not_provided'
    if os.environ.get('DBUS_SESSION_BUS_ADDRESS'):
        mode, _ = sources.run(['gsettings', 'get', 'org.gnome.system.proxy', 'mode'])
        pac, _ = sources.run(['gsettings', 'get', 'org.gnome.system.proxy', 'autoconfig-url'])
        value = (mode or '').strip().strip("'")
        if value in MODES or pac is not None:
            row = {'type': 'desktop'}
            if value in MODES:
                row['mode'] = value
            if pac is not None:
                row['pac_present'] = pac.strip() not in ("''", "@s ''")
            proxy.append(row)
        status = 'available' if value in MODES and pac is not None else 'unavailable'
    data = encode({'format': FORMAT, 'time': utc(), 'proxy': proxy, 'desktop_status': status})
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(data)


def read_context(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as file:
        info = os.fstat(file.fileno())
        if not (stat.S_ISREG(info.st_mode) and info.st_uid > 0 and stat.S_IMODE(info.st_mode) == 0o600
                and (os.geteuid() in (0, info.st_uid))):
            raise ValueError('Нужен обычный файл контекста пользователя с правами 0600.')
        raw = file.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError('Файл контекста превысил допустимый размер.')
    value = decode(raw)
    if (not isinstance(value, dict) or set(value) != {'format', 'time', 'proxy', 'desktop_status'}
            or value['format'] != FORMAT or not isinstance(value['proxy'], list) or len(value['proxy']) > 8
            or not isinstance(value['desktop_status'], str) or value['desktop_status'] not in STATUSES
            or not all(valid_fields('proxy', row) for row in value['proxy'])):
        raise ValueError('Некорректный контекст сеанса.')
    timestamp(value['time'])
    return {**value, 'uid': info.st_uid}
