"""Bounded GHOST v1 UART protocol for Linux, using termios."""
import os
import secrets
import select
import termios
import time
import tty
import zlib

MAX_LINE = 512
MAX_SNAPSHOT = 6144
BAUDS = {115200: termios.B115200}


def row(fact):
    values = ('R', *(fact[k] for k in ('kind', 'confidence', 'source', 'time', 'entity', 'via', 'detail')))
    values = [''.join(c if ord(c) >= 32 and ord(c) != 127 else ' ' for c in value) for value in values]
    fixed = '\t'.join(values[:-1]).encode()
    if len(fixed) + 1 >= MAX_LINE:
        raise ValueError('record metadata exceeds UART limit')
    limit = MAX_LINE - len(fixed) - 1
    detail = values[-1].encode()
    if len(detail) > limit:
        detail = detail[:limit - 3].decode('utf-8', 'ignore').encode() + b'...'
    return fixed + b'\t' + detail + b'\n'


def frames(snapshot, ident, maximum=MAX_SNAPSHOT):
    # Analysis entries reuse v1 event records and travel before bulk evidence.
    records = snapshot.get('notes', []) + snapshot.get('health', [])[:6] + sorted(snapshot['facts'], key=lambda f: f['confidence'] != 'unknown')
    selected = b''
    count = 0
    omitted = 0
    # Reserve room for an Unknown marker when a limited snapshot omits records.
    for fact in records:
        try:
            data = row(fact)
        except ValueError:
            omitted += 1
            continue
        if count >= 127 or len(selected) + len(data) > maximum - 128:
            omitted += 1
            continue
        selected += data
        count += 1
    if omitted:
        selected += f"R\tevent\tunknown\tUART\t{snapshot['time']}\tSnapshot limited\t\t{omitted} records omitted\n".encode()
        count += 1
    return (f"B\t{ident}\t{snapshot['time']}\t{count}\n".encode(), selected,
            f"E\t{ident}\t{zlib.crc32(selected)}\n".encode())


class Link:
    def __init__(self, path, baud=115200):
        self.fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            tty.setraw(self.fd)
            attr = termios.tcgetattr(self.fd)
            attr[2] &= ~(termios.HUPCL | getattr(termios, 'CRTSCTS', 0))
            attr[2] |= termios.CLOCAL | termios.CREAD
            attr[4] = attr[5] = BAUDS[baud]
            termios.tcsetattr(self.fd, termios.TCSANOW, attr)
            termios.tcflush(self.fd, termios.TCIOFLUSH)
        except BaseException:
            self.close()
            raise
        self.pending = bytearray()

    def close(self):
        os.close(self.fd)

    def send(self, data, deadline):
        pending = memoryview(data)
        while pending:
            if not select.select([], [self.fd], [], max(0, deadline - time.monotonic()))[1]:
                raise TimeoutError('UART write timeout')
            try:
                pending = pending[os.write(self.fd, pending):]
            except BlockingIOError:
                continue

    def expect(self, expected, deadline, *, startup=False):
        while time.monotonic() < deadline:
            line = self.receive(deadline)
            if line == expected:
                return
            if line.startswith(b'ERR\t') and (not startup or line == b'ERR\tversion'):
                raise ValueError(line.decode('ascii', 'replace'))
        raise TimeoutError('UART response timeout')

    def receive(self, deadline):
        while time.monotonic() < deadline:
            if b'\n' in self.pending:
                line, _, self.pending = self.pending.partition(b'\n')
                line = line.rstrip(b'\r')
                if len(line) > MAX_LINE:
                    raise ValueError('UART reply exceeds frame limit')
                return line
            if len(self.pending) > MAX_LINE:
                self.pending.clear()
                raise ValueError('UART reply exceeds frame limit')
            if not select.select([self.fd], [], [], max(0, deadline - time.monotonic()))[0]:
                break
            block = os.read(self.fd, 512)
            if not block:
                raise OSError('UART disconnected')
            self.pending.extend(block)
        raise TimeoutError('UART response timeout')

    def handshake(self):
        nonce = secrets.randbelow(2**32 - 1) + 1
        for _ in range(5):  # USB adapter may reset ESP on open.
            deadline = time.monotonic() + 1
            self.send(f'\nH\t{nonce}\t1\n'.encode(), deadline)
            try:
                self.expect(f'H\t{nonce}\t1\t{MAX_SNAPSHOT}'.encode(), deadline, startup=True)
                return
            except TimeoutError:
                continue
        raise TimeoutError('UART handshake timeout')

    def publish(self, snapshot):
        ident = secrets.randbelow(2**32 - 1) + 1
        deadline = time.monotonic() + 5
        for frame in frames(snapshot, ident):
            self.send(frame, deadline)
        self.expect(f'A\t{ident}'.encode(), deadline)

    def configure(self, key):
        deadline = time.monotonic() + 4
        self.send(f'K\t{key}\n'.encode(), deadline)
        self.expect(b'K\tOK', deadline)
