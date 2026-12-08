#!/usr/bin/env python3
"""Real HTTP, DNS and TCP exercises on loopback with per-run answers."""
import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import secrets
import socket
import socketserver
import struct
import threading

HOST = '127.0.0.1'
NAME = b'\x08exercise\x05ghost\x04test\x00'
QUESTION = NAME + b'\x00\x10\x00\x01'


class HTTP(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(2)

    def do_GET(self):
        if self.path != '/exercise':
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('X-Ghost-Challenge', self.server.answer)
        self.send_header('Content-Length', '0')
        self.end_headers()


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        query, udp = self.request
        if not 12 <= len(query) <= 512:
            return
        ident, flags, questions, answers, authority, _ = struct.unpack('!6H', query[:12])
        if flags & 0xF800 or questions != 1 or answers or authority:
            return
        question = query[12:]
        if question[:len(QUESTION)].lower() != QUESTION:
            return
        value = self.server.answer.encode('ascii')
        rdata = bytes([len(value)]) + value
        packet = struct.pack('!6H', ident, 0x8400 | (flags & 0x0100), 1, 1, 0, 0) + QUESTION
        packet += b'\xc0\x0c' + struct.pack('!HHIH', 16, 1, 0, len(rdata)) + rdata
        udp.sendto(packet, self.client_address)


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        value = self.server.answer.encode('ascii')
        self.request.sendall(struct.pack('!H', len(value)) + value)


def servers(stack, ports=(0, 0, 0)):
    specs = ((HTTPServer, HTTP), (socketserver.UDPServer, DNS), (socketserver.TCPServer, TCP))
    result = []
    for port, (server, handler) in zip(ports, specs, strict=True):
        service = stack.enter_context(server((HOST, port), handler))
        service.answer = secrets.token_hex(5)
        result.append(service)
    return result


def observe(protocol, port):
    if protocol == 'http':
        conn = HTTPConnection(HOST, port, timeout=2)
        try:
            conn.request('GET', '/exercise')
            response = conn.getresponse()
            answer = response.getheader('X-Ghost-Challenge')
            if response.status != 200 or answer is None:
                raise ValueError('Missing HTTP challenge')
            return answer
        finally:
            conn.close()
    if protocol == 'dns':
        ident = secrets.randbelow(65536)
        query = struct.pack('!6H', ident, 0, 1, 0, 0, 0) + QUESTION
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(2)
            udp.connect((HOST, port))
            udp.send(query)
            response = udp.recv(512)
        offset = 12 + len(QUESTION)
        if (len(response) < offset + 13 or response[:12] != struct.pack('!6H', ident, 0x8400, 1, 1, 0, 0)
                or response[12:offset] != QUESTION or response[offset:offset+2] != b'\xc0\x0c'):
            raise ValueError('Unexpected DNS reply')
        rtype, rclass, _, size = struct.unpack('!HHIH', response[offset+2:offset+12])
        data = response[offset+12:]
        if rtype != 16 or rclass != 1 or len(data) != size or data[0] != size - 1:
            raise ValueError('Invalid TXT record')
        return data[1:].decode('ascii')
    with socket.create_connection((HOST, port), timeout=2) as tcp, tcp.makefile('rb') as reply:
        head = reply.read(2)
        if len(head) != 2:
            raise ValueError('Missing TCP frame')
        size, = struct.unpack('!H', head)
        if not 1 <= size <= 64:
            raise ValueError('Invalid TCP frame length')
        data = reply.read(size)
        if len(data) != size:
            raise ValueError('Incomplete TCP frame')
        return data.decode('ascii')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    serve = sub.add_parser('serve')
    for protocol in ('http', 'dns', 'tcp'):
        serve.add_argument('--' + protocol, type=int, default=0, metavar='PORT')
    check = sub.add_parser('check')
    check.add_argument('protocol', choices=('http', 'dns', 'tcp'))
    check.add_argument('port', type=int)
    check.add_argument('answer')
    args = parser.parse_args()
    try:
        if args.command == 'serve':
            with ExitStack() as stack:
                lab = servers(stack, (args.http, args.dns, args.tcp))
                for service in lab:
                    threading.Thread(target=service.serve_forever, daemon=True).start()
                    stack.callback(service.shutdown)
                for protocol, service in zip(('http', 'dns', 'tcp'), lab, strict=True):
                    print(f'{protocol.upper()} {HOST}:{service.server_address[1]}', flush=True)
                threading.Event().wait()
        elif secrets.compare_digest(observe(args.protocol, args.port).encode(), args.answer.strip().encode()):
            print('Ответ совпадает с текущим ответом сервиса.')
            return 0
        else:
            print('Ответ не совпадает с текущим ответом сервиса.')
            return 1
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError) as error:
        parser.exit(2, f'{error}\n')


if __name__ == '__main__':
    raise SystemExit(main())
