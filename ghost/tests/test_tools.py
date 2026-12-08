import argparse
import os
from pathlib import Path
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
import ghost
from agent_tools import RESULT_LIMIT, Tools, page, result_frames
from net_tools import Health, decode_dns, dns_explore, exercise, raw_dns, tcp_check, TYPES


class FixtureDNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, connection = self.request
        ident = struct.unpack_from('!H', data)[0]
        request_type = struct.unpack_from('!H', data, len(data) - 4)[0]
        values = {1: socket.inet_pton(socket.AF_INET, '192.0.2.31'),
                  28: socket.inet_pton(socket.AF_INET6, '2001:db8::31'),
                  5: b'\x05alias\xc0\x0c', 15: b'\x00\x0a\x04mail\xc0\x0c',
                  16: b'\x07fixture', 2: b'\x02ns\xc0\x0c'}
        result = values.get(request_type, b'')
        flags = 0x8183 if data[13:20] == b'missing' else 0x8180
        count = int(bool(result) and flags == 0x8180)
        packet = struct.pack('!6H', ident, flags, 1, count, 0, 0) + data[12:]
        if count:
            packet += b'\xc0\x0c' + struct.pack('!HHIH', request_type, 1, 45, len(result)) + result
        connection.sendto(packet, self.client_address)


class ValidationTests(unittest.TestCase):
    def test_frame_limits_and_pages(self):
        frames = list(result_frames(17, [('value', 'a' * 900)] * 30))
        self.assertLessEqual(max(map(len, frames)), 513)
        self.assertLessEqual(sum(len(frame.split(b'\t', 3)[-1]) for frame in frames[:-1]), RESULT_LIMIT)
        self.assertIn(b'limit', b''.join(frames))
        snapshot = {'time': '2026-01-01T00:00:00Z', 'facts': [{'kind': 'a'}] * 8}
        self.assertIn(('next', '5'), page(snapshot, 0))
        self.assertIn(('next', ''), page(snapshot, 5))
        self.assertEqual(page(snapshot, 8), [('error', 'cursor')])

    def test_no_network_for_unapproved_target_and_unknown_command(self):
        worker = Tools(('192.0.2.1', 443))
        stop = threading.Event()
        self.assertEqual(worker.prepare(['tcp', '192.0.2.2', '443'], {})(stop), [('error', 'tcp-not-authorized')])
        self.assertEqual(worker.prepare(['dns', 'example.org'], {})(stop), [('error', 'dns-not-authorized')])
        self.assertEqual(worker.prepare(['cmd', 'id'], {})(stop), [('error', 'invalid-task')])

    def test_tcp_rate_limit_uses_authorization_before_reserving(self):
        ticks = iter((1, 2, 31))
        worker = Tools(('192.0.2.1', 443), clock=lambda: next(ticks))
        stop = threading.Event()
        stop.set()
        with self.assertRaises(InterruptedError):
            worker.prepare(['tcp', '192.0.2.1', '443'], {})(stop)
        self.assertEqual(worker.prepare(['tcp', '192.0.2.1', '443'], {})(stop), [('error', 'rate-limit')])
        with self.assertRaises(InterruptedError):
            worker.prepare(['tcp', '192.0.2.1', '443'], {})(stop)

    def test_stats_delta_and_reset(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'eth-test'
            stats = path / 'statistics'
            stats.mkdir(parents=True)
            for name, value in {'operstate': 'up', 'carrier': '1', 'speed': '1000', 'ifindex': '7'}.items():
                (path / name).write_text(value)
            file = stats / 'rx_bytes'
            file.write_text('1000')
            health = Health(temp)
            with patch('net_tools.time.monotonic', side_effect=(1, 3, 5)):
                self.assertNotIn('rx_Bps', health.sample('t1')[0]['detail'])
                file.write_text('1400')
                sample = health.sample('t2')[0]['detail']
                self.assertIn('rx_Bps=200', sample)
                self.assertIn('link_Mbps=1000', sample)
                file.write_text('30')
                self.assertNotIn('rx_Bps', health.sample('t3')[0]['detail'])

    def test_private_password_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'secret'
            args = argparse.Namespace(ap_key_file=path, generate=False)
            path.write_text('fixture pass\n', encoding='ascii')
            path.chmod(0o600)
            self.assertEqual(ghost.ap_password(args), 'fixture pass')
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                ghost.ap_password(args)

    def test_dns_compression_cycle_rejected(self):
        packet = struct.pack('!6H', 1, 0x8180, 1, 0, 0, 0) + b'\xc0\x0c' + b'\x00\x01\x00\x01'
        with self.assertRaises(ValueError):
            decode_dns(packet, 1, 'ghost.test', 1)


class LiveToolsTests(unittest.TestCase):
    def setUp(self):
        try:
            with socket.socket() as test:
                test.bind(('127.0.0.1', 0))
        except PermissionError as error:
            self.skipTest(f'Loopback socket denied: {error}')

    def test_tcp_timing_and_cancel(self):
        with socket.socket() as service:
            service.bind(('127.0.0.1', 0))
            service.listen(2)
            stop = threading.Event()
            output = dict(tcp_check(*service.getsockname(), stop))
            self.assertEqual(output['tcp'], 'connected')
            self.assertGreaterEqual(float(output['ms']), 0)
            stop.set()
            with self.assertRaises(InterruptedError):
                tcp_check(*service.getsockname(), stop)

    def test_dns_each_record_and_nxdomain(self):
        with socketserver.UDPServer(('127.0.0.1', 0), FixtureDNS) as service:
            thread = threading.Thread(target=service.serve_forever, kwargs={'poll_interval': .05}, daemon=True)
            thread.start()
            try:
                stop = threading.Event()
                rows = dict(dns_explore('exercise.test', stop, service.server_address))
                self.assertEqual(rows['resolver'], '127.0.0.1')
                for kind in TYPES:
                    self.assertIn(kind, rows)
                    self.assertIn('answer', rows[kind + ' status'])
                self.assertIn('192.0.2.31', rows['A'])
                self.assertEqual(raw_dns(service.server_address, 'missing.test', 1, stop)[0], 'NXDOMAIN')
            finally:
                service.shutdown()
                thread.join()

    def test_lab_all_three_uses_live_responses(self):
        stop = threading.Event()
        http, dns, tcp = [dict(exercise(protocol, stop)) for protocol in ('http', 'dns', 'tcp')]
        self.assertEqual(http['Status'], '200 OK')
        self.assertRegex(http['X-Ghost-Challenge'], r'^[0-9a-f]{10}$')
        self.assertRegex(dns['TXT'], r'^[0-9a-f]{10}$')
        self.assertEqual(tcp['Length'], '00 0a · 10 B')
        self.assertEqual(bytes.fromhex(tcp['Payload']).decode(), tcp['ASCII'])
