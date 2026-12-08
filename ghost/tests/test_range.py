from contextlib import ExitStack
from pathlib import Path
import socket
import tempfile
from unittest.mock import patch
import sys
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
import range_lab
import ghost


class RangeTests(unittest.TestCase):
    def test_authorized_tcp_connect_has_a_local_rate_limit(self):
        try:
            listener = socket.socket()
        except PermissionError as error:
            self.skipTest(f'Loopback socket denied: {error}')
        with listener, tempfile.TemporaryDirectory() as temp, patch.dict('os.environ', XDG_RUNTIME_DIR=temp):
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            self.assertEqual(ghost.diagnose(*listener.getsockname())['confidence'], 'confirmed')
            with self.assertRaisesRegex(ValueError, '30 seconds'):
                ghost.diagnose(*listener.getsockname())

    def test_real_loopback_services(self):
        try:
            with socket.socket() as test:
                test.bind(('127.0.0.1', 0))
        except PermissionError as error:
            self.skipTest(f'Loopback socket denied: {error}')
        with ExitStack() as stack:
            services = range_lab.servers(stack)
            for service in services:
                threading.Thread(target=service.serve_forever, daemon=True).start()
                stack.callback(service.shutdown)
            for name, service in zip(('http', 'dns', 'tcp'), services, strict=True):
                with self.subTest(protocol=name):
                    ip, port = service.server_address
                    self.assertEqual(ip, '127.0.0.1')
                    self.assertEqual(range_lab.observe(name, port), service.answer)
                    service.answer = 'new-answer'
                    self.assertEqual(range_lab.observe(name, port), 'new-answer')
