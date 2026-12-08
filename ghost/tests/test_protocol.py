import json
import os
from pathlib import Path
import pty
import secrets
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'linux'))
import ghost
from wire import Link, MAX_LINE, MAX_SNAPSHOT, frames


class SnapshotTests(unittest.TestCase):
    def test_collection_sources(self):
        data = ghost.collect()
        self.assertTrue(data['facts'])
        for record in data['facts']:
            self.assertTrue(record['source'])
            self.assertRegex(record['time'], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
            self.assertIn(record['confidence'], ('confirmed', 'inferred', 'unknown'))

    def test_unavailable_sources_do_not_invent_devices(self):
        with patch.object(ghost, 'command', return_value=(None, 'unavailable')), patch.object(ghost, 'read', return_value=None):
            data = ghost.collect()
        self.assertTrue(data['facts'])
        self.assertTrue(all(fact['confidence'] == 'unknown' for fact in data['facts']))

    def test_falls_back_to_real_source_format(self):
        lines = {'/etc/resolv.conf': 'nameserver 192.0.2.90\n',
                 '/proc/net/arp': 'header\n192.0.2.5 0x1 0x2 00:11:22:33:44:55 * eth0\n'}
        with patch.object(ghost, 'command', return_value=(None, 'unavailable')), patch.object(ghost, 'read', side_effect=lines.get):
            data = ghost.collect()
        peers = [r for r in data['facts'] if r['kind'] == 'neighbor' and r['confidence'] == 'confirmed']
        self.assertEqual([r['entity'] for r in peers], ['192.0.2.5'])
        self.assertEqual(peers[0]['source'], '/proc/net/arp')
        self.assertIn('NUD Unknown', peers[0]['detail'])

    def test_mdns_keeps_only_cached_service_ptrs(self):
        cache = [{'key': {'type': 12, 'name': '_http._tcp.local'}, 'rrs': [{}]},
                 {'key': {'type': 12, 'name': '_ssh._tcp.local'}, 'rrs': []},
                 {'key': {'type': 1, 'name': 'machine.local'}, 'rrs': [{}]}]
        scopes = [{'protocol': 'dns', 'cache': cache}, {'protocol': 'mdns', 'ifname': 'eth0', 'cache': cache}]
        self.assertEqual(list(ghost.mdns_service_keys(scopes)), [('_http._tcp.local', 'eth0')])

    def test_registry_prefix_is_not_inferred_for_private_mac(self):
        self.assertIsNone(ghost.eligible_oui('02:11:22:33:44:55'))
        self.assertIsNone(ghost.eligible_oui('01:11:22:33:44:55'))
        prefix = ghost.eligible_oui('00:11:22:33:44:55')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'oui.txt'
            path.write_text('00-11-22 (hex) Fixture organization\n', encoding='utf-8')
            source, vendors = ghost.oui_matches({prefix}, [str(path)])
            self.assertEqual(source, str(path))
            self.assertEqual(vendors[prefix], 'Fixture organization')

    def test_wire_limits_and_utf8(self):
        sample = dict(kind='event', entity='Е' * 3, source='fixture',
                      detail='я' * 700, via='', time=ghost.stamp(), confidence='confirmed')
        _, rows, _ = frames({'facts': [sample] * 500, 'time': sample['time']}, 1)
        self.assertLessEqual(len(rows), MAX_SNAPSHOT)
        self.assertTrue(all(len(line) <= MAX_LINE for line in rows.splitlines()))
        self.assertIn('records omitted', rows.decode())


class FirmwareTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.build.cleanup)
        cls.binary = Path(cls.build.name) / 'peer'
        subprocess.run(['g++', '-std=c++17', '-Wall', '-Wextra', '-Werror',
                        '-I' + str(ROOT / 'tests/native'), str(ROOT / 'tests/native/peer.cpp'),
                        '-o', str(cls.binary)], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.fs = Path(tmp.name)
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        self.device = os.ttyname(slave)
        self.peer = subprocess.Popen([self.binary, self.fs, str(master)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, pass_fds=(master,))
        self.addCleanup(self.close_peer)
        self.link = Link(self.device)
        self.addCleanup(self.close_link)
        self.link.handshake()
        self.key = secrets.token_urlsafe(18)
        self.link.configure(self.key)

    def close_peer(self):
        self.peer.stdin.close()
        try:
            self.peer.wait(timeout=3)
        finally:
            if self.peer.poll() is None:
                self.peer.kill()
                self.peer.wait()
            self.peer.stdout.close()

    def close_link(self):
        if self.link is not None:
            self.link.close()

    def control(self, cmd):
        self.peer.stdin.write(cmd + b'\n')
        self.peer.stdin.flush()
        self.assertTrue(select.select([self.peer.stdout], [], [], 3)[0], 'native peer did not respond')
        return self.peer.stdout.readline().strip()

    def http(self, path, body=None, token=None, extra=b''):
        method = 'GET' if body is None else 'POST'
        request = f'{method} {path} HTTP/1.1\r\nHost: 192.168.4.1\r\nX-Ghost: 1\r\n'.encode() + extra
        if token:
            request += f'Authorization: Bearer {token}\r\n'.encode()
        if body is not None:
            request += f'Content-Length: {len(body)}\r\nContent-Type: text/plain\r\n'.encode()
        raw = bytes.fromhex(self.control(b'HTTP ' + (request + b'\r\n' + (body or b'')).hex().encode()).decode())
        head, _, content = raw.partition(b'\r\n\r\n')
        return int(head.split()[1]), content

    def status(self):
        code, raw = self.http('/api/status')
        self.assertEqual(code, 200)
        return json.loads(raw)

    def join(self, nick):
        code, body = self.http('/api/join', nick.encode())
        self.assertEqual(code, 200)
        return json.loads(body)['token']

    def messages(self, token):
        code, data = self.http('/api/messages', token=token)
        self.assertEqual(code, 200)
        return json.loads(data)

    def test_real_agent_pty_status_offline_and_reconnect(self):
        self.assertEqual((self.fs / 'ap.key').read_text(), self.key)
        self.assertEqual(self.status()['agent'], 'offline')
        real = ghost.collect()
        self.link.publish(real)
        payload = self.status()
        self.assertEqual(payload['agent'], 'online')
        self.assertEqual(payload['updated'], real['time'])
        self.assertEqual(payload['rows'].encode(), frames(real, 1)[1])
        self.link.close()
        self.assertEqual(self.control(b'TIME 120001'), b'OK')
        self.assertEqual(self.status()['agent'], 'offline')
        self.assertEqual(self.status()['rows'], payload['rows'])
        self.link = Link(self.device)
        self.link.handshake()
        self.link.publish(ghost.collect())
        self.assertEqual(self.status()['agent'], 'online')

    def test_cli_sends_and_acknowledges_over_pty(self):
        self.close_link()
        self.link = None
        result = subprocess.run([sys.executable, ROOT / 'linux/ghost.py', '--once', '--uart', self.device],
                                capture_output=True, timeout=30, check=True, text=True)
        self.assertRegex(result.stdout, r'\d{4}-.* UART ACK')
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertEqual(self.status()['agent'], 'online')
        self.assertIn('summary:local', self.status()['rows'])

    def test_bad_uart_frames_leave_previous_snapshot_untouched(self):
        now = time.monotonic
        snapshot = ghost.collect()
        self.link.publish(snapshot)
        previous = self.status()['rows']
        begin, rows, end = frames(snapshot, 17)
        for payload, reason in [
            (begin + rows + b'E\t17\t0\n', b'invalid-frame'),
            (b'x' * 800 + b'\n', b'line-limit'),
            (b'H\t123\t2\n', b'version'),
        ]:
            self.link.send(payload, now() + 2)
            self.link.expect(b'ERR\t' + reason, now() + 2)
            self.assertEqual(self.status()['rows'], previous)
        self.link.handshake()
        self.link.send(begin + rows, now() + 2)
        self.assertEqual(self.control(b'TIME 8001'), b'OK')
        self.link.send(end, now() + 2)
        self.link.expect(b'ERR\ttransaction', now() + 2)
        self.assertEqual(self.status()['rows'], previous)
        self.link.publish(snapshot)

    def test_radar_job_and_chat_can_share_http_and_uart(self):
        from agent_tools import result_frames
        deadline = lambda: time.monotonic() + 2
        self.assertEqual(self.http('/api/job', b'lab\thttp')[0], 503)
        self.link.send(b'P\t1\n', deadline())
        self.link.expect(b'J\tidle', deadline())
        started = json.loads(self.http('/api/job', b'lab\thttp')[1])
        self.assertEqual(started['state'], 'queued')
        job_id = started['id']
        self.link.send(b'P\t1\n', deadline())
        self.link.expect(f'J\tstart\t{job_id}\tlab\thttp'.encode(), deadline())
        token = self.join('Tester')
        self.http('/api/radar', b'scan')
        self.assertEqual(self.http('/api/send', b'0\nhello', token)[0], 204)
        radar = json.loads(self.http('/api/radar')[1])
        self.assertEqual(radar['total'], 2)
        self.assertEqual(radar['counts'][0], 1)
        self.assertNotIn('bssid', str(radar).lower())
        self.assertEqual(self.http('/api/radar', b'scan')[0], 429)
        for frame in result_frames(job_id, [('protocol', 'http'), ('Status', '200 OK')]):
            self.link.send(frame, deadline())
        self.link.expect(b'Q\tOK', deadline())
        report = json.loads(self.http('/api/job')[1])
        self.assertEqual(report['state'], 'done')
        self.assertIn('200 OK', report['rows'])
        self.assertEqual(self.messages(token)['messages'][0]['body'], 'hello')

    def test_cancel_stale_job_and_reject_bad_checksum(self):
        from agent_tools import result_frames
        deadline = lambda: time.monotonic() + 2
        self.link.send(b'P\t1\n', deadline())
        self.link.expect(b'J\tidle', deadline())
        job = json.loads(self.http('/api/job', b'dns\texercise.test')[1])
        ident = job['id']
        self.link.send(b'P\t1\n', deadline())
        self.link.expect(f'J\tstart\t{ident}\tdns\texercise.test'.encode(), deadline())
        self.assertEqual(json.loads(self.http('/api/job/cancel', str(ident).encode())[1])['state'], 'cancelled')
        for frame in result_frames(ident, [('TXT', 'discarded')]):
            self.link.send(frame, deadline())
        self.link.expect(b'Q\tstale', deadline())
        self.assertEqual(json.loads(self.http('/api/job')[1])['rows'], '')
        self.control(b'TIME 1700')
        ident = json.loads(self.http('/api/job', b'lab\ttcp')[1])['id']
        self.link.send(b'P\t1\n', deadline())
        self.link.expect(f'J\tstart\t{ident}\tlab\ttcp'.encode(), deadline())
        self.link.send(b'T\nT\t1\n', deadline())
        self.link.send(b'P\t1\n', deadline())
        self.link.expect(f'J\tkeep\t{ident}'.encode(), deadline())
        self.link.send(f'T\t{ident}\t0\tkey\tvalue\nT\t{ident}\tE\t1\t0\n'.encode(), deadline())
        self.link.expect(b'Q\tbad', deadline())
        self.assertIn('error\ttransfer', json.loads(self.http('/api/job')[1])['rows'])

    def test_replies_stay_inside_the_original_thread(self):
        alice, bob, guest = (self.join(name) for name in ('Alice', 'Bob', 'Guest'))
        bob_id = self.messages(bob)['self']
        alice_id = self.messages(alice)['self']
        self.assertEqual(self.http('/api/send', f'{bob_id}\nA private message'.encode(), alice)[0], 204)
        original = self.messages(bob)['messages'][0]['id']
        self.assertEqual(self.http('/api/reply', f'{alice_id}\n{original}\nPrivate reply'.encode(), bob)[0], 204)
        self.assertEqual(self.messages(alice)['messages'][-1]['reply_to'], original)
        self.assertEqual(self.http('/api/reply', f'0\n{original}\nCross-thread'.encode(), bob)[0], 404)
        self.assertEqual(self.http('/api/reply', f'{alice_id}\n{original}\nGuess'.encode(), guest)[0], 404)
        self.assertEqual(self.messages(guest)['messages'], [])

    def test_messenger_isolation_reconnect_and_bounds(self):
        a, b, c = [self.join(nick) for nick in ('Alice', 'Боб', 'Carol')]
        bob = self.messages(b)['self']
        msg = '<img src=x onerror=alert(1)> \\ "'
        self.assertEqual(self.http('/api/send', f'{bob}\n{msg}'.encode(), a)[0], 204)
        self.assertEqual(self.messages(a)['messages'][0]['body'], msg)
        first_age = self.messages(a)['messages'][0]['age_ms']
        self.assertGreaterEqual(first_age, 0)
        self.assertEqual(self.http('/api/send', b'0\nspam', a)[0], 429)
        self.control(b'TIME 1200')
        self.assertGreaterEqual(self.messages(b)['messages'][0]['age_ms'] - first_age, 1200)
        self.assertEqual(self.messages(b)['messages'][0]['body'], msg)
        self.assertFalse(self.messages(c)['messages'])
        self.assertEqual(self.http('/api/messages')[0], 401)
        self.assertEqual(self.http('/api/nick', b'Carol', b)[0], 409)
        self.assertEqual(self.http('/api/nick', b'New', b)[0], 204)
        self.assertEqual(self.http('/api/send', b'0\n' + b'x' * 241, a)[0], 400)
        self.assertEqual(self.http('/api/send', b'x' * 273, a)[0], 413)
        self.assertEqual(self.http('/api/send', b'0\n\xff', a)[0], 400)
        self.assertEqual(self.http('/api/send', b'0\nhello', b, b'Transfer-Encoding: chunked\r\n')[0], 400)
        self.assertEqual(self.control(b'TIME 18001'), b'OK')
        self.assertEqual(self.messages(b)['nick'], 'New')
        self.assertEqual(self.messages(b)['messages'][0]['body'], msg)
        for i in range(22):
            self.control(b'TIME 751')
            self.assertEqual(self.http('/api/send', b'0\n' + str(i).encode(), a)[0], 204)
        self.assertEqual(len(self.messages(c)['messages']), 20)
        self.assertEqual(self.control(b'TIME 1800001'), b'OK')
        self.assertEqual(self.http('/api/messages', token=b)[0], 401)


if __name__ == '__main__':
    unittest.main()
