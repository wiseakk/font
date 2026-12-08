"""Quality tests exercise Linux observations and explicitly synthetic admin exports."""
from datetime import datetime
import http.server
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
import openwrt
from analyst_model import AnswerError, Blocks, make_context, validate_block
from infrastructure import analyze, import_report
from import_wizard import preview
from local_sources import SS, deepen, collect_deep
from test_infrastructure import report, fixture_bundle

STAMP = '2026-01-01T10:00:00Z'
SOCKETS = """tcp LISTEN 0 128 127.0.0.1:11434 0.0.0.0:* users:(("ollama",pid=300,fd=5))
tcp LISTEN 0 128 [::1]:11434 [::]:* users:(("ollama",pid=300,fd=6))
tcp LISTEN 0 128 0.0.0.0:3128 0.0.0.0:* users:(("tinyproxy",pid=301,fd=5))
tcp LISTEN 0 128 192.0.2.2:3128 0.0.0.0:* users:(("tinyproxy",pid=302,fd=5))
udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*
tcp LISTEN 0 128 127.0.0.1:9050 0.0.0.0:* users:(("python3",pid=800,fd=5))
"""


def fixture_network():
    snapshot, imports = fixture_bundle()
    snapshot['time'] = STAMP
    snapshot['facts'].extend([
        {'kind': 'address', 'source': 'ip -j address', 'entity': '2001:db8::2/64', 'detail': '', 'time': STAMP,
         'via': 'test0', 'confidence': 'confirmed'},
        {'kind': 'neighbor', 'source': 'ip -j neigh', 'entity': '192.0.2.40',
         'detail': 'NUD=REACHABLE · MAC=02:00:00:00:00:40', 'time': STAMP, 'via': 'test0', 'confidence': 'confirmed'},
    ])
    imports += report('dhcp', 'admin-lease', [
        {'ip': '192.0.2.40', 'mac': '02:00:00:00:00:40', 'state': 'bound', 'expires_at': '2026-01-01T11:00:00Z'},
        {'ip': '192.0.2.9', 'mac': '02:00:00:00:00:09', 'state': 'bound', 'expires_at': '2026-01-01T09:00:00Z'},
    ])
    imports += report('router', 'Fixture AP', [
        {'mac': '02:00:00:00:00:09', 'state': 'active', 'observed_association': True}
    ])

    def run(argv):
        if argv == SS:
            return SOCKETS, ''
        if argv[0] == 'ip':
            return json.dumps([{'ifname': 'wg-lab', 'linkinfo': {'info_kind': 'wireguard'}}]), ''
        if argv[0] == 'bridge':
            return json.dumps([{'master': 'test0', 'ifname': 'port2', 'mac': '02:00:00:00:00:40'},
                               {'master': 'test0', 'ifname': 'port2', 'mac': '02:00:00:00:00:55', 'state': 'permanent'}]), ''
        return None, 'Не установлен локальный LLDP.'
    return deepen(snapshot, run, lambda _: None), imports


class DeepTests(unittest.TestCase):
    def test_scoped_counts_and_semantic_limits(self):
        result = analyze(*fixture_network())
        deep = result['deep']
        self.assertEqual(len(deep['sections']), 6)
        self.assertEqual(deep['counts']['lease']['nodes'], 1)
        self.assertEqual(deep['counts']['active']['nodes'], 2)
        self.assertGreater(deep['counts']['router']['nodes'], 0)
        self.assertLess(deep['counts']['local']['nodes'], result['counts']['known'])
        self.assertTrue(all(row['applicable'] for row in deep['rules'].values()))
        self.assertTrue(any(row['topic'] == 'local_lldp' and row['status'] == 'unavailable' for row in deep['sources']))
        self.assertFalse(any(row.get('mac') == '02:00:00:00:00:55' for row in result['evidence'].values()))
        own = next(node for node in result['devices'] if node['roles'][0]['role'] == 'self')
        self.assertEqual([role['role'] for role in own['roles']], ['self'])
        self.assertTrue(any(row['kind'] == 'configured_route' for row in result['links']))
        self.assertTrue(any(result['evidence'][ref]['topic'] == 'wireguard' for ref in deep['tunnels']))

    def test_service_ownership_grouping_scope_and_model_projection(self):
        value = analyze(*fixture_network())
        services = [value['evidence'][ref] for ref in value['deep']['services']]
        by_name = {row['process']: row for row in services}
        self.assertFalse(by_name['ollama']['listens_nonloopback'])
        self.assertEqual(len(by_name['ollama']['binds']), 2)
        self.assertEqual(len(by_name['tinyproxy']['binds']), 2)
        self.assertEqual(by_name['tinyproxy']['category'], 'proxy')
        self.assertEqual(by_name['python3']['purpose_confidence'], 'unknown')
        self.assertTrue(by_name['']['binds'][0]['port_hint'])
        self.assertNotIn('pid=', json.dumps(services))
        packet, _ = make_context(value, 'Как устроены службы?')
        self.assertEqual(len(packet['checks']), 6)
        self.assertFalse(any(f['kind'] == 'local_service' for f in packet['facts']))
        self.assertIn('local_ai', {f['application'] for f in packet['facts'] if f['kind'] == 'service_group'})
        self.assertNotIn('127.0.0.1', json.dumps(packet))

    def test_runtime_socket_is_proven_locally(self):
        try:
            listener = socket.socket()
        except PermissionError as exc:
            self.skipTest(str(exc))
        with listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            report_value = analyze(collect_deep())
            records = [report_value['evidence'][ref] for ref in report_value['deep']['services']]
            record = next((record for record in records if any(
                row['port'] == port and row['protocol'] == 'tcp' and row['reach'] == 'loopback'
                for row in record['binds'])), None)
            self.assertIsNotNone(record)
            self.assertIsNotNone(record['basis'])
            if any(row['source'] == ' '.join(SS) and row['status'] == 'available'
                   for row in report_value['deep']['sources']):
                self.assertTrue(record['confirmed_owner'])

    def test_six_overclaims_and_repeated_answer_facts(self):
        _, index = make_context(analyze(*fixture_network()), 'Объясни сеть')
        ref = next(iter(index))
        wrong = [
            'IPv4 и IPv6 на интерфейсе подтверждают сегментацию.',
            'Наличие сокетов подтверждает серверную роль компьютера.',
            'Настроенный маршрут доказывает физическую топологию.',
            'Повторяющийся порт указывает на динамический протокол.',
            'Обезличивание означает, что в снимке нет исходных IP.',
            'Число обнаруженных узлов равно числу всех устройств.',
            'В снимке отсутствуют IPv6-адреса.',
            'Локальные сокеты не отражены в наблюдениях.',
            'Не видно привязок к протоколам за пределами TCP.',
            'Не подтверждается, какие именно устройства или процессы используют эти привязки.',
            'Привязка прокси к порту с wildcard указывает на то, что он перехватывает трафик.',
        ]
        for sentence in wrong:
            with self.subTest(sentence=sentence), self.assertRaises(AnswerError):
                validate_block({'kind': 'analysis', 'text': sentence, 'refs': [ref]}, index)
        blocks = Blocks(index, lambda _items: None)
        duplicate = {'kind': 'fact', 'text': '', 'refs': [ref]}
        blocks.append(json.dumps({'blocks': [duplicate, duplicate]}))
        self.assertEqual(len(blocks.finish('stop')['items']), 1)
        text = 'Настроенный маршрут не доказывает физическую топологию.'
        self.assertEqual(validate_block({'kind': 'analysis', 'text': text, 'refs': [ref]}, index)['text'], text)
        route = next(ref for ref, row in index.items() if row['data'].get('relation') == 'configured_route')
        with self.assertRaises(AnswerError):
            validate_block({'kind': 'hypothesis', 'text': 'Возможно, устройства соединены через коммутатор.', 'refs': [route]}, index)
        proxy = next(ref for ref, row in index.items() if row['data'].get('application') == 'proxy')
        with self.assertRaises(AnswerError):
            validate_block({'kind': 'hypothesis', 'text': 'Возможно, прокси работает как NAT.', 'refs': [proxy]}, index)
        with self.assertRaises(AnswerError):
            validate_block({'kind': 'hypothesis', 'text': 'Возможно, прокси используется для доступа к Ollama.', 'refs': [proxy]}, index)

    def test_lack_of_source_stays_unknown(self):
        metadata = {'kind': 'dhcp', 'source': 'NetworkManager', 'entity': 'DNS', 'detail': '192.0.2.1',
                    'time': STAMP, 'via': 'test0', 'confidence': 'confirmed'}
        result = analyze({'time': STAMP, 'facts': [metadata], 'deep_observations': []})
        counts = result['deep']['counts']
        self.assertEqual(counts['local']['nodes'], 1)
        self.assertEqual(counts['active']['nodes'], 0)
        self.assertFalse(result['deep']['availability']['lease'])
        self.assertTrue(any(row['topic'] == 'router' and row['status'] == 'missing' for row in result['deep']['sources']))


class ImportTests(unittest.TestCase):
    def test_auto_mapping_preview_identity_conflict_and_no_commit(self):
        text = 'IP Address;MAC Address;Host Name;Online\n192.0.2.3;020000000003;Printer;yes\n192.0.2.3;020000000003;Printer;yes\n192.0.2.3;020000000004;Other;no\n'
        first, data = preview('Router.csv', text, {}, set())
        self.assertEqual(first['mapping']['ip'], 'IP Address')
        self.assertEqual(data, [])
        self.assertEqual(first['invalid'], 3)
        info, rows = preview('Router.csv', text, {'observed_at': STAMP, 'scope': 'if:test0'}, set())
        self.assertEqual((info['ready'], info['duplicates'], info['conflicts']), (2, 1, 1))
        self.assertEqual(rows[0]['state'], 'active')
        again, _ = preview('Router.csv', text, {'observed_at': STAMP, 'scope': 'if:test0'}, {row['id'] for row in rows})
        self.assertEqual((again['ready'], again['duplicates']), (0, 3))

    def test_switch_matrix_and_native_leases(self):
        data = 'VLAN\tMAC Address\tInterface\n12\t02:00:00:00:00:44\tGi0/4\n'
        info, rows = preview('Switch.tsv', data, {'kind': 'switch', 'observed_at': STAMP, 'scope': 'lab:12',
                                                  'switch_asset': 'switch-4'}, set())
        self.assertEqual(info['ready'], 1)
        self.assertEqual(rows[0]['peer']['asset'], 'switch-4')
        self.assertEqual(rows[0]['peer_port'], 'Gi0/4')
        self.assertEqual(rows[0]['scope'], 'lab:12/vlan:12')
        info, rows = preview('dnsmasq.leases', '0 02:00:00:00:00:0a 192.0.2.10 printer *\n',
                             {'observed_at': STAMP}, set())
        self.assertEqual(info['ready'], 1)
        self.assertTrue(rows[0]['lease_indefinite'])


class OpenWrtTests(unittest.TestCase):
    def test_https_transport_requires_trust_on_isolated_loopback(self):
        if not shutil.which('openssl'):
            self.skipTest('openssl unavailable')
        captured = []

        class Fixture(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                captured.append((self.path, request['params'][1:]))
                body = b'{"jsonrpc":"2.0","id":1,"result":[0,{"clients":{}}]}'
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        try:
            server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
        except PermissionError as exc:
            self.skipTest(str(exc))
        with server, tempfile.TemporaryDirectory() as temp:
            certificate = Path(temp) / 'cert.pem'
            key = Path(temp) / 'key.pem'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                            '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
                            '-keyout', str(key), '-out', str(certificate)], check=True, capture_output=True, timeout=15)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(certificate, key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            worker = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .05}, daemon=True)
            worker.start()
            try:
                with patch('openwrt.target', return_value='127.0.0.1'):
                    arguments = ('127.0.0.1', server.server_port)
                    rpc = ('a' * 32, 'association', 'phy0-ap0')
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        openwrt.call(*arguments, ssl.create_default_context(), *rpc)
                    trusted = ssl.create_default_context(cafile=certificate)
                    self.assertEqual(openwrt.call(*arguments, trusted, *rpc), {'clients': {}})
                self.assertEqual(captured, [('/ubus', ['hostapd.phy0-ap0', 'get_clients', {}])])
            finally:
                server.shutdown()
                worker.join()

    def test_read_only_request_and_client_projection(self):
        timestamp = datetime.fromisoformat(STAMP)
        payload = {'clients': {'02:00:00:00:00:09': {'assoc': True, 'authorized': True, 'signal': -23},
                               '02:00:00:00:00:07': {'assoc': False, 'authorized': True}}}
        with patch('openwrt.http.client.HTTPSConnection') as conn:
            response = conn.return_value.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': [0, payload]}).encode()
            context = ssl.create_default_context()
            actual = openwrt.call('192.168.10.1', 443, context, 'a' * 32, 'association', 'phy0-ap0')
            args = conn.return_value.request.call_args.args
            self.assertEqual(args[:2], ('POST', '/ubus'))
            frame = json.loads(args[2])
            self.assertEqual(frame['params'][1:], ['hostapd.phy0-ap0', 'get_clients', {}])
            conn.return_value.request.assert_called_once()
            self.assertTrue(context.check_hostname)
        result = openwrt.make_report(actual, 'association', 'phy0-ap0', 'if:test0', timestamp, 'router test')
        self.assertNotIn('signal', json.dumps(result))
        self.assertEqual(len(result['rows']), 1)
        self.assertTrue(result['rows'][0]['observed_association'])
        for address in ('localhost', '8.8.8.8', '127.0.0.1', 'https://192.168.10.1/'):
            with self.assertRaises(ValueError):
                openwrt.target(address)
        with self.assertRaises(ValueError):
            openwrt.command('delete', 'phy0-ap0')

    def test_report_contains_only_bound_leases_in_selected_interface(self):
        payload = {'interface': {'lan': {'leases': [
            {'hostname': 'test', 'flags': ['bound'], 'address': '192.0.2.10', 'mac': '020000000010', 'valid': 60},
            {'flags': ['static'], 'address': '192.0.2.11', 'mac': '020000000011'},
        ]}, 'guest': {'leases': [{'flags': ['bound'], 'address': '192.0.2.12'}]}}}
        exported = openwrt.make_report(payload, 'ipv4', 'lan', 'if:test0', datetime.fromisoformat(STAMP), 'authorized')
        rows = import_report('router.json', json.dumps(exported).encode())
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['expires_at'], '2026-01-01T10:01:00+00:00')
