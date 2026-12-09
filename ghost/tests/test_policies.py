import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from test_archive import STAMP, fixture_archive

from analyst_model import make_context
from collector import policy_report
from diagnostics import diagnose, endpoint
from firewall_sources import nft_rules, xt_rules, firewalld, ufw_rules
from ghost_archive import Capture, CaptureWriter, encode
from network_sources import PolicySources, browser_policy, environment_proxy, routing
from policy_records import SECTIONS, record
from portable_sources import Privacy
from research import StudyStore, export_report
from veyon_controller import lab_config
from veyon_sources import collect_veyon

SECRET = 'forbidden-lab-secret-6'


class PolicyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_firewall_and_redaction(self):
        entries = [
            {'chain': {'family': 'inet', 'table': SECRET, 'name': 'input', 'hook': 'input', 'policy': 'drop', 'prio': 0}},
            {'rule': {'family': 'inet', 'table': SECRET, 'chain': 'input', 'comment': SECRET, 'expr': [
                {'match': {'left': {'payload': {'field': 'saddr'}}, 'op': '==',
                           'right': {'prefix': {'addr': '198.51.100.0', 'len': 24}}}},
                {'match': {'left': {'meta': {'key': 'iifname'}}, 'op': '==', 'right': 'lab0'}},
                {'counter': {'packets': 13, 'bytes': 640}}, {'accept': None},
            ]}},
        ]
        rows = [record('nftables', STAMP, item, limit) for item, limit in nft_rules(json.dumps({'nftables': entries}))]
        self.assertEqual(rows[0]['policy'], 'drop')
        self.assertEqual(rows[1]['conditions'][0]['value'], '198.51.100.0/24')
        self.assertEqual(rows[1]['packets'], 13)
        self.assertEqual(rows[1]['action'], 'accept')
        masked = Privacy(b'x' * 32).sections({'firewall': rows})['firewall']
        for token in (SECRET, '198.51.100.0', 'lab0'):
            self.assertNotIn(token, str(masked))
        xt = xt_rules('*nat\n:PREROUTING ACCEPT [0:0]\n[12:80] -A PREROUTING -p tcp --dport 443'
                      ' -m comment --comment "' + SECRET + '" -j DNAT --to-destination 192.0.2.1:8443\nCOMMIT\n', 'iptables')
        self.assertEqual(xt[1][0]['translated_port'], '8443')
        self.assertEqual(xt[1][0]['packets'], 12)
        self.assertNotIn(SECRET, str(xt))
        self.assertEqual(firewalld('public (active)\n  target: DROP\n  services: ssh\n')[1][0]['service'], 'ssh')
        self.assertEqual(ufw_rules('Status: active\nDefault: deny (incoming), allow (outgoing)\n')[1][0]['policy'], 'drop')

    def test_versions_corruption_context_and_study_isolation(self):
        fixture = fixture_archive(self.root / 'fixture.ghost', second=False)
        old = Capture(fixture).validate()
        legacy_path = self.root / 'legacy.ghost'
        with ZipFile(fixture) as source, ZipFile(legacy_path, 'w') as legacy:
            manifest = {**old.manifest, 'version': 1}
            manifest['members'] = {name: data for name, data in manifest['members'].items() if name.count('/') < 2}
            for member in manifest['members']:
                legacy.writestr(member, source.read(member))
            legacy.writestr('manifest.json', encode(manifest))
        self.assertEqual(Capture(legacy_path).validate().frame(0)['sections'], {})
        frame = old.frame(0)
        frame['sections']['firewall'] = [record('nftables', STAMP, {'mechanism': 'nftables',
            'type': 'chain', 'family': 'inet', 'hook': 'input', 'policy': 'drop'})]
        frame['sections']['dns'] = [record('resolv.conf', STAMP, {'type': 'server', 'address': '198.51.100.42'})]
        frame['sections']['veyon'] = [record('Veyon CLI', STAMP, {'type': 'configuration', 'authentication': 'key_file'})]
        path = self.root / 'final.ghost'
        writer = CaptureWriter(path, old.manifest['identity'], 'snapshot', [])
        with writer.open():
            writer.administrative([])
            writer.snapshot(frame)
            writer.changes([])
        self.assertEqual(Capture(path).validate().manifest['version'], 2)
        broken = self.root / 'broken.ghost'
        with ZipFile(path) as source, ZipFile(broken, 'w') as bad:
            self.assertTrue(all(f'snapshots/000/{name}.json' in source.namelist() for name in SECTIONS))
            for name in source.namelist():
                value = source.read(name)
                bad.writestr(name, value.replace(b'"drop"', b'"noop"') if name.endswith('/firewall.json') else value)
        with self.assertRaisesRegex(ValueError, 'Контрольная сумма'):
            Capture(broken).validate()
        store = StudyStore(self.root / 'state')
        result = store.add_path(path)
        report = store.report(result['id'], 0)
        self.assertEqual(store.raw(result['id'], 0, 'firewall')['total'], 1)
        self.assertIn(b'Firewall Intelligence', export_report(report, 'html'))
        packet, evidence = make_context(report, 'Какой firewall и Veyon? Какие DNS?')
        self.assertIn('"policy": "drop"', json.dumps(packet))
        self.assertNotIn('198.51.100.42', json.dumps(packet))
        self.assertTrue(any(fact['data']['kind'] == 'veyon' for fact in evidence.values()))
        other = store.add_path(legacy_path)
        self.assertNotIn('policies', store.report(other['id'], 0))

    def test_allowlists_and_veyon(self):
        browser = browser_policy(json.dumps({'ProxyMode': 'pac_script', 'ProxyPacUrl': 'https://x/' + SECRET,
                                             'URLBlocklist': [SECRET]}), 'chromium')
        self.assertTrue(browser['pac_present'])
        self.assertNotIn(SECRET, str(browser))
        env = list(environment_proxy({'http_proxy': f'http://user:{SECRET}@proxy.invalid:3128'}))
        self.assertNotIn(SECRET, str(env))
        rule = next(routing('[{"priority":100,"table":"main","src":"192.0.2.0/24","fwmark":1}]', 'ip'))
        self.assertEqual(rule[0]['action'], 'lookup')
        self.assertEqual(rule[1], 'partial')

        class Sources:
            def __init__(self):
                self.commands = {}

            def run(self, args):
                if 'show' in args:
                    return 'LoadState=loaded\nActiveState=active\n', ''
                if '--version' in args:
                    return 'Veyon 4.11.6', ''
                if 'feature' in args:
                    return 'RemoteView\n' + SECRET, ''
                values = {'Authentication/Method': '1', 'Network/VeyonServerPort': '11100',
                          'Service/MultiSession': 'false', 'Network/LocalConnectOnly': SECRET,
                          'Features/DisabledFeatures': '',
                          'AccessControl/AccessRestrictedToUserGroups': 'false',
                          'AccessControl/AccessControlRulesProcessingEnabled': 'true'}
                return values[args[-1]], ''

        policies = PolicySources(Sources(), STAMP)
        with patch('veyon_sources.component', side_effect=lambda name: '/usr/bin/veyon-cli' if name == 'cli' else None):
            collect_veyon(policies)
        data = policies.rows['veyon']
        self.assertTrue(any(row.get('authentication') == 'key_file' and row.get('access') == 'rules' for row in data))
        self.assertNotIn(SECRET, str(data))
        unsafe = self.root / 'input.json'
        unsafe.write_text(json.dumps({'category': 'firewall', 'observed_at': STAMP,
            'rows': [{'mechanism': 'nftables', 'type': 'rule', 'comment': SECRET}]}))
        with self.assertRaises(ValueError):
            policy_report(unsafe)
        with self.assertRaisesRegex(ValueError, 'отключён'):
            lab_config(None)

    def test_diagnostics_loopback_and_proxy_no_fallback(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class Fixture(BaseHTTPRequestHandler):
            def do_HEAD(self):
                self.send_response(407 if self.path.startswith('http://') else 451)
                self.send_header('X-Secret', SECRET)
                self.end_headers()

            def log_message(self, *_):
                pass

        rows = diagnose(endpoint('https://localhost', {'https'}), 1,
                        {'proxy': [{'pac_present': True}]}, STAMP, env={})
        self.assertEqual([(row['stage'], row['result']) for row in rows], [('proxy', 'skipped')])
        try:
            server = HTTPServer(('127.0.0.1', 0), Fixture)
        except PermissionError as error:
            self.skipTest(str(error))
        with server:
            runner = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .05}, daemon=True)
            runner.start()
            try:
                port = server.server_port
                rows = diagnose(endpoint(f'http://127.0.0.1:{port}', {'http'}), 1, {}, STAMP, env={})
                proxied = diagnose(endpoint('http://never-resolve.invalid', {'http'}), 1, {}, STAMP,
                                   env={'http_proxy': f'http://127.0.0.1:{port}'})
            finally:
                server.shutdown()
                runner.join(4)
        self.assertEqual([(row['stage'], row['result']) for row in rows],
                         [('dns', 'ok'), ('tcp', 'ok'), ('http', 'explicit_block')])
        self.assertNotIn(SECRET, str(rows))
        self.assertNotIn('127.0.0.1', str(rows))
        self.assertEqual(rows[-1]['code'], 451)
        self.assertEqual((proxied[-1]['path'], proxied[-1]['signal'], proxied[-1]['code']),
                         ('proxy', 'proxy_auth', 407))
        self.assertNotIn('never-resolve.invalid', str(proxied))


if __name__ == '__main__':
    unittest.main()
