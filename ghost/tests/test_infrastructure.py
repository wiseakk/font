"""Controlled administrative reports use RFC documentation addresses."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
from infrastructure import analyze, brief, compact_page, compare, import_report
from test_intelligence import make_fixture

STAMP = '2026-01-01T10:00:00Z'
LATER = '2026-01-01T10:04:00Z'


def report(kind, source, rows, at=STAMP, scope='if:test0'):
    return import_report(source + '.json', json.dumps({'kind': kind, 'scope': scope,
                                'observed_at': at, 'source': source, 'rows': rows}).encode())


def fixture_bundle():
    linux = make_fixture()
    dhcp = report('dhcp', 'DHCP lab', [
        {'ip': '192.0.2.9', 'mac': '02:00:00:00:00:09', 'name': 'Client fixture', 'state': 'bound'},
        {'ip': '192.0.2.9', 'mac': '02:00:00:00:00:09', 'name': 'Client fixture', 'state': 'bound'},
        {'ip': '192.0.2.40', 'mac': '02:00:00:00:00:40', 'state': 'bound'},
    ])
    router = report('router', 'Router lab', [
        {'ip': '192.0.2.9', 'mac': '02:00:00:00:00:09', 'state': 'active'},
        {'ip': '192.0.2.40', 'mac': '02:00:00:00:00:40', 'state': 'inactive'},
    ])
    admin = report('inventory', 'Inventory lab', [
        {'asset': 'sw-a', 'name': 'Коммутатор A', 'role': 'switch', 'ip': '192.0.2.3'},
        {'asset': 'srv-a', 'name': 'Сервер A', 'role': 'server', 'ip': '192.0.2.4', 'mac': '02:00:00:00:00:44',
         'peer_asset': 'sw-a', 'port': 'nic0', 'peer_port': 'Gi0/2', 'relation': 'physical'},
        {'asset': 'print-a', 'name': 'Принтер A', 'role': 'printer', 'ip': '192.0.2.40', 'mac': '02:00:00:00:00:40'},
    ])
    fdb = report('switch', 'FDB lab', [
        {'mac': '02:00:00:00:00:09', 'peer_asset': 'sw-a', 'peer_port': 'Gi0/6'},
    ])
    lldp = report('lldp', 'LLDP lab', [
        {'asset': 'sw-a', 'capabilities': 'bridge', 'port': 'Gi0/3',
         'peer_asset': 'ap-a', 'peer_name': 'Точка A', 'peer_capabilities': ['wlan'], 'peer_port': 'eth0'},
    ])
    linux['facts'].append(dict(kind='advertisement', entity='192.0.2.40', source='resolvectl show-cache',
        detail='service=_ipp._tcp · host=printer-fixture.local · port=631 · cached SRV+A/AAAA',
        via='test0', confidence='confirmed', time=STAMP))
    return linux, dhcp + router + admin + fdb + lldp


class InfrastructureTests(unittest.TestCase):
    def test_merge_and_roles_found_from_independent_sources(self):
        snapshot, reports = fixture_bundle()
        result = analyze(snapshot, reports + reports)
        self.assertEqual(result['counts']['source_rows']['dhcp'], 2)
        self.assertEqual(result['counts']['active_by_source'][0]['nodes'], 1)
        client = [d for d in result['devices'] if '192.0.2.9' in d['addresses']]
        self.assertEqual(len(client), 1)
        self.assertEqual(client[0]['roles'][0]['role'], 'unknown')
        by_label = {d['label']: d for d in result['devices']}
        self.assertEqual(by_label['Коммутатор A']['roles'][0]['confidence'], 'inferred')
        self.assertEqual(by_label['Сервер A']['roles'][0]['confidence'], 'declared')
        self.assertEqual(by_label['Принтер A']['roles'][0]['confidence'], 'inferred')
        self.assertFalse(any(d['counted'] for d in result['devices'] if d['label'] == '192.0.2.8'))
        types = {link['kind'] for link in result['links']}
        self.assertEqual(types, {'configured_route', 'computed_subnet', 'lldp', 'declared_physical', 'learned_port'})
        self.assertEqual(brief(result)['known'], result['counts']['known'])
        rows = compact_page(result, 0)
        self.assertTrue(any(key == 'node' for key, _ in rows))
        self.assertTrue(all(len(value.encode()) <= 412 for _, value in rows))

    def test_conflicts_kept_separate_same_ip_in_other_scope(self):
        base, reports = fixture_bundle()
        reports += report('inventory', 'Inventory B', [
            {'asset': 'different', 'name': 'Different fixture', 'ip': '192.0.2.9', 'mac': '02:00:00:00:00:22'},
            {'asset': 'other-admin', 'ip': '192.0.2.40', 'mac': '02:00:00:00:00:40'},
        ])
        reports += report('inventory', 'Different network', [
            {'asset': 'remote', 'ip': '192.0.2.9', 'role': 'mobile'},
        ], scope='if:isolated')
        result = analyze(base, reports)
        self.assertEqual(len([device for device in result['devices'] if '192.0.2.9' in device['addresses']]), 3)
        self.assertTrue(any(issue['code'] == 'ip-conflict' for issue in result['conflicts']))
        self.assertTrue(any(issue['code'] == 'mac-conflict' for issue in result['conflicts']))

    def test_latest_client_report_and_incomplete_data(self):
        snapshot = {'time': STAMP, 'facts': []}
        old = report('router', 'Router lab', [{'ip': '192.0.2.9', 'state': 'active'}])
        new = report('router', 'Router lab', [{'ip': '192.0.2.9', 'state': 'inactive'}], at=LATER)
        result = analyze(snapshot, old + new)
        self.assertEqual(result['counts']['active_by_source'][0]['nodes'], 0)
        self.assertEqual(result['counts']['active_by_source'][0]['evidence'], [new[0]['id']])
        empty_report = report('router', 'Router lab', [], at='2026-01-01T10:06:00Z')
        ended = analyze(snapshot, old + empty_report)
        self.assertEqual(ended['counts']['active_by_source'][0]['nodes'], 0)
        self.assertEqual(ended['counts']['active_by_source'][0]['evidence'], [empty_report[0]['id']])
        self.assertEqual(result['links'], [])
        self.assertEqual(result['counts']['known'], 2)
        empty = analyze(snapshot)
        self.assertEqual(empty['counts']['known'], 1)
        self.assertTrue(compare(result, empty)['coverage_changed'])

    def test_csv_and_invalid_row_rejected(self):
        parsed = import_report('table.csv', ('kind,scope,observed_at,ip,role\ninventory,if:test0,' +
                    STAMP + ',192.0.2.44,workstation\n').encode())
        self.assertEqual(parsed[0]['role'], 'workstation')
        with self.assertRaises(ValueError):
            report('dhcp', 'Bad rows', [{'ip': '255.255.255.255'}])
        with self.assertRaises(ValueError):
            report('router', 'Bad scope', [{'ip': '192.0.2.18'}], scope='../../invalid')

    def test_mdns_join_is_scoped(self):
        from ghost import mdns_endpoints
        svc = {"key": {"name": "Office._ipp._tcp.local", "type": 33}, "name": "printer.local", "port": 631}
        a = {"key": {"name": "printer.local", "type": 1}, "address": [192, 0, 2, 20]}
        one = {'protocol': 'mdns', 'ifname': 'eth0', 'cache': [{'rrs': [{'rr': svc}, {'rr': a}]}]}
        two = {'protocol': 'mdns', 'ifname': 'eth1', 'cache': [{'rrs': [{'rr': svc}]}]}
        found = list(mdns_endpoints([one, two]))
        self.assertEqual(found, [('192.0.2.20', 'eth0', '_ipp._tcp', 'printer.local', 631)])
