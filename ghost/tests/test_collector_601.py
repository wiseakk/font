import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_archive import IDENTITY, STAMP, fixture_network

from address_labels import numeric_address
from analyst_model import make_context
from collector import export_preview, inspect
from ghost_archive import Capture, CaptureWriter, coverage_states, coverage_summary, socket_summary, verify_frame
from local_sources import SS, SS_BASIC, service_observations
from policy_records import record
from portable_sources import Privacy, gather, source_states
from research import StudyStore, export_report


def fact(kind, entity, detail='', source='fixture', confidence='confirmed'):
    return {'kind': kind, 'entity': entity, 'detail': detail, 'source': source, 'confidence': confidence,
            'via': 'lab0', 'time': STAMP}


def socket_row(port, name='', pid=1):
    owner = f' users:(("{name}",pid={pid},fd=3))' if name else ''
    return f'tcp LISTEN 0 128 198.51.100.21:{port} 0.0.0.0:*{owner}'


class Collector601Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, name, frame, privacy):
        path = self.root / name
        identity = {**IDENTITY, 'privacy': 'masked' if privacy.key else 'local', 'mask_id': privacy.mask_id}
        writer = CaptureWriter(path, identity, 'snapshot', [])
        with writer.open():
            writer.administrative([])
            writer.snapshot(frame)
            writer.changes([])
        return path

    def test_mask_preservation_and_pseudonyms_across_export_and_analysis(self):
        snapshot, _ = fixture_network()
        snapshot['source_status'] = source_states(snapshot, {})
        snapshot['facts'].extend([
            fact('dhcp', 'DHCP4 subnet_mask', '255.255.240.0'),
            fact('dhcp', 'NETMASK', '255.255.255.128', '/run/systemd/netif/leases/3'),
            fact('address', '198.51.100.21/27'),
            fact('segment', '198.51.100.0/27', confidence='inferred'),
            fact('address', '2001:db8::21/113'),
            fact('route', 'IPv4 default', 'gateway=198.51.100.1'),
        ])
        snapshot['sections'] = {'firewall': [record('nftables', STAMP, {
            'mechanism': 'nftables', 'type': 'rule', 'conditions': [
                {'field': 'source', 'op': 'eq', 'value': '198.51.100.0/27'},
                {'field': 'destination', 'op': 'eq', 'value': '198.51.100.21/255.255.255.224'},
            ],
        })]}
        privacy = Privacy(b'K' * 32)
        masked = privacy.frame(snapshot)
        values = {row['entity']: row['detail'] for row in masked['facts'] if row['kind'] == 'dhcp'}
        self.assertEqual(values['DHCP4 subnet_mask'], '255.255.240.0')
        self.assertEqual(values['NETMASK'], '255.255.255.128')
        self.assertIn('255.255.255.224', masked['sections']['firewall'][0]['conditions'][1]['value'])
        path = self.write('masked.ghost', masked, privacy)
        data = Capture(path).validate().frame(0)
        self.assertNotIn('198.51.100.', json.dumps(data))
        host = privacy.address('198.51.100.21')
        self.assertRegex(host, r'^ip4~[\da-f]{8}$')
        self.assertEqual(privacy.address('198.51.100.21/27'), host + '/27')
        net = data['sections']['firewall'][0]['conditions'][0]['value']
        self.assertEqual(ipaddress.ip_network(numeric_address(net)).prefixlen, 27)
        self.assertIn(ipaddress.ip_address(numeric_address(host)), ipaddress.ip_network(numeric_address(net)))
        self.assertTrue(any(row['entity'].endswith('/113') for row in data['facts']))
        store = StudyStore(self.root / 'state')
        result = store.add_path(path)
        report = store.report(result['id'], 0)
        self.assertTrue(any(host in row['addresses'] for row in report['devices']))
        self.assertTrue(any(link['kind'] == 'computed_subnet' for link in report['links']))
        self.assertIn(host.encode(), export_report(report, 'md'))
        packet, _ = make_context(report, f'Какой узел {host}?')
        self.assertNotIn(host, json.dumps(packet))

    def test_capture_counts_twenty_one_rows_and_nineteen_bindings(self):
        class Fixture:
            def __init__(self, _progress):
                self.calls = []
                self.commands = {}

            def run(self, args):
                self.calls.append(args)
                if args == SS:
                    rows = [socket_row(port, 'private-app') for port in range(10001, 10020)]
                    self.commands[' '.join(args)] = ('available', '')
                    return '\n'.join(rows + rows[:2]), ''
                return None, 'Утилита не установлена.'

            def read(self, _path):
                return None

        sources = Fixture(None)
        with patch('veyon_sources.component', return_value=None):
            snapshot = gather(sources_factory=lambda _progress: sources)
        self.assertEqual(sources.calls.count(SS), 1)
        self.assertNotIn(SS_BASIC, sources.calls)
        privacy = Privacy(b'K' * 32)
        frame = privacy.frame(snapshot)
        counts, states = socket_summary(frame)
        self.assertEqual(counts, {'source_rows': 21, 'excluded_invalid': 0, 'excluded_limit': 0, 'duplicates': 2,
                                  'excluded_rows': 2, 'exported_bindings': 19, 'group_bindings': 19})
        self.assertEqual(states, {'redacted': 19})
        self.assertNotIn('private-app', json.dumps(frame))
        self.assertTrue(all('ip4~' in bind['address'] for group in frame['deep_observations']
                            if group['kind'] == 'service_group' for bind in group['binds']))
        path = self.write('counted.ghost', frame, privacy)
        self.assertEqual(inspect(path)['socket_counts'], counts)
        self.assertEqual(inspect(path)['process_attribution'], states)
        self.assertIn('dns', coverage_summary(coverage_states(frame))['uncollected_categories'])
        self.assertEqual(export_preview(frame, {}, privacy)['socket_counts'], counts)

    def test_owner_states_fallback_and_duplicate_groups(self):
        snapshot = {'time': STAMP, 'facts': [], 'sources': [], 'source_status': []}
        raw = '\n'.join([socket_row(443, 'alpha', 1), socket_row(443, 'beta', 2),
                         socket_row(8080), 'malformed row'])
        snapshot['deep_observations'] = service_observations(snapshot, lambda _: (raw, ''), limit=None)
        before, owner_before = socket_summary(snapshot)
        self.assertEqual(before['group_bindings'], 3)
        self.assertEqual(owner_before, {'observed': 2, 'not_reported': 1})
        frame = Privacy(remove_processes=True).frame(snapshot)
        after, owner_after = socket_summary(frame)
        self.assertEqual(after['group_bindings'], 2)
        self.assertEqual(after['exported_bindings'], 2)
        self.assertEqual(after['excluded_rows'], 2)
        self.assertEqual(after['excluded_invalid'], 1)
        self.assertEqual(owner_after, {'redacted': 1, 'not_reported': 1})
        verify_frame({key: value for key, value in frame.items() if key != 'sections'})

        def run(args):
            return (None, 'Permission denied') if args == SS else (socket_row(8080), '')

        snapshot['deep_observations'] = service_observations(snapshot, run, read_basic=True)
        counts, states = socket_summary(Privacy(remove_processes=True).frame(snapshot))
        self.assertEqual(counts['exported_bindings'], 1)
        self.assertEqual(states, {'permission_denied': 1})
        self.assertEqual(len(service_observations(snapshot, lambda _: (raw, ''), limit=1)), 2)
        self.assertEqual(service_observations(snapshot, lambda _: (raw, ''), limit=1)[-1]['socket_counts']
                         ['excluded_limit'], 3)

    def test_coverage_distinguishes_empty_failed_and_partial(self):
        rows = [{'category': 'firewall', 'status': 'unavailable'}, {'category': 'dns', 'status': 'empty'},
                {'category': 'proxy', 'status': 'available'}, {'category': 'proxy', 'status': 'error'},
                {'category': 'diagnostics', 'status': 'not_provided'}]
        self.assertEqual(coverage_summary(coverage_states({'source_status': rows})), {
            'uncollected_categories': {'diagnostics': ['not_provided'], 'firewall': ['unavailable']},
            'partial_categories': {'proxy': ['error']}, 'empty_categories': ['dns'],
        })


if __name__ == '__main__':
    unittest.main()
