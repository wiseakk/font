import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from test_archive import IDENTITY, STAMP, fixture_archive

from collector import inspect, policy_stream, record_stream
from firewall_sources import collect_firewall, nft_rules
from ghost_archive import Capture, CaptureWriter, INDEX, changes, encode
from max_sources import journal_events, own_connections, snmp, snmp6
from network_sources import PolicySources
from portable_sources import Privacy
from policy_records import ALL_SECTIONS, record


class MaxTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_nft_structures_and_filtering_duplicate_view(self):
        def match(left, right, op='=='):
            return {'match': {'left': left, 'right': right, 'op': op}}

        def item(kind, fields):
            return {kind: {'family': 'inet', 'table': 'private-table', **fields}}

        values = [item('chain', {'name': 'input', 'hook': 'input', 'type': 'filter', 'policy': 'drop', 'prio': -5}),
                  item('set', {'name': 'private-set', 'type': 'inet_service', 'flags': ['interval'],
                               'elem': [80, {'range': [443, 447]}]}),
                  item('rule', {'chain': 'input', 'handle': 7, 'expr': [
                      match({'ct': {'key': 'state'}}, {'set': ['established', 'related']}, 'in'),
                      match({'&': [{'ct': {'key': 'mark'}}, 255]}, 4),
                      match({'payload': {'protocol': 'ip', 'field': 'saddr'}}, {'prefix': {'addr': '198.51.100.0', 'len': 24}}),
                      match({'payload': {'protocol': 'tcp', 'field': 'dport'}}, '@private-set'),
                      {'limit': {'rate': 5, 'per': 'second', 'burst': 3}},
                      {'counter': {'packets': 12, 'bytes': 1024}},
                      {'accept': None},
                  ]}),
                  item('rule', {'chain': 'input', 'handle': 8, 'expr': [{'log': {'prefix': 'SECRET_NFT_NOTE'}}, {'drop': None}]}),
                  item('rule', {'chain': 'input', 'handle': 9, 'expr': [
                      {'dnat': {'addr': '2001:db8::44', 'port': {'range': [4000, 4004]}, 'flags': 'persistent'}},
                  ]})]
        raw = json.dumps({'nftables': values})
        previous = [entry for entry in nft_rules(raw) if entry[0]['type'] == 'rule']
        current = [entry for entry in nft_rules(raw, True) if entry[0]['type'] == 'rule']
        self.assertEqual([mode for _, mode in current], ['runtime', 'partial', 'runtime'])
        self.assertGreater(sum(mode == 'partial' for _, mode in previous), 1)
        self.assertEqual(current[0][0]['expressions'][0]['left']['key'], 'state')
        self.assertEqual(current[0][0]['expressions'][4]['rate'], 5)
        self.assertEqual(current[1][0]['unsupported_count'], 1)
        self.assertNotIn('SECRET_NFT_NOTE', str(current))
        self.assertTrue(any(row['type'] == 'set_elements' for row, _ in nft_rules(raw, True)))

        class Fixture:
            commands = {}

            def run(self, args):
                if args[0] == 'nft':
                    return raw, ''
                if args[0] in ('iptables', 'ip6tables'):
                    return '1.8.9 (nf_tables)', ''
                if args[0] in ('iptables-save', 'ip6tables-save'):
                    return '*filter\n:INPUT ACCEPT [0:0]\n[0:0] -A INPUT -j ACCEPT\nCOMMIT\n', ''
                return None, 'Утилита не установлена.'

        policy = PolicySources(Fixture(), STAMP, maximal=True)
        collect_firewall(policy)
        self.assertFalse(any(row['mechanism'].endswith('-nft') for row in policy.rows['firewall']))
        self.assertEqual([row['excluded'] for row in policy.rows['coverage'] if row['reason'] == 'duplicate_view'], [2, 2])

    def test_counters_owned_aggregation_and_journal_projection(self):
        self.assertEqual(list(snmp('Tcp: ActiveOpens RetransSegs OutRsts\nTcp: 1 4 2\n'))[0][0]['counters']['RetransSegs'], 4)
        self.assertEqual(len(list(snmp6('Ip6InReceives 30\nUdp6InDatagrams 12\n'))), 2)
        raw = ('tcp ESTAB 0 0 192.0.2.1:1234 203.0.113.8:443 users:(("sshd",pid=3,fd=5)) uid:1000 ino:5\n'
               'tcp ESTAB 0 0 192.0.2.1:1235 203.0.113.9:443 users:(("SECRET_PROCESS",pid=4,fd=6)) uid:1001 ino:6\n'
               'udp UNCONN 0 0 *:5 *:* ino:7\n')
        rows, excluded = own_connections(raw, 1000)
        self.assertEqual(rows[0][0], {'protocol': 'tcp', 'state': 'ESTAB', 'application': 'ssh', 'count': 1})
        self.assertEqual(excluded, 2)
        self.assertNotIn('203.0.113', str(rows))
        self.assertNotIn('SECRET_PROCESS', str(rows))
        logs = '\n'.join(json.dumps(item) for item in [
            {'_SYSTEMD_UNIT': 'dhcpcd.service', 'PRIORITY': '6', 'MESSAGE': 'SECRET_DHCP'},
            {'_SYSTEMD_UNIT': 'NetworkManager.service', 'PRIORITY': '3', 'MESSAGE': 'SECRET_WARNING'},
            {'_SYSTEMD_UNIT': 'application.service', 'PRIORITY': '3', 'MESSAGE': 'SECRET_USER'},
        ])
        rows, excluded = journal_events(logs, 1, 200)
        self.assertEqual({row['event'] for row, _ in rows}, {'dhcp_activity', 'network_warning'})
        self.assertEqual(excluded, 1)
        self.assertNotIn('SECRET', repr(rows))

    def test_indexed_archive_includes_categories_and_many_snapshots(self):
        old = fixture_archive(self.root / 'old.ghost', second=False)
        frame = Capture(old).validate().frame(0)
        frame['sections']['network_stack'] = [record('proc snmp', STAMP, {'protocol': 'Tcp', 'counters': {'OutRsts': 7}})]
        path = self.root / 'indexed.ghost'
        writer = CaptureWriter(path, IDENTITY, 'watch', [], indexed=True)
        with writer.open():
            writer.administrative([])
            writer.snapshot(frame)
            for _ in range(34):
                writer.snapshot(frame)
            writer.changes(changes(frame, frame) for _ in range(34))
        capture = Capture(path).validate()
        self.assertEqual(capture.manifest['version'], 3)
        self.assertEqual(set(capture.index['snapshots'][0]['categories']), set(ALL_SECTIONS))
        record_read = capture.frame(34)['sections']['network_stack'][0]
        self.assertEqual(record_read['record_category'], 'network_stack')
        self.assertEqual(record_read['read_status'], 'available')
        self.assertTrue(inspect(path)['indexed'])
        with ZipFile(path) as a, ZipFile(self.root / 'bad.ghost', 'w') as b:
            for name in a.namelist():
                body = a.read(name)
                b.writestr(name, body.replace(b'ghost.index', b'fake_.index') if name == INDEX else body)
        with self.assertRaisesRegex(ValueError, 'Контрольная сумма'):
            Capture(self.root / 'bad.ghost')

    def test_watch_source_loss_and_counter_deltas(self):
        frame = Capture(fixture_archive(self.root / 'old.ghost', second=False)).frame(0)
        dns = record('resolvectl', STAMP, {'type': 'server', 'address': '192.0.2.1'})
        covers = lambda state: record('resolvectl', STAMP, {'category': 'dns', 'status': state, 'count': 0, 'reason': 'none'})
        before = {**frame, 'sections': {'dns': [dns], 'coverage': [covers('available')], 'adapters': [
            record('sysfs adapters', STAMP, {'interface': 'eth0', 'counters': {'rx_dropped': 11, 'tx_bytes': 3}})]}}
        after = {**frame, 'sections': {'dns': [], 'coverage': [covers('unavailable')], 'adapters': [
            record('sysfs adapters', STAMP, {'interface': 'eth0', 'counters': {'rx_dropped': 20, 'tx_bytes': 2}})]}}
        summary = changes(before, after)['summary']
        self.assertNotIn('dns', summary['removed'])
        self.assertIn({'category': 'dns', 'source': 'resolvectl', 'before': ['available'], 'after': ['unavailable']},
                      summary['source_transitions'])
        self.assertEqual(summary['interface_counters'], [{'interface': 'eth0', 'delta': {'rx_dropped': 9},
                                                         'reset': ['tx_bytes']}])

    def test_streaming_admin_policies(self):
        path = self.root / 'policies.jsonl'
        with path.open('wb') as file:
            for index in range(2500):
                file.write(encode({'category': 'firewall', 'source': 'fixture', 'observed_at': STAMP, 'scope': 'if:eth0',
                                   'value': {'mechanism': 'nftables', 'type': 'rule', 'order': index, 'conditions': [
                                       {'field': 'source', 'op': 'eq', 'value': '198.51.100.0/24'}]}}) + b'\n')
        privacy = Privacy(b'M' * 32)
        from collections import Counter
        warnings = Counter()
        base = Capture(fixture_archive(self.root / 'old.ghost', second=False)).frame(0)
        target = self.root / 'result.ghost'
        writer = CaptureWriter(target, IDENTITY, 'snapshot', [], indexed=True)
        with writer.open():
            writer.administrative(policy_stream(path, privacy, warnings))
            writer.snapshot(base)
            writer.changes([])
        loaded = Capture(target).validate()
        self.assertEqual(loaded.manifest['administrative_records'], 2500)
        row = next(loaded.rows('administrative.jsonl'))
        self.assertEqual(row['provenance'], 'administrator')
        self.assertNotIn('198.51.100.0', repr(row))
        self.assertEqual(row['record_category'], 'firewall')
        self.assertFalse(warnings)


if __name__ == '__main__':
    unittest.main()
