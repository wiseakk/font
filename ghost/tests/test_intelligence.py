"""Controlled observations use documentation-only addresses."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
import intelligence as intel
import wire

FIRST = '2026-01-01T10:00:00Z'
SECOND = '2026-01-01T10:01:00Z'


def make_fixture(second=False):
    at = SECOND if second else FIRST
    gateway = '192.0.2.254' if second else '192.0.2.1'

    def record(kind, entity, source, detail='', via='test0', confidence='confirmed'):
        return dict(kind=kind, entity=entity, source=source, detail=detail,
                    via=via, confidence=confidence, time=at)

    facts = [
        record('interface', 'test0', 'ip -j address', 'UP · 02:00:00:00:00:01 · 1500', via=''),
        record('address', '192.0.2.2/24', 'ip -j address'),
        record('segment', '192.0.2.0/24', 'ip -j address', 'Prefix of local interface address', confidence='inferred'),
        record('route', 'IPv4 default', 'ip -4 -j route show table all', f'gateway={gateway} · metric=100'),
        record('neighbor', '192.0.2.9', 'ip -j neigh',
               ('NUD=STALE' if second else 'NUD=REACHABLE') + ' · MAC=02:00:00:00:00:09'),
        record('neighbor', '192.0.2.8', 'ip -j neigh', 'NUD=FAILED · MAC=Unknown'),
        record('dns', 'nameserver', '/etc/resolv.conf', '127.0.0.53', via=''),
        record('dhcp', 'NetworkManager leases', 'nmcli device show', 'Operation not permitted',
               via='', confidence='unknown')
    ]
    if second:
        facts.append(record('neighbor', '192.0.2.10', 'ip -j neigh', 'NUD=REACHABLE · MAC=02:00:00:00:00:10'))
    return {'time': at, 'facts': facts,
            'sources': sorted({(f['kind'], f['source']) for f in facts if f['confidence'] != 'unknown'})}


class IntelligenceTests(unittest.TestCase):
    def test_summaries_explain_configured_roles_without_asserting_devices(self):
        before = make_fixture()
        notes = {note['via']: note for note in intel.summaries(before)}
        self.assertIn('192.0.2.1', notes['summary:gateway']['detail'])
        self.assertIn('MAC: 1', notes['summary:peer']['detail'])
        self.assertIn('вышестоящего сервера из них не следует', notes['summary:dns']['detail'])
        self.assertFalse(intel.neighbor_link(before['facts'][5]))

    def test_semantic_gateway_and_peer_events_ignore_stale_nud_transition(self):
        events = intel.semantic_events(make_fixture(), make_fixture(second=True))
        self.assertCountEqual([event['via'] for event in events], ['log:gateway', 'log:peer'])
        self.assertTrue(any('192.0.2.254' in event['detail'] for event in events))
        self.assertFalse(any('192.0.2.9 ' in event['detail'] for event in events))

    def test_outage_without_false_disappearance(self):
        before = make_fixture()
        after = make_fixture(second=True)
        after['sources'].remove(('neighbor', 'ip -j neigh'))
        after['facts'] = [f for f in after['facts'] if f['kind'] != 'neighbor']
        after['facts'].append(dict(before['facts'][4], confidence='unknown'))
        events = intel.semantic_events(before, after)
        self.assertEqual([e['via'] for e in events], ['log:source', 'log:gateway'])

    def test_no_facts_does_not_invent_network(self):
        empty = dict(time=FIRST, sources=[], facts=[])
        self.assertTrue(all(n['confidence'] == 'unknown' for n in intel.summaries(empty)))
        self.assertEqual(intel.semantic_events(None, empty), [])

    def test_analysis_survives_bounded_v1_transport(self):
        data = make_fixture()
        engine = intel.Intelligence()
        data['notes'] = engine.update(data)
        data['facts'] *= 200
        _, rows, _ = wire.frames(data, 7)
        self.assertLessEqual(len(rows), wire.MAX_SNAPSHOT)
        self.assertIn(b'summary:gateway', rows)
        self.assertIn(b'records omitted', rows)


if __name__ == '__main__':
    engine = intel.Intelligence()
    first, second = make_fixture(), make_fixture(second=True)
    for i, snapshot in enumerate((first, second), 1):
        snapshot['notes'] = engine.update(snapshot)
        print((b'H\t1\t1\n' + b''.join(wire.frames(snapshot, i))).hex())
