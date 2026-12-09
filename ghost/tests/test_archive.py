"""Portable capture, tamper checks and dataset isolation."""
import json
from pathlib import Path
from types import SimpleNamespace
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'linux'))
from analyst import State
from analyst_model import make_context
from collector import record_stream
from ghost_archive import ADMIN, EVENTS, MANIFEST, Capture, CaptureWriter, changes, combine, encode
from infrastructure import observation
from portable_sources import Privacy, source_states
from research import StudyStore, export_report
from test_deep import fixture_network

IDENTITY = {'network': 'fixture-network', 'origin': 'fixture-host', 'privacy': 'local', 'mask_id': ''}
STAMP = '2026-01-01T10:00:00Z'


def fixture_archive(path, network='fixture-network', second=True, mask=None, marker='portable-inventory', sections=None):
    snapshot, imported = fixture_network()
    privacy = Privacy(mask)
    snapshot['source_status'] = source_states(snapshot, {})
    snapshot['facts'].append({'kind': 'dns', 'entity': 'search', 'source': '/etc/resolv.conf', 'time': STAMP,
                              'via': '', 'detail': 'personal-name.invalid', 'confidence': 'confirmed'})
    snapshot['facts'].append({'kind': 'advertisement', 'entity': '192.0.2.77', 'source': 'mDNS',
                              'time': STAMP, 'via': 'test0', 'confidence': 'confirmed',
                              'detail': 'service=_ipp._tcp · host=private-name.invalid · port=631'})
    imported.append(observation('inventory', 'Отчёт · ' + marker, STAMP, 'if:test0',
                                {'ip': '192.0.2.97' if second else '198.51.100.96', 'asset': marker,
                                 'name': 'Forbidden Name', 'role': 'workstation'}))
    first = privacy.frame(snapshot, {'dhcp', 'router', 'inventory', 'lldp', 'switch'})
    if sections:
        first['sections'] = privacy.sections(sections)
    if second:
        after = {**first, 'time': '2026-01-01T10:00:02Z', 'facts': first['facts'][:]}
        after['facts'].append({'kind': 'dns', 'entity': 'nameserver', 'source': '/etc/resolv.conf', 'time': after['time'],
                               'via': '', 'detail': privacy.address('192.0.2.44'), 'confidence': 'confirmed'})
        # Source state for the comparison identifies the same successful reads.
        for data in (first, after):
            data['source_status'] = [*data['source_status'], {'category': 'dns', 'source': '/etc/resolv.conf',
                'status': 'available', 'count': 1, 'time': data['time'], 'reason': ''}]
    writer = CaptureWriter(path, {**IDENTITY, 'network': network, 'mask_id': privacy.mask_id,
                                  'privacy': 'masked' if mask else 'local'}, 'watch' if second else 'snapshot',
                           ['Воспроизводимый стенд с адресами из диапазонов документации.'])
    with writer.open():
        writer.administrative(privacy.record(row, administrative=True) for row in imported)
        writer.snapshot(first)
        if second:
            writer.snapshot(after)
        writer.changes([changes(first, after)] if second else [])
    return path


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_roundtrip_redaction_preserves_subnet_without_named_data(self):
        sender = fixture_archive(self.root / 'capture.ghost', mask=b'A' * 32)
        capture = Capture(sender).validate()
        frame = capture.frame(0)
        data = sender.read_bytes()
        for forbidden in ('Forbidden Name', 'personal-name.invalid', 'private-name.invalid',
                          '02:00:00:00:00:40', '192.0.2.97', 'test0', 'portable-inventory'):
            self.assertNotIn(forbidden.encode(), data)
        self.assertIn('ip4~', encode(frame).decode())
        origin = Privacy(b'A' * 32)
        import ipaddress
        from address_labels import numeric_address
        mapped = ipaddress.ip_interface(numeric_address(origin.address('192.0.2.2/24')))
        self.assertNotEqual(mapped.ip, mapped.network.network_address)
        self.assertIn(ipaddress.ip_address(numeric_address(origin.address('192.0.2.97'))), mapped.network)
        self.assertNotEqual(origin.address('::ffff:192.0.2.2'), '::ffff:192.0.2.2')
        self.assertEqual(len(list(capture.rows(EVENTS))), 1)
        self.assertEqual(sender.stat().st_mode & 0o777, 0o600)
        self.assertEqual(capture.manifest['identity']['privacy'], 'masked')
        snapshot, _ = fixture_network()
        snapshot['source_status'] = source_states(snapshot, {})
        stripped = Privacy(remove_processes=True).frame(snapshot)
        self.assertNotIn('ollama', encode(stripped).decode().lower())

    def test_corruption_and_unsafe_zip_members_are_rejected(self):
        original = fixture_archive(self.root / 'original.ghost')
        with ZipFile(original) as read:
            entries = {name: read.read(name) for name in read.namelist()}
        bad = self.root / 'bad.ghost'
        with ZipFile(bad, 'w') as archive:
            for name, value in entries.items():
                changed = value.replace(b'DNS', b'DNx', 1) if name.startswith('snapshots/') else value
                if name.startswith('snapshots/') and changed == value:
                    changed = value.replace(b'Date', b'Datx', 1) if b'Date' in value else value[:-1] + b']'
                archive.writestr(name, changed)
        with self.assertRaisesRegex(ValueError, 'Контрольная сумма'):
            Capture(bad).validate()
        for suffix, additions, diagnostic in [
            ('slip', {'../passwd': b'x'}, 'Недопустимое имя'),
            ('bomb', {'snapshots/002.json': b'0' * (2 * 1024 * 1024)}, 'коэффициент распаковки'),
        ]:
            path = self.root / f'{suffix}.ghost'
            with ZipFile(path, 'w', compression=ZIP_DEFLATED) as archive:
                for name, body in (entries | additions).items():
                    archive.writestr(name, body)
            with self.assertRaisesRegex(ValueError, diagnostic):
                Capture(path).validate()
        self.assertFalse((self.root.parent / 'passwd').exists())

    def test_duplicate_and_compatibility_checks(self):
        a = fixture_archive(self.root / 'a.ghost')
        duplicate = self.root / 'duplicate.ghost'
        shutil.copyfile(a, duplicate)
        merged = self.root / 'merged.ghost'
        result = combine(merged, [a, duplicate])
        self.assertEqual(len(result.frames), 2)
        self.assertEqual(Capture(merged).validate().manifest['administrative_records'],
                         Capture(a).manifest['administrative_records'])
        b = fixture_archive(self.root / 'b.ghost', network='other-fixture', second=False)
        with self.assertRaisesRegex(ValueError, 'разным исследованиям'):
            combine(self.root / 'should-not-exist.ghost', [a, b])
        masked = fixture_archive(self.root / 'masked.ghost', mask=b'K' * 32)
        with self.assertRaises(ValueError):
            combine(self.root / 'also-not-exist.ghost', [a, masked])

    def test_missing_source_does_not_create_disappearance(self):
        one = fixture_archive(self.root / 'fixture.ghost')
        frame = Capture(one).frame(0)
        failed = {**frame, 'facts': [row for row in frame['facts'] if row['source'] != 'ip -j neigh'],
                  'source_status': [{**row, 'status': 'unavailable'} if row['source'] == 'ip -j neigh' else row
                                    for row in frame['source_status']]}
        result = changes(frame, failed)['summary']
        self.assertTrue(result['sources_changed'])
        self.assertNotIn('neighbor', result['removed'])

    def test_large_administrative_report_survives_without_uart_limits(self):
        from collections import Counter
        csv = self.root / 'large.csv'
        with csv.open('w') as report:
            report.write('kind,scope,observed_at,ip,asset,role\n')
            for n in range(6500):
                report.write(f'inventory,if:test0,{STAMP},198.18.{n // 256}.{n % 256},asset-{n},workstation\n')
        args = SimpleNamespace(report_kind='', report_scope='', report_time='')
        archive = self.root / 'wide.ghost'
        base = fixture_archive(self.root / 'base.ghost', second=False)
        writer = CaptureWriter(archive, IDENTITY, 'snapshot', [])
        with writer.open():
            writer.administrative(record_stream(csv, args, Privacy(), Counter()))
            writer.snapshot(Capture(base).frame(0))
            writer.changes([])
        loaded = Capture(archive).validate()
        self.assertEqual(loaded.manifest['administrative_records'], 6500)
        repo = StudyStore(self.root / 'workstation')
        record = repo.add_path(archive)
        self.assertEqual(repo.raw(record['id'], 0, 'administrative', 'asset-6499')['total'], 1)
        report = repo.report(record['id'], 0)
        self.assertEqual(sum(row['identity'] == 'asset' for row in report['devices']), 6500)

    def test_offline_studies_reports_and_context_do_not_mix(self):
        first = fixture_archive(self.root / 'first.ghost')
        other = fixture_archive(self.root / 'second.ghost', network='different-network', second=False, marker='other-lab')

        def forbidden():
            raise AssertionError('The selected network must never be collected locally.')

        station = State(self.root / 'station', collector=forbidden, offline=True)
        a = station.studies.add_path(first)['id']
        b = station.studies.add_path(other)['id']
        self.assertNotEqual(a, b)
        self.assertEqual(len(station.studies.listing()), 2)
        with self.assertRaisesRegex(ValueError, 'Локальный сбор отключён'):
            station.run_analysis()
        previous = station.studies.report(a, 0)
        current = station.studies.report(b, 0)
        self.assertNotIn('192.0.2.97', json.dumps(current))
        self.assertNotIn('198.51.100.96', json.dumps(previous))
        with patch('ghost.oui_matches', side_effect=AssertionError('No workstation sources in an archive report')):
            station.studies.report(a, 1)
        kind, index = make_context(station.studies.series(a, 1), 'Какие есть маршруты?')
        self.assertTrue(kind['archive'])
        self.assertTrue(any(fact['kind'] == 'series' and fact['frames'] == 2 for fact in kind['facts']))
        self.assertNotIn('198.51.100.96', json.dumps(kind))
        html = export_report(previous, 'html').decode()
        self.assertIn('устройства', html)
        self.assertIn('192.0.2.97', html)
        self.assertTrue(export_report(current, 'md').startswith(b'# GHOST'))
        self.assertIn('only_current', station.studies.compare(a, 0, 1))
        task = station.start_answer('Как устроена сеть?', '', '', research=b, frame=0)
        deadline = time.monotonic() + 2
        while station.task(task)['state'] != 'done' and time.monotonic() < deadline:
            time.sleep(.025)
        self.assertEqual(station.task(task)['state'], 'done')
        self.assertIsNone(station.report)

    def test_one_file_collector_with_system_tools_missing_and_stop(self):
        original = self.root / 'collector.pyz'
        subprocess.run([sys.executable, str(ROOT / 'linux/collector.py'), 'bundle', '-o', str(original)],
                       check=True, capture_output=True, timeout=15)
        with ZipFile(original) as zipapp:
            self.assertNotIn('analyst_model.py', zipapp.namelist())
            self.assertNotIn('analyst.py', zipapp.namelist())
        folder = self.root / 'machine'
        folder.mkdir()
        shutil.move(original, folder / 'collector.pyz')
        command = [sys.executable, '-I', 'collector.pyz']
        denied = subprocess.run([*command, 'snapshot', '--third-party', '-o', 'forbidden.ghost'], cwd=folder,
                                env={'PATH': ''}, capture_output=True, timeout=15)
        self.assertNotEqual(denied.returncode, 0)
        self.assertFalse((folder / 'forbidden.ghost').exists())
        completed = subprocess.run([*command, 'snapshot', '--redact', '-o', 'local.ghost'],
                                   cwd=folder, env={'PATH': ''}, capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        capture = Capture(folder / 'local.ghost').validate()
        self.assertTrue(any(row['status'] == 'unavailable' for row in capture.frame(0)['source_status']))
        watched = subprocess.Popen([*command, 'watch', '--duration', '60', '--interval', '15', '-o', 'stopped.ghost'],
                                   cwd=folder, env={'PATH': ''}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            for line in watched.stderr:
                if line.startswith('Записей в снимке'):
                    watched.send_signal(signal.SIGINT)
                    break
            out, errors = watched.communicate(timeout=10)
        finally:
            if watched.poll() is None:
                watched.kill()
                watched.communicate()
        self.assertEqual(watched.returncode, 0, errors)
        self.assertEqual(Capture(folder / 'stopped.ghost').validate().manifest['mode'], 'watch')
        self.assertEqual(json.loads(out)['frames'], 1)


if __name__ == '__main__':
    unittest.main()
