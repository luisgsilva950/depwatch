import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from depwatcher.alerts import AlertStore, malware_count
from depwatcher.cli import main


class MalwareAlerts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.target = Path(tmp.name, 'repo')
        self.store = AlertStore(Path(tmp.name, 'private'))
        for name in ('depwatcher.cli.AlertStore', 'depwatcher.alerts.AlertStore'):
            factory = patch(name, return_value=self.store)
            factory.start()
            self.addCleanup(factory.stop)

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_default_store_uses_the_platform_state_directory(self):
        home = self.target.parent
        state = home / 'state directory'
        with (
            patch.object(Path, 'home', return_value=home),
            patch.dict(os.environ, XDG_STATE_HOME=str(state)),
        ):
            base = home / 'Library/Application Support' if sys.platform == 'darwin' else state
            self.assertEqual(AlertStore().path, base / 'depwatch/alerts/pending.sqlite3')

    def test_invalid_pre_filter_count_is_not_accepted_as_malware_evidence(self):
        for count in (-1, True):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, 'malware count'):
                malware_count({'filters': {'malware': count}})

    def test_empty_database_can_be_reviewed_before_first_record(self):
        self.store.path.parent.mkdir()
        self.store.path.touch()
        code, out, err = self.cli('alerts', '--ack')
        self.assertEqual(code, 0, err)
        self.assertIn('No pending malware alerts', out)
        self.assertNotIn('acknowledged', out)
        self.store.record(self.target, 1, True)
        self.assertEqual([n['malware'] for n in self.store.pending()], [1])

    def test_corrupt_database_is_not_reported_as_no_pending_alerts(self):
        self.store.path.parent.mkdir()
        self.store.path.write_bytes(b'not a sqlite database')
        code, out, err = self.cli('alerts', '--quiet')
        self.assertEqual((code, out), (2, ''))
        self.assertIn('Cannot access local malware alerts', err)

    def test_partial_filtered_malware_stays_pending_until_acknowledged(self):
        def report(malware, complete):
            findings = [{'id': 'GHSA-test', 'type': 'vulnerability'}]
            findings.extend({'id': 'MAL-test', 'type': 'malware'} for _ in range(malware))
            return dict(findings=findings, coverage={'complete': complete}, projects=[], errors=[])

        with patch('depwatcher.cli.scan', side_effect=[report(2, False), report(0, True)]):
            code, raw, _ = self.cli(
                'scan', str(self.target), '--type', 'vulnerability', '--format', 'json'
            )
            self.assertEqual(code, 2)
            self.assertEqual([f['id'] for f in json.loads(raw)['findings']], ['GHSA-test'])
            self.assertEqual(self.cli('scan', str(self.target), '--format', 'json')[0], 0)
        _, first_tab, _ = self.cli('alerts', '--quiet')
        self.assertIn('🚨  Known malware: 2', first_tab)
        self.assertIn('scan incomplete', first_tab)
        self.assertEqual(self.cli('alerts', '--quiet')[1], first_tab)
        self.assertIn('acknowledged', self.cli('alerts', '--ack')[1])
        self.assertEqual(self.cli('alerts', '--quiet'), (0, '', ''))

    def test_opening_a_clean_shell_creates_no_files(self):
        self.assertEqual(self.cli('alerts', '--quiet'), (0, '', ''))
        self.assertFalse(self.store.path.parent.exists())

    def test_acknowledging_an_older_snapshot_preserves_new_detections(self):
        self.store.record(self.target, 1, True)
        self.store.record(self.target / 'other', 2, True)
        before = self.store.pending()
        self.store.record(self.target, 3, False)
        self.store.acknowledge(before)
        after = self.store.pending()
        self.assertEqual(
            [(n['path'], n['malware'], n['complete']) for n in after],
            [(str(self.target.resolve()), 3, False)],
        )
        self.assertNotIn(after[0]['id'], {n['id'] for n in before})

    def scan_leaf(self, advisory, *filters):
        self.target.mkdir(exist_ok=True)
        packages = {
            '': {'dependencies': {'demo-leaf': '2.0.0'}},
            'node_modules/demo-leaf': {
                'version': '2.0.0',
                'resolved': 'https://registry.npmjs.org/demo-leaf/-/demo-leaf-2.0.0.tgz',
            },
        }
        (self.target / 'package-lock.json').write_text(
            json.dumps({'lockfileVersion': 3, 'packages': packages}), encoding='utf-8'
        )
        query = {'package': {'ecosystem': 'npm', 'name': 'demo-leaf'}, 'version': '2.0.0'}

        def batch(queries):
            if queries == [query]:
                return {'results': [{'next_page_token': 'p2'}]}
            self.assertEqual(queries, [dict(query, page_token='p2')])
            return {'results': [{'vulns': [{'id': advisory}]}]}

        with patch('depwatcher.osv.request_batch', side_effect=batch):
            code, raw, _ = self.cli('scan', str(self.target), '--format', 'json', *filters)
        return code, json.loads(raw)

    def pending(self):
        return AlertStore(self.store.path.parent).pending()

    def test_failed_flush_preserves_filtered_scan_notice(self):
        code, report = self.scan_leaf('MAL-2099-911')
        self.assertEqual(code, 1)
        self.assertTrue(report['coverage']['complete'])
        (hit,) = report['findings']
        self.assertEqual(hit['id'], 'MAL-2099-911')
        self.assertEqual(hit['path'], ['package-lock.json', 'demo-leaf'])
        self.assertEqual(hit['occurrence'], 'node_modules/demo-leaf')
        (first,) = self.pending()

        code, report = self.scan_leaf('MAL-2099-911', '--type', 'vulnerability')
        self.assertEqual(code, 1)
        self.assertTrue(report['coverage']['complete'])
        self.assertEqual(report['findings'], [])
        self.assertEqual(report['filters']['malware'], 1)
        (notice,) = self.pending()
        self.assertNotEqual(notice['id'], first['id'])
        self.assertEqual(notice['malware'], 1)

        out = io.StringIO()
        with (
            patch.object(out, 'flush', side_effect=OSError('destination unavailable')),
            redirect_stdout(out),
            redirect_stderr(io.StringIO()),
        ):
            code = main(['alerts', '--ack'])
        self.assertIn('Known malware: 1 finding occurrence(s)', out.getvalue())
        self.assertEqual((code, [n['id'] for n in self.pending()]), (2, [notice['id']]))

    def test_successful_flush_preserves_replacement_notice(self):
        self.store.record(self.target, 1, True)
        other = self.target / 'other'
        self.store.record(other, 2, True)
        displayed_ids = {n['id'] for n in self.pending()}
        out = io.StringIO()
        replacement_ids = []

        def flush():
            if not replacement_ids:
                self.assertIn(str(self.target.resolve()), out.getvalue())
                self.assertIn(str(other.resolve()), out.getvalue())
                self.store.record(self.target, 3, True)
                replacement_ids.extend(
                    n['id'] for n in self.pending() if n['path'] == str(self.target.resolve())
                )

        with patch.object(out, 'flush', side_effect=flush), redirect_stdout(out):
            code = main(['alerts', '--ack'])
            out.flush()  # The caller eventually flushes even if the CLI did not.
        self.assertEqual(code, 0)
        (replacement_id,) = replacement_ids
        self.assertNotIn(replacement_id, displayed_ids)
        self.assertEqual([n['id'] for n in self.pending()], [replacement_id])

    def test_non_malware_scan_creates_no_notice(self):
        code, report = self.scan_leaf('OTHER-2099-911')
        self.assertEqual(code, 0)
        self.assertTrue(report['coverage']['complete'])
        self.assertEqual([hit['id'] for hit in report['findings']], ['OTHER-2099-911'])
        self.assertEqual(self.pending(), [])
