import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from depwatcher.alerts import AlertStore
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
