import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from depwatcher import osv
from depwatcher.alerts import AlertStore
from depwatcher.cli import main

LOCK = Path(__file__).parent / 'fixtures/monorepo/frontend/package-lock.json'


class FilterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.alerts = AlertStore(tmp.name)
        store = patch('depwatcher.cli.AlertStore', return_value=self.alerts)
        store.start()
        self.addCleanup(store.stop)

    def invoke(self, *args, text=False, detail=None):
        def batch(queries):
            ids = ['MAL-1', 'GHSA-test']
            return {
                'results': [
                    {'vulns': [{'id': i} for i in ids]}
                    if q['package']['name'] == 'demo-leaf'
                    else {}
                    for q in queries
                ]
            }

        out = io.StringIO()
        with (
            redirect_stdout(out),
            redirect_stderr(io.StringIO()),
            patch.object(osv, 'request_batch', side_effect=batch),
            patch.object(osv, 'advisory_detail', side_effect=detail) as get,
        ):
            code = main(['scan', str(LOCK), '--format', 'text' if text else 'json', *args])
        return code, out.getvalue() if text else json.loads(out.getvalue()), get

    def test_combined_filters_json_and_text(self):
        for text in (False, True):
            with self.subTest(text=text):
                code, report, get = self.invoke(
                    '--type',
                    'vulnerability',
                    '--severity',
                    'low',
                    '--severity',
                    'high',
                    text=text,
                    detail=lambda _: {'database_specific': {'severity': 'HIGH'}},
                )
                get.assert_called_once_with('GHSA-test')
                self.assertEqual(code, 1)
                self.assertEqual(self.alerts.pending()[0]['malware'], 2)
                if text:
                    self.assertIn('Severity: high', report)
                    self.assertIn('showing 2/4', report)
                    self.assertNotIn('MAL-1', report)
                else:
                    self.assertEqual(report['filters']['malware'], 2)
                    self.assertEqual(
                        [(f['id'], f['severity']) for f in report['findings']],
                        [('GHSA-test', 'high')] * 2,
                    )
                    self.assertNotEqual(*[f['path'] for f in report['findings']])

    def test_type_only_needs_no_details(self):
        code, report, get = self.invoke('--type', 'malware')
        self.assertEqual(code, 1)
        self.assertEqual({f['id'] for f in report['findings']}, {'MAL-1'})
        get.assert_not_called()

    def test_missing_rating_is_not_a_failed_request(self):
        code, report, _ = self.invoke('--severity', 'unknown', detail=lambda _: {})
        self.assertEqual(code, 1)
        self.assertEqual(len(report['findings']), 4)
        self.assertTrue(report['coverage']['complete'])
        code, text, _ = self.invoke('--severity', 'critical', text=True, detail=lambda _: {})
        self.assertEqual(code, 1)
        self.assertIn('No findings match', text)

        def partial(identifier):
            if identifier.startswith('MAL-'):
                raise TimeoutError
            return {}

        code, report, _ = self.invoke('--severity', 'unknown', detail=partial)
        self.assertEqual(code, 2)
        self.assertEqual({f['id'] for f in report['findings']}, {'GHSA-test'})
        self.assertEqual(report['errors'][0]['id'], 'MAL-1')

    def test_severity_provenance(self):
        vector = {'type': 'CVSS_V3', 'score': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}
        detail = {
            'database_specific': {'severity': 'MODERATE'},
            'affected': [{'package': {'ecosystem': 'npm', 'name': 'a'}, 'severity': [vector]}],
        }
        self.assertEqual(osv.severity(detail, 'npm', 'a'), 'critical')
        self.assertEqual(osv.severity(detail, 'PyPI', 'a'), 'medium')
        with self.assertRaises(ValueError):
            osv.severity({'severity': [{'type': 'CVSS_V3', 'score': 'bad'}]}, 'npm', 'a')
