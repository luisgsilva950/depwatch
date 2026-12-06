import unittest
from pathlib import Path
from unittest.mock import patch

from depwatcher.core import exit_code, scan

FIXTURES = Path(__file__).parent / 'fixtures' / 'pipenv'


class PipenvScan(unittest.TestCase):
    def report(self, target, advisories):
        def batch(queries):
            self.queries = queries
            return {
                'results': [
                    {'vulns': [{'id': advisory} for advisory in advisories]}
                    if query['package']['name'] == 'demo-helper'
                    else {}
                    for query in queries
                ]
            }

        with patch('depwatcher.osv.request_batch', side_effect=batch):
            return scan(FIXTURES / target, tree=True)

    def test_public_transitive_pin_in_two_groups(self):
        report = self.report('public', ['MAL-example', 'GHSA-example'])
        self.assertEqual(exit_code(report), 1)
        self.assertEqual(report['projects'][0]['id'], 'Pipfile.lock')
        self.assertEqual(report['projects'][0]['edges'], {})
        self.assertCountEqual(
            [(q['package']['ecosystem'], q['package']['name'], q['version']) for q in self.queries],
            [('PyPI', 'demo-helper', '2.0'), ('PyPI', 'demo-client', '1.0')],
        )
        self.assertCountEqual(
            [(f['occurrence'], f['type'], f['path']) for f in report['findings']],
            [
                (k, t, [])
                for k in ('default/demo_helper', 'develop/demo-helper')
                for t in ('malware', 'vulnerability')
            ],
        )
        self.assertEqual(exit_code(self.report('public/Pipfile.lock', ['GHSA-example'])), 0)

    def test_mixed_sources_only_send_explicit_public_pin(self):
        report = self.report('mixed/Pipfile.lock', ['MAL-example'])
        self.assertEqual(exit_code(report), 2)
        self.assertEqual(
            self.queries,
            [{'package': {'ecosystem': 'PyPI', 'name': 'demo-helper'}, 'version': '2.0'}],
        )
        self.assertEqual(len(report['coverage']['skipped']), 4)
        self.assertEqual(len(report['findings']), 1)

    def test_unsupported_format_and_failed_lookup_are_incomplete(self):
        with patch('depwatcher.osv.request_batch', side_effect=OSError('offline')) as request:
            self.assertEqual(exit_code(scan(FIXTURES / 'unsupported')), 2)
            request.assert_not_called()
            report = scan(FIXTURES / 'public')
        self.assertEqual(exit_code(report), 2)
        self.assertEqual(report['coverage']['successful_queries'], 0)
