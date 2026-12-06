import unittest
from pathlib import Path
from unittest.mock import patch

from depwatcher.core import exit_code, scan

FIXTURES = Path(__file__).parent / 'fixtures' / 'pnpm'


class PnpmScan(unittest.TestCase):
    def report(self, path, ids):
        queries = []

        def batch(rows):
            queries.extend(rows)
            return {
                'results': [
                    {'vulns': [{'id': record} for record in ids]}
                    if r['package']['name'] == 'helper'
                    else {}
                    for r in rows
                ]
            }

        with patch('depwatcher.osv.request_batch', side_effect=batch):
            report = scan(path, tree=True)
        return report, [(r['package'], r['version']) for r in queries]

    def test_importers_peer_snapshots_and_transitive_findings(self):
        report, queries = self.report(FIXTURES / 'public', ['MAL-demo', 'GHSA-demo'])
        self.assertEqual(exit_code(report), 1, report)
        self.assertCountEqual(
            queries,
            [
                ({'ecosystem': 'npm', 'name': 'client'}, '1.0.0'),
                ({'ecosystem': 'npm', 'name': 'helper'}, '2.0.0'),
            ],
        )
        self.assertEqual(len(report['findings']), 4)
        self.assertEqual(
            {tuple(f['path']) for f in report['findings']},
            {
                ('pnpm-lock.yaml', '.', 'client@1.0.0', 'helper@2.0.0'),
                ('pnpm-lock.yaml', 'packages/lib', 'helper@2.0.0'),
            },
        )
        report, _ = self.report(FIXTURES / 'public/pnpm-lock.yaml', ['GHSA-demo'])
        self.assertEqual(exit_code(report), 0)

    def test_unverified_sources_and_local_links(self):
        report, queries = self.report(FIXTURES / 'mixed', ['MAL-demo'])
        self.assertEqual(exit_code(report), 2)
        self.assertEqual(len(report['coverage']['skipped']), 3)
        self.assertEqual(len(report['findings']), 1)
        self.assertEqual(queries, [({'ecosystem': 'npm', 'name': 'helper'}, '2.0.0')])

    def test_unsupported_lock_and_failed_queries(self):
        with patch('depwatcher.osv.request_batch', side_effect=OSError('offline')) as request:
            self.assertEqual(exit_code(scan(FIXTURES / 'unsupported')), 2)
            request.assert_not_called()
            self.assertEqual(exit_code(scan(FIXTURES / 'public')), 2)
