import unittest
from pathlib import Path
from unittest.mock import patch

from depwatcher.adapters import uv
from depwatcher.core import exit_code, scan

FIXTURES = Path(__file__).parent / 'fixtures' / 'uv'


class UvGraph(unittest.TestCase):
    def test_workspace_groups_and_active_forks(self):
        graph = uv.analyze(FIXTURES / 'public/uv.lock', 'uv.lock')
        self.assertFalse(graph.errors or graph.skipped)
        self.assertCountEqual(
            [(n.coord.name, n.coord.version) for n in graph.nodes.values() if n.coord],
            [('demo-client', '2'), ('demo-helper', '3'), ('demo-helper', '3')],
        )

    def test_ambiguous_and_private_edges(self):
        graph = uv.analyze(FIXTURES / 'mixed/uv.lock', 'uv.lock')
        self.assertFalse(graph.errors)
        self.assertEqual(len(graph.skipped), 3)
        self.assertEqual([n.coord.name for n in graph.nodes.values() if n.coord], ['demo-helper'])


class UvScan(unittest.TestCase):
    def report(self, path, ids):
        queries = []

        def batch(rows):
            queries.extend(rows)
            return {
                'results': [
                    {'vulns': [{'id': id_} for id_ in ids]}
                    if r['package']['name'] == 'demo-helper'
                    else {}
                    for r in rows
                ]
            }

        with patch('depwatcher.osv.request_batch', side_effect=batch):
            report = scan(path, tree=True)
        return report, [(r['package'], r['version']) for r in queries]

    def test_discovery_paths_and_deduplication(self):
        report, queries = self.report(FIXTURES / 'public', ['MAL-demo', 'GHSA-demo'])
        self.assertEqual(exit_code(report), 1, report)
        self.assertCountEqual(
            queries,
            [
                ({'ecosystem': 'PyPI', 'name': 'demo-client'}, '2'),
                ({'ecosystem': 'PyPI', 'name': 'demo-helper'}, '3'),
            ],
        )
        self.assertEqual(len(report['findings']), 4)
        self.assertEqual(
            {tuple(f['path']) for f in report['findings']},
            {
                ('uv.lock', 'demo-root@1', 'demo-client@2', 'demo-helper@3'),
                ('uv.lock', 'demo-workspace', 'demo-helper@3'),
            },
        )
        self.assertEqual(exit_code(self.report(FIXTURES / 'public/uv.lock', ['GHSA-demo'])[0]), 0)

    def test_partial_coverage_takes_precedence_over_malware(self):
        report, queries = self.report(FIXTURES / 'mixed', ['MAL-demo'])
        self.assertEqual(exit_code(report), 2)
        self.assertEqual(len(report['findings']), 1)
        self.assertEqual(queries, [({'ecosystem': 'PyPI', 'name': 'demo-helper'}, '1')])

    def test_unsupported_lock_and_unavailable_osv(self):
        with patch('depwatcher.osv.request_batch', side_effect=OSError('offline')) as request:
            self.assertEqual(exit_code(scan(FIXTURES / 'unsupported')), 2)
            request.assert_not_called()
            self.assertEqual(exit_code(scan(FIXTURES / 'public')), 2)
            request.assert_called()
