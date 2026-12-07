import tempfile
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

    def test_incompatible_and_malformed_workspace_locks_publish_no_coordinates(self):
        workspace = '[[package]]\nname="root"\nsource={virtual="."}\n'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'uv.lock'
            for label, requires, body in (
                ('python range', '<1', workspace),
                (
                    'environment marker',
                    '>=3',
                    """supported-markers=["python_version < '1'"]\n""" + workspace,
                ),
                ('non-array packages', '>=3', 'package={}'),
                (
                    'ambiguous source',
                    '>=3',
                    workspace + '[[package]]\nname="other"\nsource={virtual=".",editable="."}',
                ),
                ('missing member', '>=3', '[manifest]\nmembers=["absent"]\n' + workspace),
            ):
                with self.subTest(label=label):
                    path.write_text(f'version=1\nrequires-python="{requires}"\n' + body)
                    graph = uv.analyze(path, path.name)
                    self.assertIn('Invalid or unsupported uv lockfile', graph.errors[0])
                    self.assertFalse(any(n.coord for n in graph.nodes.values()))

    def test_shared_package_retains_transitive_edges_for_both_workspace_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'uv.lock'
            path.write_text(
                'version=1\nrequires-python=">=3"\n[manifest]\nmembers=["other"]\n'
                '[[package]]\nname="root"\nsource={virtual="."}\ndependencies=[{name="shared"}]\n'
                '[[package]]\nname="other"\nsource={editable="other"}\ndependencies=[{name="shared"}]\n'
                '[[package]]\nname="shared"\nsource={registry="https://pypi.org/simple"}\n'
                'version="1"\ndependencies=[{name="leaf"}]\n'
                '[[package]]\nname="leaf"\nsource={registry="https://pypi.org/simple"}\nversion="2"'
            )
            graph = uv.analyze(path, path.name)
        self.assertFalse(graph.errors or graph.skipped)
        paths = []
        for root in graph.edges['']:
            for shared in graph.edges[root]:
                for leaf in graph.edges[shared]:
                    paths.append(tuple(graph.nodes[key].label for key in (root, shared, leaf)))
        self.assertCountEqual(
            paths, [('root', 'shared@1', 'leaf@2'), ('other', 'shared@1', 'leaf@2')]
        )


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

    def test_dependency_in_runtime_and_dev_group_keeps_two_occurrences_for_one_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'uv.lock')
            path.write_text(
                'version=1\nrequires-python=">=3.10"\n'
                '[[package]]\nname="root"\nsource={virtual="."}\n'
                'dependencies=[{name="demo-helper"}]\n'
                '[package.dev-dependencies]\ntest=[{name="demo-helper"}]\n'
                '[[package]]\nname="demo-helper"\nversion="3"\n'
                'source={registry="https://pypi.org/simple"}\n'
            )
            report, queries = self.report(path, ['GHSA-demo'])
        self.assertEqual(exit_code(report), 0, report)
        self.assertEqual(queries, [({'ecosystem': 'PyPI', 'name': 'demo-helper'}, '3')])
        self.assertEqual(
            [(f['id'], f['path']) for f in report['findings']],
            [('GHSA-demo', ['uv.lock', 'root', 'demo-helper@3'])] * 2,
        )
        first, second = report['findings']
        self.assertNotEqual(first['occurrence'], second['occurrence'])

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
