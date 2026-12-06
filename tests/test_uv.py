import unittest
from pathlib import Path

from depwatch.adapters import uv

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
