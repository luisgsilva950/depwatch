import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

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
                    if r == {'package': {'ecosystem': 'npm', 'name': 'helper'}, 'version': '2.0.0'}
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

    def test_invalid_inventory_is_incomplete_not_empty(self):
        for fields in (
            'importers: {}\n',
            'importers: {.: {}}\nsnapshots: []\n',
            'importers: {.: {}}\npatchedDependencies: []\n',
            'importers: {.: {}}\nimporters: {.: {}}\n',
        ):
            with self.subTest(fields=fields), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp, 'pnpm-lock.yaml')
                path.write_text("lockfileVersion: '9.0'\n" + fields)
                report, queries = self.report(path, [])
                self.assertEqual(exit_code(report), 2)
                self.assertEqual([e['project'] for e in report['errors']], [path.name])
                self.assertEqual(queries, [])

    def test_shared_patched_snapshot_keeps_public_child_for_each_importer(self):
        lock = yaml.safe_load((FIXTURES / 'public/pnpm-lock.yaml').read_text())
        client = lock['importers']['.']['dependencies']['client']
        lock['importers'] = {i: {'dependencies': {'client': client}} for i in ('.', 'apps/web')}
        lock['patchedDependencies'] = {'client@1.0.0': {'path': 'patches/client.patch'}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'pnpm-lock.yaml')
            path.write_text(yaml.safe_dump(lock))
            report, queries = self.report(path, ['OTHER-helper'])
        self.assertEqual(exit_code(report), 2)
        self.assertEqual(queries, [({'ecosystem': 'npm', 'name': 'helper'}, '2.0.0')])
        self.assertEqual([s['package'] for s in report['coverage']['skipped']], ['client'] * 2)
        (hit,) = report['findings']
        self.assertEqual(hit['id'], 'OTHER-helper')
        (project,) = report['projects']
        edges = project['edges']
        self.assertCountEqual([project['nodes'][key] for key in edges['']], ['.', 'apps/web'])
        for importer in edges['']:
            (parent,) = edges[importer]
            self.assertEqual(project['nodes'][parent], 'client@1.0.0')
            self.assertEqual(edges[parent], [hit['occurrence']])
