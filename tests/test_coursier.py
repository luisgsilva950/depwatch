import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from depwatcher.alerts import AlertStore
from depwatcher.cli import main

FIXTURE = Path(__file__).parent / 'fixtures' / 'coursier'
PROJECT = 'nested/coursier-report.json'
PARENT = {'package': {'ecosystem': 'Maven', 'name': 'org.example:demo-parent'}, 'version': '1.0.0'}
LEAF = {'package': {'ecosystem': 'Maven', 'name': 'org.example:demo-leaf'}, 'version': '2.0.0'}
PAGE = dict(LEAF, page_token='leaf-2')
MAL = 'MAL-2099-501'
OTHER = 'OTHER-2099-501'


class CoursierAcceptance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = shutil.copytree(FIXTURE, self.tmp / 'repo')
        self.inventory = self.root / PROJECT
        self.doc = json.loads(self.inventory.read_text())

    def scan(self, target=None, mode='paged'):
        queries = []

        def batch(rows):
            queries.extend(rows)
            results = []
            for row in rows:
                if row == PAGE:
                    self.assertEqual(rows, [PAGE])
                    if mode == 'failure':
                        return None
                    result = {'vulns': [{'id': MAL}]}
                elif row == LEAF:
                    result = (
                        {'vulns': [{'id': OTHER}]}
                        if mode == 'ordinary'
                        else {'next_page_token': 'leaf-2'}
                    )
                else:
                    result = {}
                results.append(result)
            return {'results': results}

        with tempfile.TemporaryDirectory(dir=self.tmp) as alerts:
            store = AlertStore(Path(alerts))
            out = io.StringIO()
            with (
                patch('depwatcher.osv.request_batch', side_effect=batch),
                patch('depwatcher.cli.AlertStore', return_value=store),
                patch('depwatcher.adapters.python.resolve') as resolver,
                redirect_stdout(out),
                redirect_stderr(io.StringIO()),
            ):
                code = main(['scan', str(target or self.root), '--format', 'json'])
            resolver.assert_not_called()
            return code, json.loads(out.getvalue()), queries, store.pending()

    def test_public_artifact(self):
        # Other JSON files must not opt a project into scanning.
        self.inventory.with_name('other-report.json').write_text(self.inventory.read_text())
        for target, project in ((self.root, PROJECT), (self.inventory, self.inventory.name)):
            with self.subTest(project=project):
                code, report, queries, alerts = self.scan(target)
                self.assertEqual(code, 1, report)
                self.assertTrue(report['coverage']['complete'])
                self.assertEqual(report['errors'], [])
                self.assertCountEqual(queries, [PARENT, LEAF, PAGE])
                self.assertEqual(report['coverage']['unique_queries'], 2)
                self.assertEqual([p['id'] for p in report['projects']], [project])
                (hit,) = report['findings']
                self.assertEqual(
                    (hit['id'], hit['type'], hit['project']), (MAL, 'malware', project)
                )
                self.assertEqual(
                    (hit['ecosystem'], hit['package'], hit['version']),
                    ('Maven', 'org.example:demo-leaf', '2.0.0'),
                )
                self.assertEqual(hit['occurrence'], self.doc['dependencies'][1]['coord'])
                self.assertIn('demo-parent', hit['path'][-2])
                self.assertIn('demo-leaf', hit['path'][-1])
                self.assertEqual([a['malware'] for a in alerts], [1])

    def test_ordinary_only_and_failed_page(self):
        for mode, expected in (('ordinary', 0), ('failure', 2)):
            with self.subTest(mode=mode):
                code, report, queries, alerts = self.scan(mode=mode)
                failed = mode == 'failure'
                self.assertEqual(code, expected, report)
                self.assertEqual(report['coverage']['complete'], not failed)
                self.assertEqual(bool(report['errors']), failed)
                self.assertCountEqual(queries, [PARENT, LEAF] + ([PAGE] if failed else []))
                self.assertEqual(
                    [(f['id'], f['type']) for f in report['findings']],
                    [] if failed else [(OTHER, 'vulnerability')],
                )
                self.assertEqual(alerts, [])

    def test_unsupported_leaf_preserves_public_sibling(self):
        parent, leaf = self.doc['dependencies']
        sibling = {
            k: v.replace('demo-leaf', 'demo-sibling') if isinstance(v, str) else v
            for k, v in leaf.items()
        }
        expected = dict(LEAF, package={'ecosystem': 'Maven', 'name': 'org.example:demo-sibling'})
        url = leaf['url']
        for entry in (
            leaf | {'url': url.replace('repo.maven.apache.org', 'mirror.example.invalid')},
            {k: v for k, v in leaf.items() if k != 'url'},
            leaf | {'url': url.replace('/org/example/', '/org/other/')},
            leaf | {'url': url.replace('https:', 'http:')},
            *[
                leaf
                | {
                    'coord': leaf['coord'].replace('2.0.0', version),
                    'url': url.replace('2.0.0', version),
                }
                for version in ('[2,3)', 'latest.release', '2.0-SNAPSHOT')
            ],
            None,
            'malformed',
            leaf | {'coord': 'unresolved'},
        ):
            with self.subTest(entry=entry):
                coord = entry['coord'] if isinstance(entry, dict) else leaf['coord']
                edges = [coord, sibling['coord']]
                entries = [parent | {'directDependencies': edges, 'dependencies': edges}, sibling]
                if entry is not None:
                    entries.append(entry)
                self.inventory.write_text(json.dumps(self.doc | {'dependencies': entries}))
                code, report, queries, alerts = self.scan()
                self.assertEqual(code, 2, report)
                self.assertFalse(report['coverage']['complete'])
                self.assertTrue(report['coverage']['skipped'] or report['errors'])
                self.assertCountEqual(queries, [PARENT, expected])
                self.assertEqual((report['findings'], alerts), ([], []))

    def test_transitive_list_does_not_establish_immediate_edge(self):
        self.doc['dependencies'][0]['directDependencies'] = []
        self.inventory.write_text(json.dumps(self.doc))
        code, report, queries, _ = self.scan(mode='ordinary')
        self.assertEqual(code, 0, report)
        self.assertCountEqual(queries, [PARENT, LEAF])
        (hit,) = report['findings']
        self.assertFalse(any('demo-parent' in label for label in hit['path']))

    def test_unreadable_as_inventory_is_not_a_clean_scan(self):
        for text in (
            json.dumps(self.doc | {'version': 'unknown'}),
            json.dumps(self.doc | {'dependencies': []}),
            '{"dependencies": [],' + json.dumps(self.doc)[1:],
        ):
            with self.subTest(text=text):
                self.inventory.write_text(text)
                code, report, queries, alerts = self.scan()
                self.assertEqual(code, 2)
                self.assertEqual([e['project'] for e in report['errors']], [PROJECT])
                self.assertEqual((queries, alerts), ([], []))

    def test_report_symlink_is_not_an_inventory_even_when_named_directly(self):
        actual = self.tmp / 'actual.json'
        self.inventory.rename(actual)
        self.inventory.symlink_to(actual)
        for target in (self.root, self.inventory):
            with self.subTest(target=target.name):
                code, report, queries, alerts = self.scan(target)
                self.assertEqual(code, 2)
                self.assertFalse(report['coverage']['complete'])
                self.assertTrue(report['errors'])
                self.assertEqual((queries, alerts), ([], []))

    def test_missing_direct_dependencies_keeps_leaf_as_separate_root(self):
        parent, leaf = self.doc['dependencies']
        del parent['directDependencies']
        self.inventory.write_text(json.dumps(self.doc))
        code, report, queries, alerts = self.scan(mode='ordinary')
        self.assertEqual(code, 2)
        self.assertCountEqual(queries, [PARENT, LEAF])
        self.assertEqual([s['package'] for s in report['coverage']['skipped']], [parent['coord']])
        (hit,) = report['findings']
        self.assertEqual((hit['id'], hit['path']), (OTHER, [PROJECT, leaf['coord']]))
        self.assertEqual(alerts, [])
