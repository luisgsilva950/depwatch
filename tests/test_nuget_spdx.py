import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from depwatcher.alerts import AlertStore
from depwatcher.cli import main

FIXTURE = Path(__file__).parent / 'fixtures' / 'nuget'
PROJECT = 'nested/demo.spdx.json'
PARENT = {'package': {'ecosystem': 'NuGet', 'name': 'demo.parent'}, 'version': '1.0.0'}
LEAF = {'package': {'ecosystem': 'NuGet', 'name': 'demo.leaf'}, 'version': '2.0.0'}
PAGE = dict(LEAF, page_token='p2')
OTHER = 'OTHER-2099-401'
MAL = 'MAL-2099-401'


class NuGetSpdxAcceptance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = shutil.copytree(FIXTURE, self.tmp / 'repo')
        self.inventory = self.root / PROJECT
        self.export = self.inventory.with_name(self.inventory.name + '.nuget')
        self.leaf_dir = self.export / 'demo.leaf' / '2.0.0'
        self.metadata = self.leaf_dir / '.nupkg.metadata'
        self.hashfile = self.leaf_dir / 'demo.leaf.2.0.0.nupkg.sha512'

    def scan(self, target=None, mode='paged'):
        queries = []

        def batch(rows):
            queries.extend(rows)
            results = []
            for row in rows:
                if row == LEAF:
                    result = {'vulns': [{'id': MAL if mode == 'failure' else OTHER}]}
                    if mode != 'ordinary':
                        result['next_page_token'] = 'p2'
                elif row == PAGE:
                    self.assertEqual(rows, [PAGE])
                    if mode == 'failure':
                        return None
                    result = {'vulns': [{'id': MAL}]}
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
        for target, project in ((self.inventory, self.inventory.name), (self.root, PROJECT)):
            with self.subTest(project=project):
                code, report, queries, alerts = self.scan(target)
                self.assertEqual(code, 1, report)
                self.assertTrue(report['coverage']['complete'])
                self.assertEqual(report['errors'], [])
                self.assertCountEqual(queries, [PARENT, LEAF, PAGE])
                self.assertEqual(report['coverage']['unique_queries'], 2)
                self.assertEqual(report['coverage']['successful_queries'], 2)
                self.assertEqual([p['id'] for p in report['projects']], [project])
                self.assertCountEqual(
                    [(f['id'], f['type']) for f in report['findings']],
                    [(OTHER, 'vulnerability'), (MAL, 'malware')],
                )
                for hit in report['findings']:
                    self.assertEqual((hit['project'], hit['occurrence']), (project, 'SPDXRef-leaf'))
                    self.assertEqual(
                        (hit['ecosystem'], hit['package'], hit['version']),
                        ('NuGet', 'demo.leaf', '2.0.0'),
                    )
                    self.assertIn('demo.parent', hit['path'][-2])
                    self.assertIn('demo.leaf', hit['path'][-1])
                self.assertEqual([a['malware'] for a in alerts], [1])

    def test_ordinary_only_and_failed_continuation(self):
        for mode, expected in (('ordinary', 0), ('failure', 2)):
            with self.subTest(mode=mode):
                code, report, queries, alerts = self.scan(mode=mode)
                failed = mode == 'failure'
                self.assertEqual(code, expected, report)
                self.assertEqual(report['coverage']['complete'], not failed)
                self.assertCountEqual(queries, [PARENT, LEAF] + ([PAGE] if failed else []))
                self.assertEqual([f['id'] for f in report['findings']], [MAL if failed else OTHER])
                self.assertEqual(bool(report['errors']), failed)
                self.assertEqual(
                    [(a['malware'], a['complete']) for a in alerts], [(1, False)] if failed else []
                )

    def assert_leaf_skipped(self):
        code, report, queries, alerts = self.scan()
        self.assertEqual(code, 2, report)
        self.assertFalse(report['coverage']['complete'])
        self.assertEqual(queries, [PARENT])
        self.assertTrue(
            any(
                s['project'] == PROJECT and s['reason'].strip()
                for s in report['coverage']['skipped']
            )
        )
        self.assertEqual(report['findings'], [])
        self.assertEqual(alerts, [])

    def test_package_assertions_do_not_establish_provenance_alone(self):
        doc = json.loads(self.inventory.read_text())
        parent, leaf = doc['packages']
        url = leaf['downloadLocation']
        locations = [
            'NONE',
            'NOASSERTION',
            url.replace('api.nuget.org', 'mirror.example.invalid'),
            url.replace('api.nuget.org', 'api.nuget.org.example.invalid'),
            url.replace('api.', 'user@api.'),
            url.replace('org/', 'org:8443/'),
            url + '?source=public',
            url + '#artifact',
            url.replace('/demo.leaf/', '/other/'),
        ]
        for changes in [
            *({'downloadLocation': u} for u in locations),
            {'name': 'other'},
            {'versionInfo': '2.0.1'},
            {'externalRefs': []},
            {'externalRefs': None},
            {'SPDXID': 'SPDXRef-DOCUMENT'},
            {'externalRefs': parent['externalRefs']},
            {'checksums': []},
            *({k: None} for k in ('name', 'versionInfo', 'downloadLocation')),
        ]:
            with self.subTest(changes=changes):
                doc['packages'][1] = {k: v for k, v in (leaf | changes).items() if v is not None}
                self.inventory.write_text(json.dumps(doc))
                self.assert_leaf_skipped()

    def test_unsupported_entries_preserve_valid_sibling(self):
        doc = json.loads(self.inventory.read_text())
        leaf = doc['packages'][1]
        for version, kind in (('[2.0.0,3.0.0)', 'nuget'), ('2.00.0', 'nuget'), ('2.0.0', 'npm')):
            with self.subTest(version=version, kind=kind):
                leaf['versionInfo'] = version
                leaf['downloadLocation'] = (
                    f'https://api.nuget.org/v3-flatcontainer/demo.leaf/'
                    f'{version}/demo.leaf.{version}.nupkg'
                )
                leaf['externalRefs'][0]['referenceLocator'] = f'pkg:{kind}/demo.leaf@{version}'
                self.inventory.write_text(json.dumps(doc))
                self.assert_leaf_skipped()

    def test_exported_metadata_and_raw_archive_checksum_required(self):
        metadata = json.loads(self.metadata.read_text())
        digest = self.hashfile.read_text()
        for path, replacement in (
            (self.metadata, None),
            (self.metadata, '{'),
            (
                self.metadata,
                json.dumps(metadata | {'source': 'https://mirror.example.invalid/v3/index.json'}),
            ),
            (self.metadata, json.dumps(metadata | {'version': 1})),
            (self.metadata, json.dumps(metadata | {'contentHash': 'not a hash'})),
            (self.hashfile, None),
            (self.hashfile, 'not a hash'),
            (self.hashfile, metadata['contentHash']),
            (self.hashfile, 'A' * 88),  # Base64, but not a 64-byte digest.
        ):
            with self.subTest(path=path.name, replacement=replacement):
                if replacement is None:
                    path.unlink()
                else:
                    path.write_text(replacement)
                self.assert_leaf_skipped()
                self.metadata.write_text(json.dumps(metadata))
                self.hashfile.write_text(digest)

    def test_external_cache_is_not_a_substitute_for_an_export(self):
        external = self.tmp / 'cache'
        self.export.rename(external)
        with patch.dict(os.environ, NUGET_PACKAGES=str(external)):
            code, report, queries, alerts = self.scan()
        self.assertEqual(code, 2)
        self.assertFalse(report['coverage']['complete'])
        self.assertTrue(report['coverage']['skipped'])
        self.assertEqual((queries, alerts), ([], []))

    def test_export_symlinks_are_not_evidence(self):
        for path in (
            self.metadata,
            self.hashfile,
            self.leaf_dir,
            self.leaf_dir.parent,
            self.export,
        ):
            with self.subTest(path=path.name):
                outside = self.tmp / 'outside'
                path.rename(outside)
                path.symlink_to(outside, target_is_directory=outside.is_dir())
                if path == self.export:
                    code, report, queries, _ = self.scan()
                    self.assertEqual(code, 2)
                    self.assertFalse(report['coverage']['complete'])
                    self.assertEqual(queries, [])
                else:
                    self.assert_leaf_skipped()
                path.unlink()
                outside.rename(path)

    def test_malformed_or_unsupported_inventory(self):
        doc = json.loads(self.inventory.read_text())
        for inventory in (
            '{',
            json.dumps(doc | {'spdxVersion': 'SPDX-2.2'}),
            json.dumps(doc | {'packages': []}),
            '{"packages": [],' + json.dumps(doc)[1:],
        ):
            with self.subTest(version=inventory[:20]):
                self.inventory.write_text(inventory)
                code, report, queries, alerts = self.scan()
                self.assertEqual(code, 2)
                self.assertFalse(report['coverage']['complete'])
                self.assertTrue(report['errors'] or report['coverage']['skipped'])
                self.assertEqual((queries, alerts), ([], []))

    def test_no_parent_path_without_dependency_relationship(self):
        doc = json.loads(self.inventory.read_text())
        doc['relationships'] = [
            r for r in doc['relationships'] if r['relationshipType'] != 'DEPENDS_ON'
        ]
        self.inventory.write_text(json.dumps(doc))
        code, report, queries, _ = self.scan(mode='ordinary')
        self.assertEqual(code, 0, report)
        self.assertCountEqual(queries, [PARENT, LEAF])
        (hit,) = report['findings']
        self.assertEqual(hit['occurrence'], 'SPDXRef-leaf')
        self.assertFalse(any('demo.parent' in label for label in hit['path']))

    def test_malformed_relationships_preserve_coordinates_without_inventing_paths(self):
        doc = json.loads(self.inventory.read_text())
        edge = doc['relationships'][1]
        for relationships in (
            {},
            [None],
            [edge | {'relatedSpdxElement': 'SPDXRef-absent'}],
            [edge | {'relationshipType': 'OTHER'}],
        ):
            with self.subTest(relationships=relationships):
                self.inventory.write_text(json.dumps(doc | {'relationships': relationships}))
                code, report, queries, alerts = self.scan(mode='ordinary')
                self.assertEqual(code, 2)
                self.assertFalse(report['coverage']['complete'])
                self.assertCountEqual(queries, [PARENT, LEAF])
                (hit,) = report['findings']
                self.assertEqual((hit['id'], hit['path']), (OTHER, []))
                self.assertEqual(alerts, [])
