import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from packaging.markers import default_environment
from packaging.requirements import Requirement

from depwatcher.adapters.python import _VersionNotFound
from depwatcher.alerts import AlertStore
from depwatcher.cli import main

FIXTURE = Path(__file__).resolve().parent / 'fixtures' / 'monorepo'
BACKEND = 'backend/requirements.txt'
FRONTEND = 'frontend/package-lock.json'
PIN = ('PyPI', 'demo-client', '1.2.0')
PY_LEAF = ('PyPI', 'demo-helper', '2.1.0')
JS_LEAF = ('npm', 'demo-leaf', '2.0.0')
# Fictional advisory identifiers, returned only by the in-process OSV double.
ADVISORIES = {PIN: 'MAL-2099-101', PY_LEAF: 'MAL-2099-102', JS_LEAF: 'MAL-2099-103'}


def pip_item(coord, requested, dependencies):
    _, name, version = coord
    wheel = f'{name.replace("-", "_")}-{version}-py3-none-any.whl'
    return {
        'download_info': {
            'url': f'https://files.pythonhosted.org/packages/{wheel}',
            'archive_info': {'hashes': {'sha256': 'a' * 64}},
        },
        'is_direct': False,
        'is_yanked': False,
        'requested': requested,
        'metadata': {
            'metadata_version': '2.1',
            'name': name,
            'version': version,
            'requires_dist': dependencies,
        },
    }


class ScanAcceptance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        alerts = patch(
            'depwatcher.cli.AlertStore', return_value=AlertStore(Path(tmp.name) / 'alerts')
        )
        alerts.start()
        self.addCleanup(alerts.stop)
        self.root = shutil.copytree(FIXTURE, Path(tmp.name) / 'repo')
        self.queries = []
        osv = patch('depwatcher.osv.request_batch', side_effect=self.batch)
        osv.start()
        self.addCleanup(osv.stop)
        resolver = patch(
            'depwatcher.adapters.python.resolve',
            return_value={
                'version': '1',
                'pip_version': '24.3',
                'environment': default_environment(),
                'install': [
                    pip_item(PIN, True, ['demo-helper>=2,<3']),
                    pip_item(PY_LEAF, False, []),
                ],
            },
        )
        self.resolve = resolver.start()
        self.addCleanup(resolver.stop)

    def batch(self, queries):
        results = []
        for query in queries:
            package = query['package']
            coord = (package['ecosystem'], package['name'], query['version'])
            self.queries.append(coord)
            advisory = ADVISORIES.get(coord)
            results.append(
                {'vulns': [{'id': advisory, 'modified': '2026-01-01T00:00:00Z'}]}
                if advisory
                else {}
            )
        return {'results': results}

    def scan(self, cwd, *targets):
        stdout, stderr = io.StringIO(), io.StringIO()
        previous = Path.cwd()
        try:
            os.chdir(cwd)
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(['scan', *targets, '--format', 'json'])
        finally:
            os.chdir(previous)
        return code, json.loads(stdout.getvalue())

    def hits(self, report, coord, project):
        return [
            f
            for f in report['findings']
            if f['project'] == project
            and (f['ecosystem'], f['package'], f['version']) == coord
            and f['id'] == ADVISORIES[coord]
        ]

    def assert_path(self, hit, parent, child):
        labels = hit['path']
        self.assertIsInstance(labels, list)
        self.assertTrue(
            any(
                parent in label and any(child in tail for tail in labels[i + 1 :])
                for i, label in enumerate(labels)
            ),
            labels,
        )

    def assert_npm_paths(self, report):
        hits = self.hits(report, JS_LEAF, FRONTEND)
        self.assertEqual(len(hits), 2)
        self.assertNotEqual(hits[0]['occurrence'], hits[1]['occurrence'])
        for parent in ('demo-left', 'demo-right'):
            matching = [hit for hit in hits if any(parent in s for s in hit['path'][:-1])]
            self.assertEqual(len(matching), 1)
            self.assert_path(matching[0], parent, 'demo-leaf')
        self.assertEqual(self.queries.count(JS_LEAF), 1)

    def test_monorepo_discovers_projects_and_preserves_paths(self):
        code, report = self.scan(self.root)
        self.assertEqual(code, 1, report)
        self.assertIn('schema_version', report)
        self.assertTrue(report['coverage']['complete'])
        self.assertEqual(report['errors'], [])
        self.assertCountEqual([p['id'] for p in report['projects']], [BACKEND, FRONTEND])
        self.resolve.assert_called_once()
        for project in report['projects']:
            self.assertTrue(project['entry'])
            self.assertTrue(project['basis'])
        hits = self.hits(report, PY_LEAF, BACKEND)
        self.assertEqual(len(hits), 1)
        self.assert_path(hits[0], 'demo-client', 'demo-helper')
        self.assert_npm_paths(report)

    def test_python_failure_retains_active_pin_and_other_project(self):
        self.resolve.side_effect = RuntimeError('simulated pip failure')
        code, report = self.scan(self.root)
        self.assertEqual(code, 2, report)
        self.assertFalse(report['coverage']['complete'])
        self.assertTrue(report['errors'])
        self.assertEqual(len(self.hits(report, PIN, BACKEND)), 1)
        self.assert_npm_paths(report)

    def test_missing_pin_is_conclusive_but_osv_must_still_answer(self):
        self.resolve.side_effect = _VersionNotFound(Requirement('demo-client==1.2.0'))
        for response, expected in (
            ({'results': [{}]}, 0),
            ({'results': [{'vulns': [{'id': ADVISORIES[PIN]}]}]}, 1),
            (None, 2),
        ):
            with (
                self.subTest(expected=expected),
                patch('depwatcher.osv.request_batch', return_value=response),
            ):
                code, report = self.scan(self.root, BACKEND)
            self.assertEqual(code, expected)
            self.assertEqual(report['coverage']['complete'], expected != 2)
            self.assertEqual(report['coverage']['unique_queries'], 1)
            self.assertEqual(report['coverage']['not_found'][0]['package'], 'demo-client')
            self.assertEqual(bool(report['errors']), expected == 2)

    def test_text_distinguishes_partial_resolution_from_successful_osv_lookups(self):
        self.resolve.side_effect = RuntimeError('pip resolution failed (exit 1).')
        with patch(
            'depwatcher.osv.request_batch', side_effect=lambda qs: {'results': [{} for _ in qs]}
        ):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = main(['scan', str(self.root)])
        text = out.getvalue()
        self.assertEqual(code, 2)
        self.assertIn('⚠️  Scan incomplete · 2 projects · OSV lookups: 4/4', text)
        self.assertIn('Unchecked dependencies remain unknown', text)
        backend = text.split(BACKEND, 1)[1].split(FRONTEND, 1)[0]
        self.assertIn('pip resolution failed', backend)
        self.assertIn('requirements-app.txt:1', backend)
        self.assertNotIn(str(self.root), text)
        self.assertNotIn('platform_version=', text)

    def test_pinned_archive_suffix_name(self):
        directory = self.root / 'archive-name'
        directory.mkdir()
        manifest = directory / 'requirements.txt'
        coord = ('PyPI', 'demo-zip', '1.2.0')
        pin = 'demo-zip==1.2.0'
        query = {'package': {'ecosystem': 'PyPI', 'name': 'demo-zip'}, 'version': '1.2.0'}

        def resolve(requirements, *args, **kwargs):
            self.assertEqual(requirements, [pin])
            return {
                'version': '1',
                'pip_version': '24.3',
                'environment': default_environment(),
                'install': [pip_item(coord, True, [])],
            }

        def batch(queries):
            self.assertEqual(queries, [query])
            return {'results': [{'vulns': [{'id': 'MAL-2099-201'}]}]}

        self.resolve.side_effect = resolve
        for line in ('demo.zip==1.2.0', './demo.zip'):
            manifest.write_text(line + '\n', encoding='utf-8')
            public = line == 'demo.zip==1.2.0'
            for targets in ((), (manifest.name,)):
                store = AlertStore(self.root.parent / f'alerts-{public}-{bool(targets)}')
                self.resolve.reset_mock()
                with (
                    self.subTest(line=line, targets=targets),
                    patch('depwatcher.cli.AlertStore', return_value=store),
                    patch('depwatcher.osv.request_batch', side_effect=batch) as request,
                ):
                    code, report = self.scan(directory, *targets)
                    self.assertEqual(code, 1 if public else 2, report)
                    self.assertEqual(report['coverage']['complete'], public)
                    self.assertEqual(report['coverage']['unique_queries'], int(public))
                    self.assertEqual(report['coverage']['successful_queries'], int(public))
                    self.assertEqual([n['malware'] for n in store.pending()], [1] if public else [])
                    if public:
                        self.resolve.assert_called_once()
                        request.assert_called_once_with([query])
                        (hit,) = report['findings']
                        self.assertEqual(hit['id'], 'MAL-2099-201')
                        self.assertEqual((hit['ecosystem'], hit['package'], hit['version']), coord)
                        self.assertEqual(hit['project'], manifest.name)
                        self.assertEqual(hit['occurrence'], pin)
                        self.assertEqual(hit['path'], [manifest.name, pin])
                    else:
                        self.resolve.assert_not_called()
                        request.assert_not_called()
                        self.assertEqual(report['findings'], [])

    def test_npm_public_https_default_port(self):
        directory = self.root / 'ports'
        directory.mkdir()
        lock = directory / 'package-lock.json'
        location = 'node_modules/demo-leaf'
        query = {'package': {'ecosystem': 'npm', 'name': 'demo-leaf'}, 'version': '2.0.0'}
        second = dict(query, page_token='p2')

        def batch(queries):
            if queries == [query]:
                return {'results': [{'next_page_token': 'p2'}]}
            self.assertEqual(queries, [second])
            return {'results': [{'vulns': [{'id': 'MAL-2099-901'}]}]}

        for port in (443, 8443):
            with self.subTest(port=port):
                packages = {
                    '': {'dependencies': {'demo-leaf': '2.0.0'}},
                    location: {
                        'version': '2.0.0',
                        'resolved': f'https://registry.npmjs.org:{port}/demo-leaf/-/demo-leaf-2.0.0.tgz',
                    },
                }
                lock.write_text(json.dumps({'lockfileVersion': 3, 'packages': packages}), 'utf-8')
                store = AlertStore(self.root.parent / f'alerts-{port}')
                with (
                    patch('depwatcher.cli.AlertStore', return_value=store),
                    patch('depwatcher.osv.request_batch', side_effect=batch) as request,
                ):
                    code, report = self.scan(directory)

                public = port == 443
                self.assertEqual(code, 1 if public else 2, report)
                self.assertEqual(report['coverage']['complete'], public)
                self.assertEqual(report['coverage']['unique_queries'], int(public))
                self.assertEqual(report['coverage']['successful_queries'], int(public))
                self.assertEqual(
                    [call.args[0] for call in request.call_args_list],
                    [[query], [second]] if public else [],
                )
                self.assertEqual([n['malware'] for n in store.pending()], [1] if public else [])
                if public:
                    (hit,) = report['findings']
                    self.assertEqual(hit['id'], 'MAL-2099-901')
                    self.assertEqual((hit['ecosystem'], hit['package'], hit['version']), JS_LEAF)
                    self.assertEqual(hit['project'], lock.name)
                    self.assertEqual(hit['occurrence'], location)
                    self.assertEqual(hit['path'], [lock.name, 'demo-leaf'])
                else:
                    self.assertEqual(report['findings'], [])

    def single_leaf_lock(self):
        directory = self.root / 'mixed-page'
        directory.mkdir()
        lock = directory / 'package-lock.json'
        location = 'node_modules/demo-leaf'
        packages = {
            '': {'dependencies': {'demo-leaf': '2.0.0'}},
            location: {
                'version': '2.0.0',
                'resolved': 'https://registry.npmjs.org/demo-leaf/-/demo-leaf-2.0.0.tgz',
            },
        }
        lock.write_text(json.dumps({'lockfileVersion': 3, 'packages': packages}), 'utf-8')
        return lock, location

    def test_cannot_save_alert_preserves_malware_exit_and_finding(self):
        lock, location = self.single_leaf_lock()
        # A regular file cannot be the directory for the alert database.
        out, err = io.StringIO(), io.StringIO()
        with (
            patch('depwatcher.cli.AlertStore', return_value=AlertStore(lock)),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = main(['scan', str(lock), '--format', 'json'])
        self.assertEqual(code, 1)
        report = json.loads(out.getvalue())
        self.assertTrue(report['coverage']['complete'])
        self.assertEqual(
            [(f['id'], f['occurrence']) for f in report['findings']],
            [(ADVISORIES[JS_LEAF], location)],
        )
        self.assertIn('Cannot save the malware alert', err.getvalue())

    def test_text_distinguishes_provider_failure_from_a_clean_result(self):
        lock, _ = self.single_leaf_lock()
        for rows, code, verdict in (
            ([], 2, 'No OSV lookup completed; no verdict is available'),
            ([{}], 0, 'No advisories found in the checked packages'),
        ):
            out = io.StringIO()
            with (
                self.subTest(rows=rows),
                patch('depwatcher.osv.request_batch', return_value={'results': rows}),
                redirect_stdout(out),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(main(['scan', str(lock)]), code)
                self.assertIn(verdict, out.getvalue())

    def test_malformed_osv_page_preserves_valid_advisories(self):
        lock, location = self.single_leaf_lock()
        directory = lock.parent
        query = {'package': {'ecosystem': 'npm', 'name': 'demo-leaf'}, 'version': '2.0.0'}
        second = dict(query, page_token='p2')
        valid = {'id': 'MAL-2099-902'}

        def batch(queries):
            if queries == [query]:
                return {'results': [{'next_page_token': 'p2'}]}
            self.assertEqual(queries, [second])
            return {'results': [{'vulns': _vulns}]}

        for case, _vulns in (
            ('valid-first', [valid, {}]),
            ('valid-last', [{}, valid]),
            ('malformed-only', [{}]),
        ):
            store = AlertStore(self.root.parent / f'alerts-{case}')
            with (
                self.subTest(case=case),
                patch('depwatcher.cli.AlertStore', return_value=store),
                patch('depwatcher.osv.request_batch', side_effect=batch) as request,
            ):
                code, report = self.scan(directory)
                self.assertEqual([c.args[0] for c in request.call_args_list], [[query], [second]])
                self.assertEqual(code, 2, report)
                self.assertFalse(report['coverage']['complete'])
                self.assertEqual(report['coverage']['unique_queries'], 1)
                self.assertEqual(report['coverage']['successful_queries'], 0)
                (error,) = report['errors']
                self.assertEqual(error['project'], lock.name)
                self.assertEqual((error['ecosystem'], error['package'], error['version']), JS_LEAF)
                if case == 'malformed-only':
                    self.assertEqual(report['findings'], [])
                    self.assertEqual(store.pending(), [])
                else:
                    self.assertEqual([f['id'] for f in report['findings']], [valid['id']])
                    (hit,) = report['findings']
                    self.assertEqual((hit['ecosystem'], hit['package'], hit['version']), JS_LEAF)
                    self.assertEqual(hit['project'], lock.name)
                    self.assertEqual(hit['occurrence'], location)
                    self.assertEqual(hit['path'], [lock.name, 'demo-leaf'])
                    (alert,) = store.pending()
                    self.assertEqual(alert['malware'], 1)
                    self.assertFalse(alert['complete'])

    def test_osv_page_fields_are_independent(self):
        lock, location = self.single_leaf_lock()
        query = {'package': {'ecosystem': 'npm', 'name': 'demo-leaf'}, 'version': '2.0.0'}
        second = dict(query, page_token='p2')
        malware = {'id': 'MAL-2099-910'}
        for case, page, expected_requests, count in (
            ('invalid-token', {'vulns': [malware], 'next_page_token': 7}, [[query]], 1),
            ('invalid-list', {'vulns': None, 'next_page_token': 'p2'}, [[query], [second]], 1),
            ('neither', {'vulns': None, 'next_page_token': 7}, [[query]], 0),
        ):

            def batch(queries, page=page):
                if queries == [query]:
                    return {'results': [page]}
                self.assertEqual(queries, [second])
                return {'results': [{'vulns': [malware]}]}

            for filtered in (False, True):
                store = AlertStore(self.root.parent / f'alerts-{case}-{filtered}')
                with (
                    self.subTest(case=case, filtered=filtered),
                    patch('depwatcher.cli.AlertStore', return_value=store),
                    patch('depwatcher.alerts.AlertStore', return_value=store),
                    patch('depwatcher.osv.request_batch', side_effect=batch) as request,
                ):
                    args = ('--type', 'vulnerability') if filtered else ()
                    code, report = self.scan(lock.parent, *args)
                    self.assertEqual([c.args[0] for c in request.call_args_list], expected_requests)
                    self.assertEqual(code, 2)
                    coverage = report['coverage']
                    self.assertFalse(coverage['complete'])
                    self.assertEqual(
                        (coverage['successful_queries'], coverage['unique_queries']), (0, 1)
                    )
                    (error,) = report['errors']
                    self.assertEqual(error['project'], lock.name)
                    self.assertEqual(
                        (error['ecosystem'], error['package'], error['version']), JS_LEAF
                    )
                    if filtered:
                        self.assertEqual(report['filters']['malware'], count)
                        self.assertEqual(report['filters']['total'], count)
                    if count and not filtered:
                        self.assertEqual([f['id'] for f in report['findings']], [malware['id']])
                        (hit,) = report['findings']
                        self.assertEqual(
                            (hit['ecosystem'], hit['package'], hit['version']), JS_LEAF
                        )
                        self.assertEqual((hit['id'], hit['project']), (malware['id'], lock.name))
                        self.assertEqual(hit['occurrence'], location)
                        self.assertEqual(hit['path'], [lock.name, 'demo-leaf'])
                    else:
                        self.assertEqual(report['findings'], [])
                    out = io.StringIO()
                    with redirect_stdout(out):
                        self.assertEqual(main(['alerts', '--quiet']), 0)
                    if count:
                        self.assertIn('Known malware: 1 finding occurrence(s)', out.getvalue())
                        self.assertIn('scan incomplete', out.getvalue())
                    else:
                        self.assertEqual(out.getvalue(), '')

    def test_private_registry_is_reported_but_never_queried(self):
        path = self.root / FRONTEND
        lock = json.loads(path.read_text(encoding='utf-8'))
        lock['packages']['']['dependencies']['internal-only'] = '1.0.0'
        lock['packages']['node_modules/internal-only'] = {
            'version': '1.0.0',
            'resolved': 'https://registry.example.invalid/internal-only/-/internal-only-1.0.0.tgz',
        }
        path.write_text(json.dumps(lock), encoding='utf-8')
        code, report = self.scan(self.root)
        self.assertEqual(code, 2, report)
        self.assertFalse(report['coverage']['complete'])
        self.assertTrue(
            any(
                s['project'] == FRONTEND and 'internal-only' in s['package'] and s['reason'].strip()
                for s in report['coverage']['skipped']
            )
        )
        self.assertNotIn('internal-only', [name for _, name, _ in self.queries])
        self.assert_npm_paths(report)

    def test_empty_directory_has_explained_incomplete_report(self):
        empty = self.root / 'empty'
        empty.mkdir()
        code, report = self.scan(empty)
        self.assertEqual(code, 2, report)
        self.assertEqual(report['projects'], [])
        self.assertEqual(report['findings'], [])
        self.assertFalse(report['coverage']['complete'])
        self.assertTrue(report['errors'] or any(s['reason'] for s in report['coverage']['skipped']))
        self.resolve.assert_not_called()
        self.assertEqual(self.queries, [])
