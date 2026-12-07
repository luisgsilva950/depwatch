import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

from depwatcher.alerts import AlertStore
from depwatcher.cli import main


class CliTests(unittest.TestCase):
    def invoke(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_help_and_default_invocation_show_how_to_scan(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), self.assertRaises(SystemExit) as exited:
            main(['--help'])
        self.assertEqual(exited.exception.code, 0)
        self.assertEqual(err.getvalue(), '')
        self.assertIn('usage: depwatcher', out.getvalue())
        self.assertIn('Scan a file or directory', out.getvalue())
        self.assertEqual(self.invoke([]), (0, out.getvalue(), ''))

    def test_zsh_plugin_prints_the_packaged_script_without_scan_output(self):
        plugin = files('depwatcher').joinpath('depwatcher.plugin.zsh').read_text(encoding='utf-8')
        self.assertEqual(self.invoke(['--zsh-plugin']), (0, plugin, ''))

    def test_ecosystems_lists_supported_scan_inputs(self):
        code, out, err = self.invoke(['ecosystems'])
        self.assertEqual((code, err), (0, ''))
        labels = out.splitlines()
        for name in (
            'Python',
            'npm',
            'Poetry (poetry.lock, PyPI)',
            'uv (uv.lock, PyPI)',
            'Pipenv (Pipfile.lock, PyPI)',
            'RubyGems (Gemfile.lock)',
            'pnpm (pnpm-lock.yaml, npm)',
            'NuGet (SPDX 2.3 inventory)',
            'Maven (Coursier report)',
        ):
            self.assertIn(f'📦  {name}', labels)

    def test_empty_inventory_and_failed_lookup_do_not_claim_a_clean_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'package-lock.json')
            packages = {'': {}}
            lock = {'lockfileVersion': 3, 'packages': packages}
            path.write_text(json.dumps(lock))
            with patch('depwatcher.osv.request_batch', side_effect=OSError('offline')) as request:
                code, text, _ = self.invoke(['scan', str(path)])
                self.assertEqual(code, 0)
                self.assertIn('Scan complete', text)
                self.assertIn('No package coordinates to check against OSV', text)
                self.assertNotIn('No known malware detected', text)
                request.assert_not_called()

                packages['']['dependencies'] = {'demo': '1.0.0'}
                packages['node_modules/demo'] = {
                    'version': '1.0.0',
                    'resolved': 'https://registry.npmjs.org/demo/-/demo-1.0.0.tgz',
                }
                path.write_text(json.dumps(lock))
                code, text, _ = self.invoke(['scan', str(path)])
                self.assertEqual(code, 2)
                self.assertIn('OSV lookups: 0/1', text)
                self.assertIn('No OSV lookup completed; no verdict is available', text)
                self.assertNotIn('No known malware detected', text)

    def test_tree_marks_cycle_and_reports_orphan_without_inventing_a_path(self):
        packages = {'': {'dependencies': {'a': '*'}}}
        for name, deps in [('a', {'b': '*'}), ('b', {'a': '*'}), ('orphan', {})]:
            packages[f'node_modules/{name}'] = {
                'version': '1.0.0',
                'resolved': f'https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz',
                'dependencies': deps,
            }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'package-lock.json')
            path.write_text(json.dumps({'lockfileVersion': 3, 'packages': packages}))
            with patch('depwatcher.osv.request_batch', return_value={'results': [{}, {}, {}]}):
                code, text, _ = self.invoke(['scan', str(path), '--tree'])
        self.assertEqual(code, 2)
        self.assertIn(
            '🌳  package-lock.json\n  📦  a@1.0.0\n    📦  b@1.0.0\n'
            '      📦  a@1.0.0 (already shown)\n',
            text,
        )
        self.assertIn('No path from root: orphan@1.0.0', text)
        self.assertNotIn('📦  orphan@', text)
        self.assertIn('node_modules/orphan · package-lock.json\n', text)

    def test_diagnostics_distinguish_local_and_external_includes_with_the_same_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            project = base / 'app'
            project.mkdir()
            manifest = project / 'requirements.txt'
            manifest.write_text('-r pins.txt\n-r ../pins.txt\n')
            (project / 'pins.txt').write_text('-e ./local-only\n')
            external = base / 'pins.txt'
            external.write_text('# external\n-e ./external-only\n')
            code, text, _ = self.invoke(['scan', str(manifest)])
        self.assertEqual(code, 2)
        self.assertIn('local-only · pins.txt:1\n', text)
        self.assertIn(f'external-only · {external}:2\n', text)

    def test_explicit_file_ignores_broken_sibling_and_tree_is_readable(self):
        lock = {
            'lockfileVersion': 3,
            'packages': {
                '': {'dependencies': {'a': '*'}},
                'node_modules/a': {
                    'version': '1.0.0',
                    'resolved': 'https://registry.npmjs.org/a/-/a-1.0.0.tgz',
                },
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'bad').mkdir()
            (root / 'bad/package-lock.json').write_text('invalid')
            path = root / 'package-lock.json'
            path.write_text(json.dumps(lock))
            with patch(
                'depwatcher.osv.request_batch',
                return_value={'results': [{'vulns': [{'id': 'GHSA-example'}]}]},
            ):
                code, text, _ = self.invoke(['scan', str(path), '--tree'])
                self.assertEqual(code, 0, text)
                tree, final = text.split('\n--------\n\n📋  Final scan report')
                self.assertIn('📦  a@1.0.0', tree)
                self.assertNotIn('GHSA-example', tree)
                self.assertIn('known malware: 0 · other OSV advisories: 1', final)
                self.assertIn('⚠️  Other OSV advisory', final)
                self.assertIn('https://osv.dev/vulnerability/GHSA-example', final)
                code, out, err = self.invoke(['scan', str(root), '--tree', '--format', 'json'])
                report = json.loads(out)
                self.assertEqual(code, 2)
                self.assertIn('🔎  Scanning:', err)
                self.assertEqual(report['findings'][0]['project'], 'package-lock.json')
                self.assertTrue(report['errors'])

    def test_progress_identifies_files_and_coordinates_before_each_osv_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'requirements.txt').write_text('-r requirements-prod.txt\n-c constraints.txt\n')
            (root / 'requirements-prod.txt').write_text('internal-only==1\n')
            (root / 'constraints.txt').write_text(
                '--extra-index-url https://user:secret@private.invalid/simple\n'
            )
            # Two locations, one public coordinate. A next-page token is not log data.
            package = {
                'version': '1.0.0',
                'resolved': 'https://registry.npmjs.org/@team/lib/-/lib-1.0.0.tgz',
            }
            (root / 'package-lock.json').write_text(
                json.dumps(
                    {
                        'lockfileVersion': 3,
                        'packages': {
                            '': {'dependencies': {'@team/lib': '*'}},
                            'node_modules/@team/lib': package,
                            'node_modules/parent/node_modules/@team/lib': package,
                        },
                    }
                )
            )
            out, err = io.StringIO(), io.StringIO()

            def send(queries):
                page = 2 if 'page_token' in queries[0] else 1
                log = err.getvalue()
                self.assertIn(
                    f'OSV batch 1/1, page {page}: POST https://api.osv.dev/v1/querybatch', log
                )
                self.assertEqual(log.count('📦  npm @team/lib@1.0.0'), page)
                self.assertEqual(len(queries), 1)
                self.assertEqual(queries[0]['package'], {'ecosystem': 'npm', 'name': '@team/lib'})
                self.assertEqual(queries[0]['version'], '1.0.0')
                return {
                    'results': [
                        {'next_page_token': 'hidden-token'}
                        if page == 1
                        else {'vulns': [{'id': 'MAL-test'}, {'id': 'TEST-\n\x1b[31m'}]}
                    ]
                }

            with (
                redirect_stdout(out),
                redirect_stderr(err),
                patch('depwatcher.cli.AlertStore', return_value=AlertStore(root / 'alerts')),
                patch('depwatcher.osv.request_batch', side_effect=send),
            ):
                code = main(['scan', str(root), '--format', 'json'])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out.getvalue())['findings'][0]['id'], 'MAL-test')
        log = err.getvalue()
        sections = log.split('\n--------\n\n')[1:]
        headers = [section.split()[0] for section in sections]
        self.assertEqual(headers, ['🔎', '📂', '📂', '📡', '📡', '🏁'])
        self.assertIn('📄  Reading requirements:', log)
        self.assertIn('requirements-prod.txt (from ', log)
        self.assertIn('requirements.txt:1)', log)
        self.assertIn('📄  Reading constraints:', log)
        self.assertIn('requirements.txt:2)', log)
        self.assertIn('📖  Reading npm lockfile v3:', log)
        self.assertIn('🚨  npm @team/lib@1.0.0: MAL-test', log)
        self.assertIn(r'npm @team/lib@1.0.0: TEST-\n\x1b[31m', log)
        self.assertNotIn('\x1b', log)
        self.assertNotIn('hidden-token', log)
        self.assertNotIn('private.invalid', log)
        self.assertNotIn('secret', log)
        self.assertNotIn('📦  PyPI internal-only', log)

    def test_directory_discovery_prunes_venvs_and_builds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ('.git', '.venv', 'node_modules', 'build', 'dist', 'custom-venv'):
                sub = root / name
                sub.mkdir()
                (sub / 'package-lock.json').write_text('invalid')
            (root / 'custom-venv/pyvenv.cfg').touch()
            (root / 'package-lock.json').write_text('{"lockfileVersion":2,"packages":{"":{}}}')
            code, out, _ = self.invoke(['scan', str(root), '--format', 'json'])
            self.assertEqual(code, 0, out)
            self.assertEqual([p['id'] for p in json.loads(out)['projects']], ['package-lock.json'])

    def test_discovery_reports_progress_and_finds_manifest_in_large_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(499):
                (root / f'project-{i:03}').mkdir()
            last = root / 'project-498'
            (last / 'requirements.txt').touch()
            code, out, err = self.invoke(['scan', str(root), '--format', 'json'])
        self.assertEqual(code, 0)
        self.assertIn(f'500 directories visited; checking {last}', err)
        self.assertEqual(
            [p['id'] for p in json.loads(out)['projects']], ['project-498/requirements.txt']
        )

    def test_discovery_reports_symlink_as_incomplete_alongside_valid_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, 'project')
            root.mkdir()
            (root / 'requirements.txt').touch()
            outside = Path(tmp, 'empty-lock.json')
            outside.write_text('{"lockfileVersion":3,"packages":{"":{}}}')
            link = root / 'package-lock.json'
            link.symlink_to(outside)
            code, text, _ = self.invoke(['scan', str(root)])
        self.assertEqual(code, 2)
        self.assertIn('Scan incomplete · 1 project', text)
        self.assertIn('Discovery\n', text)
        self.assertIn(f'Skipped symlink or non-regular file: {link}', text)

    def test_unsupported_and_nonexistent_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'Cargo.lock')
            for exists in (False, True):
                if exists:
                    path.touch()
                code, out, _ = self.invoke(['scan', str(path), '--format', 'json'])
                self.assertEqual(code, 2)
                self.assertTrue(json.loads(out)['errors'])
