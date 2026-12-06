import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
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
                return {
                    'results': [
                        {'next_page_token': 'hidden-token'}
                        if page == 1
                        else {'vulns': [{'id': 'MAL-test'}]}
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

    def test_unsupported_and_nonexistent_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'Cargo.lock')
            for exists in (False, True):
                if exists:
                    path.touch()
                code, out, _ = self.invoke(['scan', str(path), '--format', 'json'])
                self.assertEqual(code, 2)
                self.assertTrue(json.loads(out)['errors'])
