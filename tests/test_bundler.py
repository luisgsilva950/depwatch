import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from depwatcher.core import exit_code, scan

FIXTURE = Path(__file__).parent / 'fixtures' / 'bundler'


class BundlerScan(unittest.TestCase):
    def test_transitive_platform_variants_share_query(self):
        with patch(
            'depwatcher.osv.request_batch',
            return_value={
                'results': [{}, {'vulns': [{'id': 'MAL-example'}, {'id': 'GHSA-example'}]}]
            },
        ) as request:
            report = scan(FIXTURE / 'public')
        self.assertEqual(exit_code(report), 1)
        request.assert_called_once_with(
            [
                {'package': {'ecosystem': 'RubyGems', 'name': name}, 'version': version}
                for name, version in [('demo-client', '1.0'), ('demo-helper', '2.0')]
            ]
        )
        self.assertEqual(len(report['findings']), 4)
        self.assertEqual(len({f['occurrence'] for f in report['findings']}), 2)
        for f in report['findings']:
            self.assertEqual(f['path'][:2], ['Gemfile.lock', 'demo-client@1.0'])

    def test_invalid_structure_does_not_query_an_apparently_public_gem(self):
        public = (FIXTURE / 'public' / 'Gemfile.lock').read_text()
        with tempfile.TemporaryDirectory() as tmp, patch('depwatcher.osv.request_batch') as batch:
            path = Path(tmp, 'Gemfile.lock')
            for old, new in (
                ('DEPENDENCIES', 'DEPENDENCIES\nDEPENDENCIES'),
                ('GEM', 'UNKNOWN'),
                ('      demo-helper (~> 2)', '      (~> 2)'),
                ('  specs:', ''),
                ('  remote:', '  origin'),
                ('    demo-client (1.0)', '    demo-client'),
                ('2.6.9', 'unknown'),
                ('  arm64-darwin\n', '  invalid platform\n'),
                ('    demo-client (1.0)', '    demo-client (1.0)\n    demo-client (1.0)'),
            ):
                with self.subTest(change=new):
                    path.write_text(public.replace(old, new))
                    report = scan(path)
                    self.assertEqual(exit_code(report), 2)
                    self.assertEqual([e['project'] for e in report['errors']], [path.name])
                    self.assertEqual(report['findings'], [])
            batch.assert_not_called()

    def test_platform_parent_uses_matching_build_and_reports_missing_dependency(self):
        public = (FIXTURE / 'public' / 'Gemfile.lock').read_text()
        lock = public.replace('demo-client (1.0)', 'demo-client (1.0-arm64-darwin)').replace(
            '      demo-helper (~> 2)', '      demo-helper (~> 2)\n      absent'
        )
        lock += (
            '\nGIT\n  remote: https://example.invalid/local\n  revision: abc\n'
            '  specs:\n    demo-local (1.0)\n'
        )
        helper = {'package': {'ecosystem': 'RubyGems', 'name': 'demo-helper'}, 'version': '2.0'}
        client = {'package': {'ecosystem': 'RubyGems', 'name': 'demo-client'}, 'version': '1.0'}

        def batch(rows):
            self.assertCountEqual(rows, [client, helper])
            return {
                'results': [{'vulns': [{'id': 'OTHER-demo'}]} if r == helper else {} for r in rows]
            }

        with tempfile.TemporaryDirectory() as tmp, patch('depwatcher.osv.request_batch', batch):
            path = Path(tmp, 'Gemfile.lock')
            path.write_text(lock)
            report = scan(path)
        self.assertEqual(exit_code(report), 2)
        self.assertCountEqual(
            [s['package'] for s in report['coverage']['skipped']], ['demo-local', 'absent']
        )
        self.assertCountEqual(
            [f['path'] for f in report['findings']],
            [[], [path.name, 'demo-client@1.0-arm64-darwin', 'demo-helper@2.0-arm64-darwin']],
        )

    def test_private_and_invalid_lockfiles(self):
        with patch('depwatcher.osv.request_batch') as request:
            for case in ('mixed', 'invalid'):
                self.assertEqual(exit_code(scan(FIXTURE / case / 'Gemfile.lock')), 2)
            request.assert_not_called()

    def test_failed_lookup(self):
        with patch('depwatcher.osv.request_batch', side_effect=OSError('offline')):
            self.assertEqual(exit_code(scan(FIXTURE / 'public')), 2)
