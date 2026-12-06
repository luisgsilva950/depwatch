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

    def test_private_and_invalid_lockfiles(self):
        with patch('depwatcher.osv.request_batch') as request:
            for case in ('mixed', 'invalid'):
                self.assertEqual(exit_code(scan(FIXTURE / case / 'Gemfile.lock')), 2)
            request.assert_not_called()

    def test_failed_lookup(self):
        with patch('depwatcher.osv.request_batch', side_effect=OSError('offline')):
            self.assertEqual(exit_code(scan(FIXTURE / 'public')), 2)
