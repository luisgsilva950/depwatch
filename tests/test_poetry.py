import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from depwatcher.core import exit_code, scan

FIXTURES = Path(__file__).parent / 'fixtures' / 'poetry'


class PoetryScan(unittest.TestCase):
    def report(self, path, malware=True):
        queries = []

        def batch(rows):
            queries.extend(rows)
            hits = [{'id': 'GHSA-demo'}]
            if malware:
                hits.append({'id': 'MAL-demo'})
            return {
                'results': [
                    {'vulns': hits} if r['package']['name'] in ('demo-safe', 'demo-helper') else {}
                    for r in rows
                ]
            }

        with patch('depwatcher.osv.request_batch', side_effect=batch):
            report = scan(path, tree=True)
        return report, [
            (q['package']['ecosystem'], q['package']['name'], q['version']) for q in queries
        ]

    def test_transitive_paths_across_groups_and_optional_root(self):
        report, queries = self.report(FIXTURES / 'public')
        self.assertEqual(exit_code(report), 1, report)
        self.assertCountEqual(
            queries,
            [
                ('PyPI', 'demo-client', '1.2'),
                ('PyPI', 'demo-image', '0.5'),
                ('PyPI', 'demo-helper', '2.4'),
            ],
        )
        self.assertEqual(len(report['findings']), 4)
        self.assertEqual(len({f['occurrence'] for f in report['findings']}), 2)
        self.assertEqual({f['type'] for f in report['findings']}, {'malware', 'vulnerability'})
        for f in report['findings']:
            self.assertEqual(f['path'], ['poetry.lock', 'demo-client@1.2', 'demo-helper@2.4'])
        self.assertEqual(
            exit_code(self.report(FIXTURES / 'public/poetry.lock', malware=False)[0]), 0
        )

    def test_private_and_stale_coordinates_are_never_sent(self):
        report, queries = self.report(FIXTURES / 'mixed/poetry.lock')
        self.assertEqual(exit_code(report), 2)
        self.assertEqual(queries, [('PyPI', 'demo-safe', '2.0')])
        self.assertTrue(report['findings'])

    def test_unavailable_osv_or_unknown_format(self):
        with patch('depwatcher.osv.request_batch', side_effect=OSError('offline')) as request:
            self.assertEqual(exit_code(scan(FIXTURES / 'unsupported')), 2)
            request.assert_not_called()
            self.assertEqual(exit_code(scan(FIXTURES / 'public')), 2)

    def test_standalone_and_private_primary_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'poetry.lock'
            path.write_text(
                '[[package]]\nname="demo-safe"\nversion="2.0"\n[metadata]\nlock-version="2.0"'
            )
            report, _ = self.report(path)
            self.assertEqual(exit_code(report), 1)
            self.assertEqual(report['findings'][0]['path'], [])
            path.with_name('pyproject.toml').write_text(
                '[[tool.poetry.source]]\nname="private"\nurl="https://example.invalid/simple"'
            )
            report, queries = self.report(path)
            self.assertEqual(exit_code(report), 2)
            self.assertEqual(queries, [])
            path.write_text('[[package]')
            report, queries = self.report(path)
            self.assertEqual(exit_code(report), 2)
            self.assertEqual(queries, [])
