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

    def test_group_inclusions_and_environment_selectors_only_connect_active_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'poetry.lock'
            path.write_text(
                '[metadata]\nlock-version="2.1"\n'
                '[[package]]\nname="demo-helper"\nversion="1"\ngroups=["tools"]\n'
                '[[package]]\nname="old"\nversion="1"\ngroups=["main"]\npython-versions="<1"\n'
                '[[package]]\nname="inactive"\nversion="1"\ngroups=["main"]\n'
                """markers={main="python_version < '1'"}\n"""
            )
            path.with_name('pyproject.toml').write_text(
                "[dependency-groups]\ntools=['demo-helper==1']\nqa=[{include-group='tools'}]\n"
                """[project]\ndependencies=["inactive; python_version < '1'"]\n"""
                '[tool.poetry.dependencies]\npython="*"\nold={python="<1"}\n'
                'unrelated={platform="unused-platform"}\n'
            )
            report, queries = self.report(path)
        self.assertEqual(exit_code(report), 1, report)
        self.assertEqual(queries, [('PyPI', 'demo-helper', '1')])
        self.assertEqual(report['findings'][0]['path'], ['poetry.lock', 'demo-helper@1'])

    def test_explicit_public_source_is_checked_with_private_primary(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'poetry.lock')
            path.write_text(
                '[metadata]\nlock-version="2.0"\n'
                '[[package]]\nname="demo-helper"\nversion="1"\n'
                'source={type="legacy", url="https://pypi.org/simple/", reference="public"}\n'
            )
            path.with_name('pyproject.toml').write_text(
                '[tool.poetry.dependencies]\ndemo-helper={version="1", source="public"}\n'
                '[[tool.poetry.source]]\nname="private"\nurl="https://example.invalid/simple"\n'
                'priority="primary"\n'
                '[[tool.poetry.source]]\nname="public"\nurl="https://pypi.org/simple/"\n'
                'priority="explicit"\n'
            )
            report, queries = self.report(path, malware=False)
        self.assertEqual(queries, [('PyPI', 'demo-helper', '1')])
        self.assertEqual(exit_code(report), 0, report)
        self.assertEqual(
            [(f['id'], f['path']) for f in report['findings']],
            [('GHSA-demo', ['poetry.lock', 'demo-helper@1'])],
        )

    def test_matching_private_source_does_not_disqualify_a_separate_public_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'poetry.lock'
            path.write_text(
                '[metadata]\nlock-version="2.0"\n'
                '[[package]]\nname="demo-safe"\nversion="1"\n'
                '[[package]]\nname="demo-safe"\nversion="2"\n'
                'source={type="legacy", url="https://example.invalid/simple", reference="private"}\n'
                '[[package]]\nname="local"\nversion="3"\n'
            )
            path.with_name('pyproject.toml').write_text(
                '[tool.poetry.dependencies]\ndemo-safe={source="private"}\n'
                '[project]\ndependencies=["local @ file:///inert/local"]\n'
                '[[tool.poetry.source]]\nname="private"\nurl="https://example.invalid/simple"\n'
                'priority="explicit"\n'
            )
            report, queries = self.report(path)
        self.assertEqual(exit_code(report), 2)
        self.assertEqual(queries, [('PyPI', 'demo-safe', '1')])
        self.assertEqual({f['version'] for f in report['findings']}, {'1'})
        self.assertTrue(all(f['path'] == [] for f in report['findings']))
        self.assertCountEqual(
            [s['package'] for s in report['coverage']['skipped']], ['demo-safe', 'local']
        )

    def test_incompatible_interpreter_or_malformed_metadata_prevents_public_lookup(self):
        row = '[[package]]\nname="demo-helper"\nversion="1"\n'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'poetry.lock'
            for label, package, metadata, config, reason in (
                (
                    'python range',
                    row,
                    'python-versions="<1"',
                    '',
                    'outside the locked Python range',
                ),
                ('non-table', row, '', 'tool=[]', 'Invalid Poetry'),
                ('non-array', row, '', '[project]\ndependencies="demo-helper"', 'Invalid Poetry'),
                ('missing groups', row + 'groups=[]\n', '', '', 'Invalid Poetry'),
                (
                    'duplicate sources',
                    row,
                    '',
                    '[[tool.poetry.source]]\nname="pypi"\n[[tool.poetry.source]]\nname="PyPI"',
                    'Invalid Poetry',
                ),
            ):
                with self.subTest(label=label):
                    path.write_text(package + '[metadata]\nlock-version="2.1"\n' + metadata)
                    path.with_name('pyproject.toml').write_text(config)
                    report, queries = self.report(path)
                    self.assertEqual(exit_code(report), 2)
                    self.assertEqual(queries, [])
                    self.assertIn(reason, report['errors'][0]['message'])
