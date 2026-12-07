import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from depwatcher.adapters import pipenv
from depwatcher.core import exit_code, scan

FIXTURES = Path(__file__).parent / 'fixtures' / 'pipenv'


class PipenvScan(unittest.TestCase):
    def report(self, target, advisories):
        def batch(queries):
            self.queries = queries
            return {
                'results': [
                    {'vulns': [{'id': advisory} for advisory in advisories]}
                    if query['package']['name'] == 'demo-helper'
                    else {}
                    for query in queries
                ]
            }

        with patch('depwatcher.osv.request_batch', side_effect=batch):
            return scan(FIXTURES / target, tree=True)

    def test_public_transitive_pin_in_two_groups(self):
        report = self.report('public', ['MAL-example', 'GHSA-example'])
        self.assertEqual(exit_code(report), 1)
        self.assertEqual(report['projects'][0]['id'], 'Pipfile.lock')
        self.assertEqual(report['projects'][0]['edges'], {})
        self.assertCountEqual(
            [(q['package']['ecosystem'], q['package']['name'], q['version']) for q in self.queries],
            [('PyPI', 'demo-helper', '2.0'), ('PyPI', 'demo-client', '1.0')],
        )
        self.assertCountEqual(
            [(f['occurrence'], f['type'], f['path']) for f in report['findings']],
            [
                (k, t, [])
                for k in ('default/demo_helper', 'develop/demo-helper')
                for t in ('malware', 'vulnerability')
            ],
        )
        self.assertEqual(exit_code(self.report('public/Pipfile.lock', ['GHSA-example'])), 0)

    def test_mixed_sources_only_send_explicit_public_pin(self):
        report = self.report('mixed/Pipfile.lock', ['MAL-example'])
        self.assertEqual(exit_code(report), 2)
        self.assertEqual(
            self.queries,
            [{'package': {'ecosystem': 'PyPI', 'name': 'demo-helper'}, 'version': '2.0'}],
        )
        self.assertEqual(len(report['coverage']['skipped']), 4)
        self.assertEqual(len(report['findings']), 1)

    def test_unsupported_format_and_failed_lookup_are_incomplete(self):
        with patch('depwatcher.osv.request_batch', side_effect=OSError('offline')) as request:
            self.assertEqual(exit_code(scan(FIXTURES / 'unsupported')), 2)
            request.assert_not_called()
            report = scan(FIXTURES / 'public')
        self.assertEqual(exit_code(report), 2)
        self.assertEqual(report['coverage']['successful_queries'], 0)

    def test_ambiguous_lock_fields_and_sources_reject_the_entire_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'Pipfile.lock'
            for sources, reason in (
                ('[]', 'Missing Pipenv sources'),
                ('[{"name":"pypi"},{"name":"pypi"}]', 'duplicate Pipenv source'),
                ('[{"name":"one","name":"two"}]', 'Duplicate field'),
            ):
                with self.subTest(sources=sources):
                    path.write_text(
                        '{"_meta":{"pipfile-spec":6,"sources":' + sources + '},'
                        '"default":{"demo":{"version":"==1"}},"develop":{}}'
                    )
                    graph = pipenv.analyze(path, path.name)
                    self.assertIn(reason, graph.errors[0])
                    self.assertFalse(any(node.coord for node in graph.nodes.values()))

    def test_invalid_groups_and_pins_do_not_hide_a_valid_pin(self):
        lock = {
            '_meta': {
                'pipfile-spec': 6,
                'sources': [{'name': 'public', 'url': 'https://pypi.org/simple'}],
            },
            'default': {
                'valid': {'version': '==1'},
                'bad-marker': {'markers': 42, 'version': '==1'},
                'range': {'version': '>=2'},
                'broken-version': {'version': '==unknown'},
            },
            'tools': [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'Pipfile.lock'
            path.write_text(json.dumps(lock))
            report = self.report(path, [])
        self.assertEqual(exit_code(report), 2)
        self.assertEqual(
            self.queries, [{'package': {'ecosystem': 'PyPI', 'name': 'valid'}, 'version': '1'}]
        )
        self.assertEqual(
            {s['package'] for s in report['coverage']['skipped']},
            {'default/bad-marker', 'default/range', 'default/broken-version'},
        )
        self.assertCountEqual(
            [error['message'] for error in report['errors']],
            [
                '❌  Missing default or develop dependency group.',
                '❌  Invalid Pipenv dependency group.',
            ],
        )
