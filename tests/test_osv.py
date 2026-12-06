import unittest
from unittest.mock import patch

from depwatcher import osv
from depwatcher.model import Coord


class ProviderTests(unittest.TestCase):
    a = Coord('npm', 'a', '1.0.0')
    b = Coord('npm', 'b', '1.0.0')

    def test_pagination_uses_individual_tokens_and_deduplicates(self):
        with patch.object(
            osv,
            'request_batch',
            side_effect=[
                {'results': [{'vulns': [{'id': 'MAL-test'}], 'next_page_token': 'second-a'}, {}]},
                {'results': [{'vulns': [{'id': 'OTHER-test'}]}]},
            ],
        ) as request:
            records, errors = osv.lookup([self.a, self.b, self.a])
        self.assertEqual(errors, {})
        self.assertEqual(records, {self.a: {'MAL-test', 'OTHER-test'}, self.b: set()})
        self.assertEqual(
            request.call_args_list[1].args[0],
            [
                dict(
                    package={'ecosystem': 'npm', 'name': 'a'},
                    version='1.0.0',
                    page_token='second-a',
                )
            ],
        )

    def test_invalid_length_does_not_report_clean(self):
        with patch.object(osv, 'request_batch', return_value={'results': [{}]}):
            _, errors = osv.lookup([self.a, self.b])
        self.assertEqual(set(errors), {self.a, self.b})

    def test_timeout_keeps_successful_batch(self):
        with (
            patch.object(osv, 'BATCH_SIZE', 1),
            patch.object(
                osv,
                'request_batch',
                side_effect=[{'results': [{'vulns': [{'id': 'OTHER-test'}]}]}, TimeoutError()],
            ),
        ):
            records, errors = osv.lookup([self.a, self.b])
        self.assertEqual(records[self.a], {'OTHER-test'})
        self.assertEqual(set(errors), {self.b})

    def test_malformed_sibling_and_repeated_token_preserve_evidence(self):
        row = {'vulns': [{'id': 'MAL-test'}], 'next_page_token': 'again'}
        with patch.object(
            osv,
            'request_batch',
            side_effect=[{'results': [row, {'vulns': None}]}, {'results': [row]}],
        ):
            records, errors = osv.lookup([self.a, self.b])
        self.assertEqual(records[self.a], {'MAL-test'})
        self.assertEqual(set(errors), {self.a, self.b})
