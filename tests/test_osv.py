import io
import json
import unittest
from unittest.mock import patch

from depwatcher import osv
from depwatcher.model import Coord


class ProviderTests(unittest.TestCase):
    a = Coord('npm', 'a', '1.0.0')
    b = Coord('npm', 'b', '1.0.0')

    def test_error_row_does_not_discard_successful_sibling(self):
        for bad in (None, {'error': 'unavailable'}):
            rows = [bad, {'vulns': [{'id': 'MAL-2099-101'}]}]
            with (
                self.subTest(row=bad),
                patch.object(osv, 'request_batch', return_value={'results': rows}),
            ):
                records, errors = osv.lookup([self.a, self.b])
                self.assertEqual(records, {self.a: set(), self.b: {'MAL-2099-101'}})
                self.assertEqual(set(errors), {self.a})
                self.assertIn('Invalid OSV result', errors[self.a])

    def test_oversized_batch_is_not_a_clean_lookup(self):
        body = b'{"results":[{"vulns":[{"id":"MAL-2099-101"}]}]}'
        with patch.object(osv, 'MAX_RESPONSE', len(body)):
            for extra in (b'', b' '):
                with (
                    self.subTest(extra=extra),
                    patch.object(osv, 'urlopen', return_value=io.BytesIO(body + extra)),
                ):
                    records, errors = osv.lookup([self.a])
                    if extra:
                        self.assertEqual(set(errors), {self.a})
                        self.assertEqual(records[self.a], set())
                    else:
                        self.assertEqual(errors, {})
                        self.assertEqual(records[self.a], {'MAL-2099-101'})

    def test_detail_must_identify_the_requested_advisory(self):
        identifier = 'GHSA-example'
        detail = {
            'id': identifier,
            'severity': [{'type': 'UNSUPPORTED', 'score': 'critical'}],
            'database_specific': {'severity': 'not rated'},
            'ecosystem_specific': {'severity': 'low'},
        }
        with patch.object(osv, 'urlopen', return_value=io.BytesIO(json.dumps(detail).encode())):
            result = osv.advisory_detail(identifier)
        self.assertEqual(osv.severity(result, 'npm', 'a'), 'low')
        for body in (b'[]', b'{"id":"another-advisory"}'):
            with (
                self.subTest(body=body),
                patch.object(osv, 'urlopen', return_value=io.BytesIO(body)),
                self.assertRaisesRegex(ValueError, 'Invalid OSV advisory detail'),
            ):
                osv.advisory_detail(identifier)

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
