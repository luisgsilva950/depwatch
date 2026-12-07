import io
import json
import os
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from threading import Event, current_thread
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import unquote
from urllib.request import HTTPSHandler

from depwatcher import downloads, news

TODAY = date(2026, 3, 1)
DAYS = [(TODAY - timedelta(days=i)).isoformat() for i in range(30, 0, -1)]


def npm(name, count=10):
    return {'package': name, 'downloads': count, 'start': DAYS[0], 'end': DAYS[-1]}


def pypi(name):
    rows = [{'date': d, 'downloads': i, 'category': 'without_mirrors'} for i, d in enumerate(DAYS)]
    return {'package': name, 'type': 'overall_downloads', 'data': rows}


class Body(io.BytesIO):
    code = 200
    msg = 'OK'

    def info(self):
        return {}


def response(data):
    return Body(json.dumps(data).encode())


def digest_for(*packages):
    def feed(kind, start, end):
        if kind == 'reviewed':
            for eco, name in packages:
                yield {
                    'published_at': start.isoformat(),
                    'ghsa_id': 'GHSA-' + name,
                    'identifiers': [],
                    'summary': name,
                    'html_url': 'https://example.test',
                    'vulnerabilities': [{'package': {'ecosystem': eco, 'name': name}}],
                }

    return news.digest(TODAY, timezone.utc, fetch=feed)


class DownloadCounts(unittest.TestCase):
    def setUp(self):
        directory = self.enter(tempfile.TemporaryDirectory())
        self.enter(patch.dict(os.environ, {'XDG_CACHE_HOME': directory}))
        self.clock = self.enter(patch.object(downloads, 'datetime')).now
        self.clock.return_value = datetime(2026, 3, 1, tzinfo=timezone.utc)
        self.http = Mock()
        self.enter(patch('urllib.request.getproxies', return_value={}))
        downloads._opener.cache_clear()
        self.addCleanup(downloads._opener.cache_clear)

        def transport(handler, request):
            return self.http(request, timeout=request.timeout)

        self.enter(patch.object(HTTPSHandler, 'https_open', transport))

    def enter(self, context):
        result = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        return result

    def test_legacy_npm_case_distinguishes_advisories_including_cache_hits(self):
        self.http.return_value = response(
            {
                'JSONStream': npm('JSONStream', 57_593_500),
                'jsonstream': npm('jsonstream', 66_148),
            }
        )
        for _ in range(2):
            digest = digest_for(('npm', 'JSONStream'), ('npm', 'jsonstream'))
            self.assertIn('JSONStream (npm) · 57,593,500 downloads', digest.highlights)
            self.assertNotIn('jsonstream', digest.highlights)
            self.assertIn('jsonstream (npm) · 66,148 downloads', digest.other)
            self.assertNotIn('JSONStream', digest.other)
        self.assertEqual(self.http.call_count, 1)
        self.assertTrue(self.http.call_args.args[0].full_url.endswith('/JSONStream,jsonstream'))

    def test_progressing_response_expires_while_other_provider_completes(self):
        now = 0.0

        class Trickle(Body):
            consumed = 0

            def read1(self, size):
                nonlocal now
                now += 0.75
                part = super().read1(min(3, size))
                self.consumed += len(part)
                return part

        payload = json.dumps(npm('trickle', 2_000_000)).encode()
        slow = Trickle(payload)
        self.http.side_effect = [slow, response(pypi('timely'))]
        with patch.object(downloads, 'monotonic', side_effect=lambda: now):
            digest = digest_for(('npm', 'trickle'), ('pip', 'timely'))
        self.assertTrue(slow.closed)
        self.assertGreater(slow.consumed, 0)
        self.assertLess(slow.consumed, len(payload))
        self.assertLess(now, 5)
        self.assertIn('trickle (npm) · downloads unavailable', digest.other)
        self.assertIn('timely (pip) · 435 downloads', digest.other)

    def test_pending_headers_do_not_block_other_provider_or_accumulate_workers(self):
        release = Event()
        stalled = []
        late = response(npm('pending', 2_000_000))

        def transport(request, timeout):
            if request.full_url.startswith('https://pypistats.org/'):
                return response(pypi('healthy'))
            if release.is_set():
                return response(npm('pending', 7))
            stalled.append(current_thread())
            if not release.wait(2):
                raise AssertionError('digest waited for headers instead of returning')
            return late

        self.http.side_effect = transport
        keys = (('npm', 'pending'), ('pip', 'healthy'))
        try:
            with patch.object(downloads, '_PROVIDER_SECONDS', 0.2):
                for _ in range(3):
                    digest = digest_for(*keys)
                    self.assertIn('pending (npm) · downloads unavailable', digest.other)
                    self.assertIn('healthy (pip) · 435 downloads', digest.other)
            self.assertEqual(len(stalled), 1)
            self.assertTrue(stalled[0].daemon)
            self.assertTrue(stalled[0].is_alive())
            self.assertEqual(self.http.call_count, 2)
        finally:
            release.set()
            for worker in stalled:
                worker.join(2)
        self.assertTrue(late.closed)
        recovered = digest_for(*keys)
        self.assertIn('pending (npm) · 7 downloads', recovered.other)
        self.assertNotIn('pending', recovered.highlights)
        self.assertEqual(self.http.call_count, 3)

    def test_redirect_is_closed_without_a_body_read_or_followup_request(self):
        class Redirect(Body):
            code = 302
            msg = 'Found'

            def info(self):
                return {'location': 'https://example.test/elsewhere'}

            def read(self, *args):
                raise AssertionError('redirect body must never be read')

            read1 = read

        redirect = Redirect(b'intermediate body')
        self.http.side_effect = [redirect, response(pypi('healthy'))]
        digest = digest_for(('npm', 'redirected'), ('pip', 'healthy'))
        self.assertTrue(redirect.closed)
        self.assertEqual(
            [call.args[0].full_url for call in self.http.call_args_list],
            [
                'https://api.npmjs.org/downloads/point/last-month/redirected',
                'https://pypistats.org/api/packages/healthy/overall?mirrors=false',
            ],
        )
        self.assertIn('redirected (npm) · downloads unavailable', digest.other)
        self.assertIn('healthy (pip) · 435 downloads', digest.other)

    def test_scoped_identity_and_bulk_limit(self):
        keys = {('npm', f'pkg-{i}') for i in range(129)} | {('npm', '@org/pkg')}
        batches = []

        def serve(request, timeout):
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 2)
            path = request.full_url.removeprefix(
                'https://api.npmjs.org/downloads/point/last-month/'
            )
            names = [unquote(n) for n in path.split(',')]
            if '@org/pkg' in names:
                self.assertEqual(path, '%40org%2Fpkg')
            batches.append(len(names))
            return response(npm(names[0]) if len(names) == 1 else {n: npm(n) for n in names})

        self.http.side_effect = serve
        self.assertEqual(downloads.monthly_downloads(keys), dict.fromkeys(keys, 10))
        self.assertEqual(sorted(batches), [1, 1, 128])

    def test_invalid_identifiers_do_not_leave_process(self):
        keys = {
            ('npm', '../pkg'),
            ('npm', '@org/../pkg'),
            ('npm', '@org/pkg?token'),
            ('npm', 'a,b'),
            ('npm', 'node_modules'),
            ('npm', '@user/pkg@1'),
            ('pip', '__all__'),
            ('pip', 'a%2fb'),
            ('pip', 'ä'),
            ('pip', 'url\n'),
            ('pip', 'requests[extra]'),
            ('maven', 'requests'),
            ('cargo', 'requests'),
        }
        self.assertEqual(downloads.monthly_downloads(keys), {})
        self.http.assert_not_called()

    def test_bulk_rows_are_independent_and_bound_to_requested_period(self):
        data = {
            'wrong': npm('different', 1000001),
            'negative': npm('negative', -1),
            'boolean': npm('boolean', True),
            'fraction': npm('fraction', 1.5),
            'string': npm('string', '1000001'),
            'zero': npm('zero', 0),
            'old': dict(npm('old'), end='2020-02-01'),
            'long': dict(npm('long'), start='2020-01-01'),
            'error': None,
            'unrequested': npm('unrequested', 42),
        }
        keys = {('npm', n) for n in data if n != 'unrequested'} | {('npm', 'missing')}
        self.http.return_value = response(data)
        self.assertEqual(downloads.monthly_downloads(keys), {('npm', 'zero'): 0})

    def test_pypi_uses_complete_nonmirror_days_and_reuses_daily_cache(self):
        data = pypi('some-pkg')
        data['data'] += [
            {'date': DAYS[-1], 'category': 'with_mirrors', 'downloads': 900},
            {'date': '2026-01-01', 'category': 'without_mirrors', 'downloads': 900},
        ]
        self.http.return_value = response(data)
        keys = {('pip', 'Some.Pkg'), ('pip', 'some__PKG')}
        result = dict.fromkeys(keys, sum(range(30)))
        self.assertEqual(downloads.monthly_downloads(keys), result)
        self.assertEqual(downloads.monthly_downloads(keys), result)
        self.assertEqual(self.http.call_count, 1)
        self.assertEqual(
            self.http.call_args.args[0].full_url,
            'https://pypistats.org/api/packages/some-pkg/overall?mirrors=false',
        )
        self.clock.return_value += timedelta(days=1)
        self.http.side_effect = TimeoutError()
        self.assertEqual(downloads.monthly_downloads(keys), {})
        self.assertEqual(self.http.call_count, 2)

    def test_pypi_rejects_incomplete_ambiguous_or_malformed_series(self):
        valid = pypi('widget')
        rows = valid['data']
        for invalid in (
            [valid],
            dict(valid, package=None),
            dict(valid, package='other'),
            dict(valid, type='recent_downloads'),
            dict(valid, data=rows[:-1]),
            dict(valid, data=rows + rows[:1]),
            dict(valid, data=[dict(rows[0], downloads=-1), *rows[1:]]),
            dict(valid, data=[dict(rows[0], downloads=True), *rows[1:]]),
            dict(valid, data=[dict(rows[0], category='with_mirrors'), *rows[1:]]),
        ):
            with self.subTest(invalid=invalid):
                self.http.return_value = response(invalid)
                self.assertEqual(downloads.monthly_downloads({('pip', 'widget')}), {})

    def test_rate_limit_persists_without_suppressing_other_provider(self):
        self.http.side_effect = [
            HTTPError('https://api.npmjs.org', 429, '', {'Retry-After': '600'}, None),
            response(pypi('same')),
        ]
        keys = {('npm', '@a/same'), ('npm', '@b/same'), ('pip', 'same')}
        expected = {('pip', 'same'): sum(range(30))}
        self.assertEqual(downloads.monthly_downloads(keys), expected)
        self.assertEqual(downloads.monthly_downloads(keys), expected)
        self.assertEqual(self.http.call_count, 2)

    def test_outage_short_circuits_and_does_not_cache_a_zero(self):
        keys = {('pip', 'a'), ('pip', 'b')}
        self.http.side_effect = [
            TimeoutError(),
            Body(b'not json'),
            response(pypi('a')),
            HTTPError('', 404, '', {}, None),
        ]
        self.assertEqual(downloads.monthly_downloads(keys), {})
        self.assertEqual(downloads.monthly_downloads(keys), {})
        self.assertEqual(downloads.monthly_downloads(keys), {('pip', 'a'): sum(range(30))})

    def test_budget_does_not_turn_unmeasured_packages_into_zeroes(self):
        keys = {('pip', f'pkg-{i:02}') for i in range(20)}
        self.http.side_effect = lambda req, timeout: response(pypi(req.full_url.split('/')[-2]))
        with patch.object(downloads, '_REQUESTS_PER_PROVIDER', 2):
            self.assertEqual(
                downloads.monthly_downloads(keys),
                {
                    ('pip', 'pkg-00'): sum(range(30)),
                    ('pip', 'pkg-01'): sum(range(30)),
                },
            )
        self.assertEqual(self.http.call_count, 2)

    def test_oversized_valid_response_is_not_cached(self):
        key = ('npm', 'boundary')
        payload = json.dumps(npm('boundary', 7)).encode()
        oversized = Body(payload + b' ')
        self.http.side_effect = [oversized, Body(payload)]
        with patch.object(downloads, '_MAX_BYTES', len(payload)):
            self.assertEqual(downloads.monthly_downloads({key}), {})
            self.assertTrue(oversized.closed)
            self.assertEqual(downloads.monthly_downloads({key}), {key: 7})

    def test_unusable_cache_preserves_live_counts_without_reusing_them(self):
        root = Path(os.environ['XDG_CACHE_HOME']) / 'not-a-directory'
        root.touch()
        key = ('npm', 'current')
        self.http.side_effect = [response(npm('current', 7)), response(npm('current', 11))]
        with patch.dict(os.environ, {'XDG_CACHE_HOME': str(root)}):
            self.assertEqual(downloads.monthly_downloads({key}), {key: 7})
            self.assertEqual(downloads.monthly_downloads({key}), {key: 11})

    def test_rate_limit_expires_on_http_date_or_default_cooldown(self):
        for start, headers, until in (
            (60, {'Retry-After': 'Thu, 01 Jan 1970 00:02:00 GMT'}, 120),
            (200, {'Retry-After': 'not a date'}, 3800),
            (4000, {}, 7600),
        ):
            name = f'limited-{start}'
            key = ('npm', name)
            self.http.side_effect = [HTTPError('', 429, '', headers, None), response(npm(name))]
            with self.subTest(headers=headers), patch.object(downloads, 'time') as now:
                now.return_value = start
                self.assertEqual(downloads.monthly_downloads({key}), {})
                now.return_value = until - 1
                self.assertEqual(downloads.monthly_downloads({key}), {})
                now.return_value = until
                self.assertEqual(downloads.monthly_downloads({key}), {key: 10})
