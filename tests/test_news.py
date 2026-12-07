import io
import json
import unittest
from contextlib import redirect_stdout
from datetime import date, timedelta, timezone
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from zoneinfo import ZoneInfo

from depwatcher import news
from depwatcher.cli import main


class DailyNews(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(news, 'monthly_downloads', return_value={})
        self.downloads = patcher.start()
        self.addCleanup(patcher.stop)

    def test_local_day_dedup_and_partial_results(self):
        zone = ZoneInfo('America/New_York')
        day = date(2026, 3, 8)
        start, end = news.day_bounds(day, zone)
        self.assertEqual(end - start, timedelta(hours=23))
        self.assertEqual(
            news.day_bounds(date(2026, 11, 1), zone)[1]
            - news.day_bounds(date(2026, 11, 1), zone)[0],
            timedelta(hours=25),
        )
        row = dict(
            ghsa_id='GHSA-example',
            published_at=start.isoformat(),
            identifiers=[{'value': 'CVE-example'}],
            vulnerabilities=[],
            severity=None,
            summary='Demo advisory',
            html_url='https://example.invalid/advisory',
        )

        def feed(kind, start, end):
            if kind == 'malware':
                yield row
                yield row
            else:
                yield {
                    **row,
                    'ghsa_id': 'old',
                    'published_at': (start - timedelta(seconds=1)).isoformat(),
                }
                yield {**row, 'ghsa_id': 'tomorrow', 'published_at': end.isoformat()}
                raise OSError('offline')

        result = news.digest(day, zone, feed)
        summary = result.render(show_all=True)
        self.assertFalse(result.complete)
        self.assertIn('Partial or unavailable: reviewed', summary)
        self.assertEqual(summary.count('GHSA-example'), 1)
        self.assertNotIn('tomorrow', summary)
        self.assertNotIn('old', summary)
        self.assertIn('Unknown', summary)
        self.assertIn('🚨  Malicious packages (1)', summary)
        self.assertIn('8 Mar 2026, 00:00 EST', summary)
        with (
            patch.object(news, 'digest', return_value=result) as fetch,
            redirect_stdout(io.StringIO()) as out,
        ):
            self.assertEqual(main(['news', '--all']), 2)
        fetch.assert_called_once_with()
        self.assertEqual(out.getvalue().rstrip(), summary)

    def test_empty_day(self):
        result = news.digest(fetch=lambda *args: [])
        self.assertTrue(result.complete)
        self.assertIn('Coverage complete', result.render())
        self.assertIn('None published', result.render())

    def test_package_identity_and_alias_highlights(self):
        def feed(kind, start, end):
            cases = (
                [
                    ('react', 'npm', 'below-cutoff', []),
                    ('equal', 'npm', 'at-cutoff', []),
                    ('obscure', 'pip', 'wrong-ecosystem', []),
                    ('unknown', 'npm', 'latest', ['alias-a']),
                    ('obscure', 'npm', 'earlier', ['alias-b']),
                    ('unsupported', 'other', 'unsupported-id', []),
                    (['malformed'], 'npm', 'malformed-id', []),
                ]
                if kind == 'reviewed'
                else [('unknown', 'npm', 'bridge', ['alias-a', 'alias-b'])]
            )
            for offset, (name, eco, ident, aliases) in enumerate(cases):
                packages = [{'package': {'ecosystem': eco, 'name': name}}]
                if ident in ('earlier', 'at-cutoff'):
                    packages.append({'package': {'ecosystem': 'npm', 'name': 'minor'}})
                yield dict(
                    published_at=(start + timedelta(minutes=30 - offset)).isoformat(),
                    ghsa_id=ident,
                    identifiers=[{'value': alias} for alias in aliases],
                    vulnerabilities=packages,
                    summary='react security news',
                    html_url='https://example.invalid',
                )
            if kind == 'reviewed':
                yield dict(
                    published_at=end.isoformat(),
                    ghsa_id='tomorrow',
                    identifiers=[],
                    vulnerabilities=[{'package': {'ecosystem': 'npm', 'name': 'future'}}],
                )

        self.downloads.return_value = {
            ('npm', 'obscure'): 1_000_001,
            ('npm', 'equal'): 1_000_000,
            ('npm', 'react'): 999_999,
            ('npm', 'minor'): 99,
        }

        result = news.digest(fetch=feed)
        self.downloads.assert_called_once_with(
            {
                ('npm', 'obscure'),
                ('pip', 'obscure'),
                ('npm', 'minor'),
                ('npm', 'react'),
                ('other', 'unsupported'),
                ('npm', 'unknown'),
                ('npm', 'equal'),
            }
        )
        self.assertTrue(result.complete)
        self.assertEqual(result.other_count, 5)
        highlights = result.render()
        self.assertIn('Highlights (1)', highlights)
        self.assertIn('Malicious packages (1)', highlights)
        self.assertIn('obscure (npm) · 1,000,001 downloads in 30 days', highlights)
        self.assertIn('more than 1,000,000', highlights)
        all_news = result.render(show_all=True)
        self.assertEqual(all_news.count('🔗  earlier ·'), 1)
        self.assertNotIn('🔗  bridge ·', all_news)
        self.assertNotIn('🔗  latest ·', all_news)
        self.assertNotIn('depwatcher news --all', highlights)
        self.assertIn('react (npm) · 999,999 downloads in 30 days', result.other)
        self.assertIn('equal (npm) · 1,000,000 downloads in 30 days', result.other)
        self.assertIn('unsupported (other) · downloads unavailable', result.other)
        self.assertIn('obscure (pip) · downloads unavailable', result.other)
        for ident in (
            'below-cutoff',
            'at-cutoff',
            'wrong-ecosystem',
            'unsupported-id',
            'malformed-id',
        ):
            self.assertNotIn(f'🔗  {ident} ·', highlights)
            self.assertIn(f'🔗  {ident} ·', result.render(show_all=True))

    def test_no_highlights_with_other_and_cli_modes(self):
        def feed(kind, start, end):
            if kind == 'reviewed':
                yield dict(
                    published_at=start.isoformat(),
                    ghsa_id='other-id',
                    identifiers=[],
                    summary='Django',
                    html_url='https://example.invalid',
                )

        result = news.digest(fetch=feed)
        for args in (['news'], ['news', '--all']):
            with (
                patch.object(news, 'digest', return_value=result) as fetch,
                redirect_stdout(io.StringIO()) as out,
            ):
                self.assertEqual(main(args), 0)
            fetch.assert_called_once_with()
            text = out.getvalue()
            self.assertIn('Highlights (0)', text)
            self.assertIn('Other advisories (1)', text)
            self.assertNotIn('None published', text)
            self.assertEqual('other-id' in text, '--all' in args)
            self.assertEqual('depwatcher news --all' in text, '--all' not in args)

    def test_pagination_keeps_retrieved_advisories_when_one_source_fails(self):
        def page(ident=None, next_url=None):
            rows = [
                {
                    'ghsa_id': ident,
                    'summary': 'Advisory',
                    'html_url': 'https://example.invalid/advisory',
                    'published_at': '2026-03-08T13:00:00Z',
                    'identifiers': [],
                }
            ]
            body = io.BytesIO(json.dumps(rows if ident else {'error': 'unavailable'}).encode())
            body.headers = {'Link': f'<{next_url}>; rel="next"'} if next_url else {}
            return body

        second = news.API + '?page=2'
        for case in ('complete', 'malformed', 'foreign', 'repeated'):

            def serve(request, timeout, case=case):
                url = request.full_url
                if url == second:
                    return page('second' if case == 'complete' else None)
                query = parse_qs(urlsplit(url).query)
                if query.get('type') == ['malware']:
                    return page('malware')
                self.assertEqual(query.get('type'), ['reviewed'])
                self.assertEqual(open_page.call_count, 1, 'must not follow a repeated URL')
                links = {'foreign': 'https://other.invalid/advisories', 'repeated': url}
                return page('first', links.get(case, second))

            with (
                self.subTest(case=case),
                patch.object(news, 'urlopen', side_effect=serve) as open_page,
            ):
                result = news.digest(date(2026, 3, 8), timezone.utc)
                self.assertIn('🔗  first ·', result.other)
                self.assertIn('🔗  malware ·', result.other)
                self.assertEqual(result.complete, case == 'complete')
                self.assertEqual('🔗  second ·' in result.other, case == 'complete')
                if not result.complete:
                    self.assertIn('Partial or unavailable: reviewed', result.header)
