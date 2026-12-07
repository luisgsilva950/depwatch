import io
import unittest
from contextlib import redirect_stdout
from datetime import date, timedelta
from unittest.mock import patch
from zoneinfo import ZoneInfo

from depwatcher import news
from depwatcher.cli import main


class DailyNews(unittest.TestCase):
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
                    ('react', 'pip', 'wrong-ecosystem', []),
                    ('react-dom', 'npm', 'prefix', []),
                    ('@other/core', 'npm', 'wrong-scope', []),
                    ('Rails', 'rubygems', 'wrong-case', []),
                    ('Scikit_.Learn', 'pip', 'normalized', []),
                    ('@angular/core', 'npm', 'scoped', []),
                    ('rails', 'rubygems', 'gem', []),
                    ('unknown', 'npm', 'latest', ['alias-a']),
                    ('Django', 'pip', 'earlier', ['alias-b']),
                ]
                if kind == 'reviewed'
                else [('unknown', 'npm', 'bridge', ['alias-a', 'alias-b'])]
            )
            for offset, (name, eco, ident, aliases) in enumerate(cases):
                yield dict(
                    published_at=(start + timedelta(minutes=30 - offset)).isoformat(),
                    ghsa_id=ident,
                    identifiers=[{'value': alias} for alias in aliases],
                    vulnerabilities=[{'package': {'ecosystem': eco, 'name': name}}],
                    summary='react security news',
                    html_url='https://example.invalid',
                )

        result = news.digest(fetch=feed)
        self.assertEqual(result.other_count, 4)
        highlights = result.render()
        self.assertIn('Highlights (4)', highlights)
        self.assertIn('Malicious packages (1)', highlights)
        self.assertIn('Django (pip)', highlights)
        all_news = result.render(show_all=True)
        self.assertEqual(all_news.count('🔗  earlier ·'), 1)
        self.assertNotIn('🔗  bridge ·', all_news)
        self.assertNotIn('🔗  latest ·', all_news)
        self.assertNotIn('depwatcher news --all', highlights)
        for ident in ('normalized', 'scoped', 'gem', 'earlier'):
            self.assertIn(f'🔗  {ident} ·', highlights)
        for ident in ('wrong-ecosystem', 'prefix', 'wrong-scope', 'wrong-case'):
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
