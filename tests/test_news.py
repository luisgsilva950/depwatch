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

        summary, complete = news.digest(day, zone, feed)
        self.assertFalse(complete)
        self.assertIn('Partial or unavailable: reviewed', summary)
        self.assertEqual(summary.count('GHSA-example'), 1)
        self.assertNotIn('tomorrow', summary)
        self.assertNotIn('old', summary)
        self.assertIn('Unknown', summary)
        self.assertIn('🚨  Malicious packages (1)', summary)
        self.assertIn('8 Mar 2026, 00:00 EST', summary)
        with (
            patch.object(news, 'digest', return_value=(summary, complete)),
            redirect_stdout(io.StringIO()) as out,
        ):
            self.assertEqual(main(['news']), 2)
        self.assertEqual(out.getvalue().rstrip(), summary)

    def test_empty_day(self):
        summary, complete = news.digest(fetch=lambda *args: [])
        self.assertTrue(complete)
        self.assertIn('Coverage complete', summary)
        self.assertIn('None published', summary)
