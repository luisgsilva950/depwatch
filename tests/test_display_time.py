import os
import time
import unittest
from unittest.mock import patch

from depwatcher.display_time import local_timestamp


class DisplayTime(unittest.TestCase):
    @unittest.skipUnless(hasattr(time, 'tzset'), 'requires process timezone changes')
    def test_machine_zone_at_event_time(self):
        try:
            with patch.dict(os.environ, TZ='America/New_York'):
                time.tzset()
                self.assertEqual(local_timestamp('2026-01-01T01:30:00Z'), '31 Dec 2025, 20:30 EST')
                self.assertEqual(
                    local_timestamp('2026-07-01T08:30:00+02:00'), '1 Jul 2026, 02:30 EDT'
                )
                self.assertEqual(local_timestamp('2026-11-01T05:30:00Z'), '1 Nov 2026, 01:30 EDT')
                self.assertEqual(local_timestamp('2026-11-01T06:30:00Z'), '1 Nov 2026, 01:30 EST')
        finally:
            time.tzset()

    def test_unknown_time_is_explicit(self):
        self.assertEqual(local_timestamp('invalid'), 'Time unavailable')
        self.assertEqual(local_timestamp('2026-01-01T00:00:00'), 'Time unavailable')
