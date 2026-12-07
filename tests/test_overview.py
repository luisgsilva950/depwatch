"""Exercise the actual AppKit window and optionally export its demo states."""

import os
import sys
import time
import unittest
from importlib import import_module
from pathlib import Path
from threading import Event
from unittest.mock import Mock, patch


def wait_until(ready):
    cocoa = import_module('Foundation')
    until = time.monotonic() + 10
    while not ready() and time.monotonic() < until:
        cocoa.NSRunLoop.currentRunLoop().runUntilDate_(
            cocoa.NSDate.dateWithTimeIntervalSinceNow_(0.02)
        )
    if not ready():
        raise AssertionError('Timed out waiting for the AppKit update')


@unittest.skipUnless(sys.platform == 'darwin', 'requires AppKit')
class OverviewWindow(unittest.TestCase):
    def test_menu_actions_and_rendered_states(self):
        ui = import_module('depwatcher.menubar')
        app = ui.A.NSApplication.sharedApplication()
        app.setActivationPolicy_(ui.A.NSApplicationActivationPolicyAccessory)
        app.finishLaunching()
        schedule = Mock()
        store = Mock()
        store.pending.return_value = []
        history = [
            {'code': code, 'malware': count, 'finished_at': f'2026-12-06T{hour:02}:00:00+00:00'}
            for hour, (code, count) in enumerate([(0, 0), (1, 3), (2, 1), (None, None), (0, 0)], 8)
        ]
        state = dict(
            config=None,
            history=[],
            last=None,
            enabled=False,
            loaded=False,
            report_path='/demo/report.json',
        )
        schedule.status.side_effect = lambda: dict(state)
        controller = ui.StatusMenu.alloc().init()
        controller.install(schedule, store)

        def capture(name):
            directory = os.environ.get('DEPWATCH_OVERVIEW_IMAGES')
            if directory:
                view = controller.overview.window.contentView().superview()
                controller.overview.window.display()
                rect = view.bounds()
                bitmap = view.bitmapImageRepForCachingDisplayInRect_(rect)
                view.cacheDisplayInRect_toBitmapImageRep_(rect, bitmap)
                png = bitmap.representationUsingType_properties_(ui.A.NSBitmapImageFileTypePNG, {})
                self.assertTrue(png.writeToFile_atomically_(str(Path(directory) / name), True))

        try:
            wait_until(lambda: controller.working is None)
            controller.showOverview_(None)
            wait_until(lambda: controller.working is None)
            window = controller.overview.window
            self.assertTrue(window.isVisible())
            self.assertIn('Choose a project', controller.overview.text.string())
            capture('overview-empty.png')
            window.close()
            state.update(
                config={'path': '/Demo/sample-project', 'interval': 3600},
                history=history,
                last=history[-1],
                enabled=True,
                loaded=True,
            )
            store.pending.return_value = [
                dict(path='/Demo/sample-project', malware=3, complete=True)
            ]
            controller.showOverview_(None)
            wait_until(lambda: controller.working is None)
            self.assertIs(window, controller.overview.window)
            self.assertIn('agent loaded', controller.overview.text.string())
            self.assertIn('Failed · no result', controller.overview.text.string())
            self.assertIn('Incomplete · at least 1 malware', controller.overview.text.string())
            capture('overview-history.png')
            schedule.run.assert_not_called()
            store.acknowledge.assert_not_called()

            def sample(complete, count, heading):
                result = Mock(complete=complete, other_count=count)
                result.render.side_effect = lambda *, show_all: (
                    heading + ('\nLower-priority advisory' if show_all else '')
                )
                return result

            full = sample(True, 2, 'Highlighted advisory')
            partial = sample(False, 1, 'Coverage partial')
            failed = sample(False, 0, 'Feed unavailable')
            started, release = Event(), Event()
            results = iter((full, partial, failed))

            def get_digest(day):
                result = next(results)
                if result is partial:
                    started.set()
                    if not release.wait(5):
                        raise TimeoutError('News refresh not released')
                return result

            with patch.object(ui.news, 'digest', side_effect=get_digest) as fetch:
                controller.showNews_(None)
                reader = controller.news_window
                wait_until(reader.refresh.isEnabled)
                self.assertFalse(reader.other.isHidden())
                self.assertTrue(reader.other.isEnabled())
                self.assertEqual(reader.other.title(), 'Show 2 other advisories')
                self.assertEqual(reader.text.string(), 'Highlighted advisory')
                reader.other.performClick_(None)
                self.assertIn('Lower-priority advisory', reader.text.string())
                reader.other.performClick_(None)
                self.assertEqual(reader.text.string(), 'Highlighted advisory')
                fetch.assert_called_once()

                reader.other.performClick_(None)
                last_good = ui.local_timestamp(controller.last_news_refresh)
                try:
                    reader.refresh.performClick_(None)
                    wait_until(started.is_set)
                    self.assertFalse(reader.other.isEnabled())
                    controller.refreshNews_(None)
                    self.assertEqual(reader.text.string(), 'Loading today’s advisories…')
                finally:
                    release.set()
                wait_until(reader.refresh.isEnabled)
                self.assertEqual(reader.other.title(), 'Show 1 other advisory')
                stamp = f'Last successful refresh: {last_good}'
                self.assertIn('Coverage partial\nLower-priority advisory', reader.text.string())
                self.assertIn(stamp, reader.text.string())
                reader.other.performClick_(None)
                self.assertNotIn('Lower-priority advisory', reader.text.string())
                self.assertIn(stamp, reader.text.string())
                self.assertEqual(fetch.call_count, 2)

                reader.other.performClick_(None)
                reader.window.close()
                controller.showNews_(None)
                wait_until(reader.refresh.isEnabled)
                self.assertTrue(reader.window.isVisible())
                self.assertTrue(reader.other.isHidden())
                self.assertFalse(reader.other.isEnabled())
                self.assertIn('Feed unavailable', reader.text.string())
                self.assertNotIn('Lower-priority advisory', reader.text.string())
                self.assertIn(stamp, reader.text.string())
                self.assertEqual(fetch.call_count, 3)
                reader.window.close()
        finally:
            controller.close()

    @unittest.skipUnless(os.environ.get('DEPWATCH_TEST_MENUBAR') == '1', 'native menu opt-in')
    def test_unreadable_schedule_replaces_stale_overview_until_refresh_recovers(self):
        ui = import_module('depwatcher.menubar')
        app = ui.A.NSApplication.sharedApplication()
        app.setActivationPolicy_(ui.A.NSApplicationActivationPolicyAccessory)
        app.finishLaunching()
        state = dict(
            config={'path': '/Demo/sample-project', 'interval': 60},
            enabled=True,
            loaded=True,
            history=[],
            report_path='/Demo/report.json',
        )
        schedule, store = Mock(), Mock()
        schedule.status.side_effect = lambda: dict(state)
        store.pending.return_value = []
        controller = ui.StatusMenu.alloc().init()
        controller.install(schedule, store)
        self.addCleanup(controller.close)
        controller.showOverview_(None)
        overview = controller.overview
        self.addCleanup(overview.window.close)
        wait_until(lambda: controller.working is None)
        self.assertIn('Enabled · every 1 min', overview.text.string())

        schedule.status.side_effect = OSError('schedule unreadable')
        overview.refresh.performClick_(None)
        wait_until(lambda: controller.working is None)
        error = 'Cannot read schedule: schedule unreadable'
        self.assertEqual(overview.verdict.stringValue(), error)
        self.assertEqual(overview.text.string(), error)
        self.assertEqual(overview.target.stringValue(), 'Scan overview')
        self.assertFalse(controller.run_now.isEnabled())

        schedule.status.side_effect = lambda: dict(state)
        overview.refresh.performClick_(None)
        wait_until(lambda: controller.working is None)
        self.assertEqual(overview.target.stringValue(), 'sample-project')
        self.assertIn('Enabled · every 1 min', overview.text.string())
        self.assertTrue(controller.run_now.isEnabled())
