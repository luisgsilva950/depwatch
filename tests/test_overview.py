"""Exercise the actual AppKit window and optionally export its demo states."""

import os
import sys
import time
import unittest
from importlib import import_module
from pathlib import Path
from unittest.mock import Mock, patch


@unittest.skipUnless(sys.platform == 'darwin', 'requires AppKit')
class OverviewWindow(unittest.TestCase):
    def test_menu_actions_and_rendered_states(self):
        ui = import_module('depwatcher.menubar')
        cocoa = import_module('Foundation')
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

        def wait_until(ready):
            until = time.monotonic() + 10
            while not ready() and time.monotonic() < until:
                cocoa.NSRunLoop.currentRunLoop().runUntilDate_(
                    cocoa.NSDate.dateWithTimeIntervalSinceNow_(0.02)
                )
            self.assertTrue(ready())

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
            with patch.object(
                ui.news, 'digest', return_value=('Demo advisory · coverage partial', False)
            ):
                controller.showNews_(None)
                wait_until(lambda: controller.news_window.refresh.isEnabled())
                self.assertEqual(
                    controller.news_window.text.string(), 'Demo advisory · coverage partial'
                )
        finally:
            controller.close()
