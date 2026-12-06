"""Opt-in AppKit smoke: briefly displays the real menu in a logged-in macOS session."""

import os
import sys
import tempfile
import time
import unittest
from importlib import import_module
from pathlib import Path


@unittest.skipUnless(
    sys.platform == 'darwin' and os.environ.get('DEPWATCH_TEST_MENUBAR') == '1',
    'requires a logged-in macOS test session',
)
class MenuIntegration(unittest.TestCase):
    def test_visible_history_ranges_and_unread_badge(self):
        ui = import_module('depwatcher.menubar')
        cocoa = import_module('Foundation')
        app = ui.A.NSApplication.sharedApplication()
        app.setActivationPolicy_(ui.A.NSApplicationActivationPolicyAccessory)
        app.finishLaunching()
        outcomes = [(None, None), (1, 3), (2, 0), (2, 2), (0, 0)]
        history = [
            dict(finished_at=f'2026-01-01T00:{minute:02}:00+00:00', code=code, malware=count)
            for minute, (code, count) in enumerate(outcomes * 10)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'sample'
            store = ui.AlertStore(root / 'alerts')

            class ScheduleFixture:
                reads = 0
                path = target

                def status(self):
                    self.reads += 1
                    return dict(
                        config={'path': str(self.path), 'interval': 60},
                        report_path=str(root / 'report.json'),
                        last=history[-1],
                        history=history if self.path == target else [],
                    )

            schedule = ScheduleFixture()
            controller = ui.StatusMenu.alloc().init()
            controller.install(schedule, alerts=store)
            try:
                loop = cocoa.NSRunLoop.currentRunLoop()

                def wait_for_status():
                    deadline = time.monotonic() + 2
                    while controller.working and time.monotonic() < deadline:
                        loop.runUntilDate_(cocoa.NSDate.dateWithTimeIntervalSinceNow_(0.05))
                    self.assertIsNone(controller.working)
                    self.assertIsNotNone(controller.snapshot)

                wait_for_status()
                self.assertFalse(store.path.exists())
                reads = schedule.reads
                store.record(root / 'other', 1, True)
                store.record(target, 2, False)
                controller.notice_timer.fire()
                button = controller.item.button()
                self.assertEqual(button.title(), '3+')
                self.assertIn('3+', button.accessibilityLabel())
                self.assertEqual(schedule.reads, reads)
                self.assertIn('no known malware', controller.verdict_label.stringValue())

                # Show the actual NSMenu, inspect the chart while AppKit is tracking,
                # and dispatch native range menu actions rather than calling handlers.
                def inspect_range(limit, next_limit):
                    checked = []

                    def during_tracking(timer):
                        try:
                            window = controller.chart.window()
                            self.assertIsNotNone(window, 'Chart is not attached to a menu window')
                            self.assertTrue(window.isVisible(), 'Menu window is not displayed')
                            self.assertFalse(controller.chart.isHiddenOrHasHiddenAncestor())
                            self.assertGreater(controller.chart.visibleRect().size.height, 0)
                            controller.chart.displayIfNeeded()
                            items = controller.details_menu.itemArray()
                            self.assertEqual(len(items), limit)
                            self.assertEqual(
                                [i.title().split(' · ')[0] for i in items],
                                [ui.local_timestamp(r['finished_at']) for r in history[-limit:]],
                            )
                            titles = [i.title() for i in items[-5:]]
                            self.assertIn('Failed · no result', titles[0])
                            self.assertIn('Complete · 3 malware', titles[1])
                            self.assertIn('Incomplete · at least 0 malware', titles[2])
                            self.assertIn('Incomplete · at least 2 malware', titles[3])
                            self.assertIn('Complete · 0 malware', titles[4])
                            self.assertEqual(
                                controller.notice_row.title(), 'Review pending alerts… (3+)'
                            )
                            self.assertIs(controller.details.menu(), controller.history_menu)
                            self.assertIn(str(root / 'other'), controller.notice_row.toolTip())
                            self.assertTrue(store.pending())
                            ranges = controller.range_menu
                            self.assertEqual(ranges.itemWithTag_(limit).state(), 1)
                            ranges.performActionForItemAtIndex_(
                                ranges.indexOfItemWithTag_(next_limit)
                            )
                            checked.append(True)
                        except Exception as exc:
                            checked.append(exc)
                        finally:
                            controller.menu.cancelTrackingWithoutAnimation()
                            # Wake a tracking loop blocked waiting for its next event.
                            escape = ui.A.NSEvent.keyEventWithType_location_modifierFlags_timestamp_windowNumber_context_characters_charactersIgnoringModifiers_isARepeat_keyCode_(
                                ui.A.NSEventTypeKeyDown,
                                (0, 0),
                                0,
                                0,
                                0,
                                None,
                                '\x1b',
                                '\x1b',
                                False,
                                53,
                            )
                            app.postEvent_atStart_(escape, True)

                    timer = cocoa.NSTimer.timerWithTimeInterval_repeats_block_(
                        0.25, False, during_tracking
                    )
                    loop.addTimer_forMode_(timer, cocoa.NSRunLoopCommonModes)
                    loop.addTimer_forMode_(timer, ui.A.NSEventTrackingRunLoopMode)
                    controller.menu.popUpMenuPositioningItem_atLocation_inView_(
                        None, (0, 0), button
                    )
                    self.assertTrue(checked, 'Timed inspection did not run in visible menu')
                    if checked[0] is not True:
                        raise checked[0]

                for current, following in [(10, 25), (25, 50), (50, 10)]:
                    inspect_range(current, following)
                self.assertEqual(controller.history_limit, 10)
                index = controller.menu.indexOfItem_(controller.notice_row)

                def review(choice):
                    clicked = []

                    def dismiss(timer):
                        views = [app.modalWindow().contentView()]
                        while views:
                            view = views.pop()
                            if isinstance(view, ui.A.NSButton) and view.title() == choice:
                                clicked.append(True)
                                view.performClick_(None)
                                return
                            views.extend(view.subviews())
                        app.abortModal()

                    timer = cocoa.NSTimer.timerWithTimeInterval_repeats_block_(0.2, False, dismiss)
                    loop.addTimer_forMode_(timer, ui.A.NSModalPanelRunLoopMode)
                    controller.menu.performActionForItemAtIndex_(index)
                    self.assertTrue(clicked)

                review('Close')
                self.assertEqual(len(store.pending()), 2)
                # A newer notice for the same target arrived before the click.
                prior = controller.displayed_notices[0]['id']
                store.record(target, 4, True)
                controller.notice_timer.fire()
                self.assertEqual(controller.displayed_notices[0]['id'], prior)
                review('Mark reviewed')
                self.assertEqual(store.pending()[0]['malware'], 4)
                self.assertIn('4', button.title())
                review('Mark reviewed')
                self.assertEqual(store.pending(), [])
                self.assertEqual(button.title(), '')
                self.assertTrue(button.image().isTemplate())
                self.assertEqual(button.accessibilityLabel(), 'DepWatcher')
                self.assertIn('no known malware', controller.verdict_label.stringValue())
                # The global last scan survives a target switch; the chart must not.
                schedule.path = root / 'unscanned'
                controller.start()
                wait_for_status()
                self.assertIn('Latest across targets', controller.verdict_label.stringValue())
                self.assertFalse(controller.details.isEnabled())
                self.assertEqual(controller.details_menu.numberOfItems(), 0)
                self.assertIn('0 recorded', controller.chart.accessibilityLabel())
                # First use offers configuration, not a disabled scan or an empty chart.
                controller.snapshot = {**controller.snapshot, 'config': None, 'last': None}
                controller.render()
                self.assertEqual(controller.run_now.title(), 'Choose a project…')
                self.assertTrue(controller.run_now.isEnabled())
                self.assertEqual(controller.run_now.action(), 'editSettings:')
                self.assertTrue(controller.chart_row.isHidden())
                self.assertTrue(controller.notice_row.isHidden())
            finally:
                controller.close()
