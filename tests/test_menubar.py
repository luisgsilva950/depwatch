"""Opt-in AppKit smoke: briefly displays the real menu in a logged-in macOS session."""

import os
import sys
import tempfile
import time
import unittest
from importlib import import_module
from pathlib import Path
from threading import Event, current_thread
from unittest.mock import Mock, patch


@unittest.skipUnless(
    sys.platform == 'darwin' and os.environ.get('DEPWATCH_TEST_MENUBAR') == '1',
    'requires a logged-in macOS test session',
)
class MenuIntegration(unittest.TestCase):
    def wait_for_status(self, controller):
        cocoa = import_module('Foundation')
        loop = cocoa.NSRunLoop.currentRunLoop()
        deadline = time.monotonic() + 2
        while controller.working and time.monotonic() < deadline:
            loop.runUntilDate_(cocoa.NSDate.dateWithTimeIntervalSinceNow_(0.05))
        self.assertIsNone(controller.working)
        self.assertIsNotNone(controller.snapshot)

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

                self.wait_for_status(controller)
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

                # unittest has no NSApplication.run() to dispatch pending activation
                # and window events. Dispatch them before entering menu tracking.
                app.activateIgnoringOtherApps_(True)
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    event = app.nextEventMatchingMask_untilDate_inMode_dequeue_(
                        ui.A.NSEventMaskAny,
                        cocoa.NSDate.dateWithTimeIntervalSinceNow_(0.02),
                        cocoa.NSDefaultRunLoopMode,
                        True,
                    )
                    if event is not None:
                        app.sendEvent_(event)
                    elif app.isActive():
                        break
                else:
                    self.fail('AppKit did not finish activating before menu tracking')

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
                            # Escape dismisses this tracking session. Cancelling first
                            # can leave the keystroke queued for the next popup.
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

                    def timeout(timer):
                        checked.append(AssertionError(f'Last {limit} runs menu did not dismiss'))
                        controller.menu.cancelTrackingWithoutAnimation()

                    timer = cocoa.NSTimer.timerWithTimeInterval_repeats_block_(
                        0.25, False, during_tracking
                    )
                    watchdog = cocoa.NSTimer.timerWithTimeInterval_repeats_block_(
                        2.0, False, timeout
                    )
                    loop.addTimer_forMode_(timer, cocoa.NSRunLoopCommonModes)
                    loop.addTimer_forMode_(timer, ui.A.NSEventTrackingRunLoopMode)
                    loop.addTimer_forMode_(watchdog, ui.A.NSEventTrackingRunLoopMode)
                    try:
                        controller.menu.popUpMenuPositioningItem_atLocation_inView_(
                            None, (0, 0), button
                        )
                    finally:
                        timer.invalidate()
                        watchdog.invalidate()
                    self.assertTrue(checked, f'Last {limit} runs menu closed before inspection')
                    for result in checked:
                        if result is not True:
                            raise result

                for current, following in [(10, 25), (25, 50), (50, 10)]:
                    inspect_range(current, following)
                self.assertEqual(controller.history_limit, 10)
                index = controller.menu.indexOfItem_(controller.notice_row)
                detail = controller.details_menu.itemAtIndex_(0).title()
                with patch.object(ui, '_message') as message:
                    controller.details_menu.performActionForItemAtIndex_(0)
                    message.assert_called_once_with('Scheduled scan result', detail)

                with patch.object(store, 'pending', side_effect=OSError('store unavailable')):
                    controller.notice_timer.fire()
                    self.assertEqual(button.title(), '3+')
                    self.assertTrue(controller.notice_row.isEnabled())
                    controller.menuWillOpen_(controller.menu)
                    self.assertFalse(controller.notice_row.isHidden())
                    self.assertFalse(controller.notice_row.isEnabled())
                    self.assertEqual(controller.notice_row.title(), 'Cannot read malware alerts')
                    self.assertEqual(controller.notice_row.toolTip(), 'store unavailable')
                    self.assertEqual(button.title(), '3+')
                controller.menuWillOpen_(controller.menu)
                self.wait_for_status(controller)
                self.assertTrue(controller.notice_row.isEnabled())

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
                with (
                    patch.object(store, 'acknowledge', side_effect=OSError('read only')),
                    patch.object(ui, '_message') as message,
                ):
                    review('Mark reviewed')
                    message.assert_called_once_with('Cannot mark alerts as reviewed', 'read only')
                self.assertEqual(len(store.pending()), 2)
                self.assertEqual(button.title(), '3+')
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
                self.wait_for_status(controller)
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

    def test_first_use_cancel_save_and_scan_failure(self):
        ui = import_module('depwatcher.menubar')
        app = ui.A.NSApplication.sharedApplication()
        app.setActivationPolicy_(ui.A.NSApplicationActivationPolicyAccessory)
        app.finishLaunching()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'demo-project'
            target.mkdir()
            config = dict(path=str(target), interval=60, types=[], severities=[], tree=False)
            schedule = ui.Schedule(state_dir=root / 'state', launch_agents_dir=root / 'agents')
            store = ui.AlertStore(root / 'alerts')
            controller = ui.StatusMenu.alloc().init()
            with patch.object(schedule, '_ctl', return_value=None):
                controller.install(schedule, store)
                try:
                    self.wait_for_status(controller)
                    index = controller.menu.indexOfItem_(controller.run_now)
                    with patch.object(ui, 'edit_settings', side_effect=[None, (config, False)]):
                        controller.menu.performActionForItemAtIndex_(index)
                        self.assertIsNone(schedule.status()['config'])
                        self.assertEqual(controller.run_now.title(), 'Choose a project…')
                        controller.menu.performActionForItemAtIndex_(index)
                        self.wait_for_status(controller)
                    self.assertEqual(schedule.status()['config'], config)
                    self.assertEqual(controller.target_label.stringValue(), 'demo-project')
                    self.assertEqual(controller.run_now.title(), 'Run scan now')

                    alert = ui.A.NSAlert.alloc().init()
                    with (
                        patch.object(schedule, 'run', side_effect=OSError('scan\nunavailable')),
                        patch.object(ui.A, 'NSAlert') as alerts,
                    ):
                        dialog = Mock(wraps=alert)
                        dialog.runModal.return_value = ui.A.NSAlertFirstButtonReturn
                        alerts.alloc.return_value.init.return_value = dialog
                        controller.menu.performActionForItemAtIndex_(index)
                        self.assertEqual(
                            controller.verdict_label.stringValue(), 'Scan in progress…'
                        )
                        self.assertFalse(controller.run_now.isEnabled())
                        self.wait_for_status(controller)
                        dialog.runModal.assert_called_once_with()
                        self.assertEqual(alert.messageText(), 'Schedule operation failed')
                        self.assertEqual(alert.informativeText(), r'scan\nunavailable')
                        self.assertEqual(alert.buttons()[0].title(), 'OK')
                        self.assertTrue(controller.run_now.isEnabled())
                    window = controller.item.button().window()
                    self.assertTrue(window.isVisible())
                    self.assertTrue(controller.notice_timer.isValid())
                finally:
                    controller.close()
                self.assertFalse(window.isVisible())
                self.assertFalse(controller.notice_timer.isValid())

    def test_latest_report_opens_only_the_saved_file_or_explains_failure(self):
        ui = import_module('depwatcher.menubar')
        controller = ui.StatusMenu.alloc().init()
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(ui.A, 'NSWorkspace') as workspaces,
            patch.object(ui, '_message') as message,
        ):
            path = Path(tmp) / 'latest report.json'
            controller.snapshot = {'report_path': str(path)}
            workspace = workspaces.sharedWorkspace.return_value
            controller.openReport_(None)
            message.assert_called_once_with('Cannot open the latest report', str(path))
            workspace.openURL_.assert_not_called()
            message.reset_mock()
            path.write_text('{}')
            workspace.openURL_.return_value = True
            controller.openReport_(None)
            url = workspace.openURL_.call_args.args[0]
            self.assertTrue(url.isFileURL())
            self.assertEqual(url.path(), str(path))
            message.assert_not_called()
            workspace.openURL_.return_value = False
            controller.openReport_(None)
            message.assert_called_once_with('Cannot open the latest report', str(path))

    def test_unreadable_icon_reports_packaging_error(self):
        ui = import_module('depwatcher.menubar')
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'depwatch.svg').write_bytes(b'not an image')
            with (
                patch.object(ui, 'files', return_value=Path(tmp)),
                self.assertRaisesRegex(RuntimeError, 'Cannot load the DepWatcher icon'),
            ):
                ui._shield_icon(18)

    def test_queued_scan_error_does_not_open_dialog_after_close(self):
        ui = import_module('depwatcher.menubar')
        cocoa = import_module('Foundation')
        app = ui.A.NSApplication.sharedApplication()
        app.setActivationPolicy_(ui.A.NSApplicationActivationPolicyAccessory)
        app.finishLaunching()
        schedule, store = Mock(), Mock()
        schedule.status.return_value = dict(
            config={'path': '/Demo/sample-project', 'interval': 60}, report_path='/Demo/report.json'
        )
        schedule.run.side_effect = RuntimeError('scan failed')
        store.pending.return_value = []
        controller = ui.StatusMenu.alloc().init()
        controller.install(schedule, store)
        with patch.object(ui, '_message') as message:
            try:
                self.wait_for_status(controller)
                self.assertTrue(controller.run_now.isEnabled())
                controller.menu.performActionForItemAtIndex_(
                    controller.menu.indexOfItem_(controller.run_now)
                )
                controller.worker.join(2)  # Finish was queued; AppKit has not dispatched it yet.
                self.assertFalse(controller.worker.is_alive())
                schedule.run.assert_called_once_with()
            finally:
                controller.close()
            cocoa.NSRunLoop.currentRunLoop().runUntilDate_(
                cocoa.NSDate.dateWithTimeIntervalSinceNow_(0.05)
            )
            message.assert_not_called()
            self.assertFalse(controller.notice_timer.isValid())

    def test_quit_while_schedule_and_news_are_loading(self):
        ui = import_module('depwatcher.menubar')
        cocoa = import_module('Foundation')
        app = ui.A.NSApplication.sharedApplication()
        app.setActivationPolicy_(ui.A.NSApplicationActivationPolicyAccessory)
        app.finishLaunching()
        controller = ui.StatusMenu.alloc().init()
        release, news_started = Event(), Event()
        workers = []

        def status():
            if not release.wait(3):
                raise TimeoutError('Schedule read not released')
            return {'report_path': '/Demo/report.json'}

        def digest(day):
            workers.append(current_thread())
            news_started.set()
            if not release.wait(3):
                raise TimeoutError('Digest not released')
            result = Mock(complete=True, other_count=0)
            result.render.return_value = 'Fresh advisories'
            return result

        def quit_menu():
            controller.showNews_(None)
            self.addCleanup(controller.news_window.window.close)
            self.assertTrue(news_started.wait(2))
            item = controller.menu.itemWithTitle_('Quit DepWatcher')
            controller.menu.performActionForItemAtIndex_(controller.menu.indexOfItem_(item))

        schedule, store = Mock(), Mock()
        schedule.status.side_effect = status
        store.pending.return_value = []
        with (
            patch.object(ui, 'Schedule', return_value=schedule),
            patch.object(ui, 'AlertStore', return_value=store),
            patch.object(ui, 'StatusMenu') as menus,
            patch.object(ui.news, 'digest', side_effect=digest),
            patch.object(ui.A, 'NSApplication') as applications,
        ):
            menus.alloc.return_value.init.return_value = controller
            # The unittest process owns NSApp: dispatch the real menu action, but
            # do not start or stop the process-wide application loop for other tests.
            application = Mock(wraps=app)
            application.run.side_effect = quit_menu
            application.stop_.side_effect = lambda sender: release.set()
            applications.sharedApplication.return_value = application
            try:
                self.assertEqual(ui.main(), 0)
                self.assertTrue(release.is_set(), 'Quit did not request application stop')
            finally:
                release.set()
        self.assertFalse(controller.notice_timer.isValid())
        self.assertFalse(controller.worker.is_alive())
        workers[0].join(2)
        self.assertFalse(workers[0].is_alive())
        cocoa.NSRunLoop.currentRunLoop().runUntilDate_(
            cocoa.NSDate.dateWithTimeIntervalSinceNow_(0.05)
        )
        self.assertEqual(controller.verdict_label.stringValue(), 'Reading schedule…')
        self.assertEqual(controller.news_window.text.string(), 'Loading today’s advisories…')
