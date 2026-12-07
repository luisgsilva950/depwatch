import json
import os
import sys
import tempfile
import unittest
from importlib import import_module
from pathlib import Path
from unittest.mock import patch


@unittest.skipUnless(sys.platform == 'darwin', 'macOS LaunchAgent')
class SaveSettings(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        home = patch.dict(os.environ, HOME=str(root))
        home.start()
        self.addCleanup(home.stop)
        project = root / 'project'
        project.mkdir()
        self.save = import_module('depwatcher.menu_settings').save_settings
        self.schedule = import_module('depwatcher.scheduler').Schedule(
            state_dir=root / 'state', launch_agents_dir=root / 'agents', executable=sys.executable
        )
        self.config = dict(path=str(project), interval=1800, types=[], severities=[], tree=False)
        self.loaded = False
        self.transitions = []

        def launchctl(command, *args, probe=False):
            if command == 'print':
                return f'path = {self.schedule.plist}' if self.loaded else None
            self.assertIn(command, ('bootout', 'bootstrap'))
            self.loaded = command == 'bootstrap'
            self.transitions.append(command)

        intercept = patch.object(self.schedule, '_ctl', side_effect=launchctl)
        intercept.start()
        self.addCleanup(intercept.stop)

    def test_enable_edit_and_disable_without_unnecessary_restarts(self):
        self.save(self.schedule, self.config, False)
        self.assertFalse(self.schedule.plist.exists())
        self.assertEqual(self.schedule.status()['config'], self.config)
        self.save(self.schedule, self.config, True)
        self.save(self.schedule, {**self.config, 'tree': True}, True)
        self.assertEqual(self.transitions, ['bootstrap'])
        self.save(self.schedule, {**self.config, 'interval': 600}, False)
        self.assertEqual(self.transitions, ['bootstrap', 'bootout'])
        self.assertFalse(self.schedule.plist.exists())
        self.assertEqual(self.schedule.status()['config']['interval'], 600)

    def test_rejected_home_draft_preserves_loaded_project_without_plist(self):
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self.save(self.schedule, self.config, True)
                self.schedule.plist.unlink()
                self.transitions.clear()
                before = self.schedule.config_path.read_bytes()
                with self.assertRaisesRegex(ValueError, 'project directory or manifest'):
                    self.save(self.schedule, {**self.config, 'path': str(Path.home())}, enabled)
                self.assertEqual(self.transitions, [])
                self.assertTrue(self.loaded)
                self.assertFalse(self.schedule.plist.exists())
                self.assertEqual(self.schedule.config_path.read_bytes(), before)

    def test_disable_unchanged_legacy_home_in_settings(self):
        self.save(self.schedule, self.config, True)
        legacy = {**self.config, 'path': str(Path.home())}
        saved = json.dumps(legacy, indent=2).encode()
        self.schedule.config_path.write_bytes(saved)
        self.transitions.clear()
        self.save(self.schedule, legacy, False)
        self.assertEqual(self.transitions, ['bootout'])
        self.assertFalse(self.loaded)
        self.assertFalse(self.schedule.plist.exists())
        self.assertEqual(self.schedule.config_path.read_bytes(), saved)

    def test_enable_unchanged_legacy_home_refuses_before_mismatch_repair(self):
        self.save(self.schedule, self.config, True)
        self.schedule.plist.unlink()
        legacy = {**self.config, 'path': str(Path.home())}
        saved = json.dumps(legacy, indent=2).encode()
        self.schedule.config_path.write_bytes(saved)
        self.transitions.clear()
        with self.assertRaisesRegex(ValueError, 'project directory or manifest'):
            self.save(self.schedule, legacy, True)
        self.assertEqual(self.transitions, [])
        self.assertTrue(self.loaded)
        self.assertFalse(self.schedule.plist.exists())
        self.assertEqual(self.schedule.config_path.read_bytes(), saved)

    def test_repair_both_directions_of_launch_agent_mismatch(self):
        self.save(self.schedule, self.config, True)
        self.loaded = False  # Managed plist on disk but no running agent.
        self.save(self.schedule, self.config, True)
        self.assertTrue(self.loaded)
        self.schedule.plist.unlink()  # Agent left running without its plist.
        self.transitions.clear()
        self.save(self.schedule, self.config, True)
        self.assertEqual(self.transitions, ['bootout', 'bootstrap'])
        self.assertTrue(self.schedule.plist.exists())
        self.schedule.plist.unlink()
        self.save(self.schedule, self.config, False)
        self.assertFalse(self.loaded)
        self.assertFalse(self.schedule.plist.exists())


@unittest.skipUnless(
    sys.platform == 'darwin' and os.environ.get('DEPWATCH_TEST_MENUBAR') == '1',
    'requires a logged-in macOS test session',
)
class NativeSettings(unittest.TestCase):
    def test_cancel_save_and_advanced_preservation(self):
        ui = import_module('depwatcher.menu_settings')
        foundation = import_module('Foundation')
        app = ui.A.NSApplication.sharedApplication()
        app.setActivationPolicy_(ui.A.NSApplicationActivationPolicyAccessory)
        app.finishLaunching()
        icon = ui.A.NSImage.alloc().initWithSize_((32, 32))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        target = temp.name
        config = dict(
            path=target,
            interval=3600,
            types=['vulnerability'],
            severities=['unknown', 'high'],
            tree=True,
        )

        def interact(saved, action):
            errors = []

            def drive(timer):
                try:
                    panel = app.modalWindow()
                    self.assertEqual(panel.title(), 'DepWatcher Settings')

                    def visible(view):
                        for child in view.subviews():
                            if not child.isHidden():
                                yield child
                                yield from visible(child)

                    def button(title):
                        return next(
                            (
                                v
                                for v in visible(panel.contentView())
                                if isinstance(v, ui.A.NSButton) and v.title() == title
                            ),
                            None,
                        )

                    def field(label):
                        return next(
                            v
                            for v in visible(panel.contentView())
                            if isinstance(v, ui.A.NSTextField) and v.accessibilityLabel() == label
                        )

                    action(button, field)
                except BaseException as exc:
                    errors.append(exc)
                    app.abortModal()

            def timeout(timer):
                if not errors:
                    errors.append(AssertionError('Settings did not dismiss its modal'))
                app.abortModal()

            timer = foundation.NSTimer.timerWithTimeInterval_repeats_block_(0.05, False, drive)
            watchdog = foundation.NSTimer.timerWithTimeInterval_repeats_block_(2.0, True, timeout)
            loop = foundation.NSRunLoop.currentRunLoop()
            loop.addTimer_forMode_(timer, ui.A.NSModalPanelRunLoopMode)
            loop.addTimer_forMode_(watchdog, ui.A.NSModalPanelRunLoopMode)
            try:
                result = ui.edit_settings(dict(config=saved, enabled=False, loaded=False), icon)
            finally:
                timer.invalidate()
                watchdog.invalidate()
            if errors:
                raise errors[0]
            return result

        def cancel(button, field):
            self.assertIsNone(button('Vulnerability'))
            button('Run recurring scans').performClick_(None)
            button('Advanced').performClick_(None)
            button('Malware').performClick_(None)
            button('Cancel').performClick_(None)

        self.assertIsNone(interact(config, cancel))

        def save_first(button, field):
            field('Project folder or manifest').setStringValue_(target)
            button('Save').performClick_(None)

        first, enabled = interact(None, save_first)
        self.assertFalse(enabled)
        self.assertEqual(first['path'], target)
        self.assertEqual(
            interact(config, lambda b, f: b('Save').performClick_(None)), (config, False)
        )

        def edit(button, field):
            button('Run recurring scans').performClick_(None)
            button('Advanced').performClick_(None)
            button('Malware').performClick_(None)
            button('High').performClick_(None)
            button('Include dependency trees').performClick_(None)
            button('Advanced').performClick_(None)
            self.assertIsNone(button('Malware'))
            button('Advanced').performClick_(None)
            self.assertTrue(button('Malware').state())
            self.assertFalse(button('High').state())
            button('Advanced').performClick_(None)
            button('Save').performClick_(None)

        changed, enabled = interact(config, edit)
        self.assertTrue(enabled)
        self.assertEqual(
            changed,
            {
                **config,
                'types': ['malware', 'vulnerability'],
                'severities': ['unknown'],
                'tree': False,
            },
        )
        self.assertEqual(config['severities'], ['unknown', 'high'])
