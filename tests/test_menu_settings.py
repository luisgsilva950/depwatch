import json
import os
import sys
import tempfile
import unittest
from importlib import import_module
from pathlib import Path
from unittest.mock import Mock, patch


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

    def test_interval_edit_restarts_an_unloaded_installed_agent_once(self):
        self.save(self.schedule, self.config, True)
        self.loaded = False
        self.transitions.clear()
        edited = {**self.config, 'interval': 600}
        self.save(self.schedule, edited, True)
        state = self.schedule.status()
        self.assertTrue(state['enabled'] and state['loaded'])
        self.assertEqual(state['config'], edited)
        self.assertEqual(self.transitions, ['bootstrap'])

    def test_rejected_parent_draft_preserves_loaded_project_without_plist(self):
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                self.save(self.schedule, self.config, True)
                self.schedule.plist.unlink()
                self.transitions.clear()
                before = self.schedule.config_path.read_bytes()
                with self.assertRaisesRegex(ValueError, 'project directory or manifest'):
                    self.save(
                        self.schedule, {**self.config, 'path': str(Path.home().parent)}, enabled
                    )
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

    def test_enable_unchanged_ancestor_refuses_before_mismatch_repair(self):
        self.save(self.schedule, self.config, True)
        self.schedule.plist.unlink()
        legacy = {**self.config, 'path': str(Path.home().parent)}
        saved = json.dumps(legacy, indent=2).encode()
        self.schedule.config_path.write_bytes(saved)
        self.transitions.clear()
        with self.assertRaisesRegex(ValueError, 'project directory or manifest'):
            self.save(self.schedule, legacy, True)
        self.assertEqual(self.transitions, [])
        self.assertTrue(self.loaded)
        self.assertFalse(self.schedule.plist.exists())
        self.assertEqual(self.schedule.config_path.read_bytes(), saved)

    def test_enable_saved_home_repairs_missing_plist(self):
        self.save(self.schedule, self.config, True)
        self.schedule.plist.unlink()
        saved = {**self.config, 'path': str(Path.home())}
        self.schedule.config_path.write_text(json.dumps(saved))
        self.transitions.clear()
        self.save(self.schedule, saved, True)
        self.assertEqual(self.transitions, ['bootout', 'bootstrap'])
        self.assertTrue(self.loaded)
        self.assertTrue(self.schedule.plist.exists())
        self.assertEqual(self.schedule.status()['config'], saved)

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
    def setUp(self):
        ui = import_module('depwatcher.menu_settings')
        app = ui.A.NSApplication.sharedApplication()
        app.setActivationPolicy_(ui.A.NSApplicationActivationPolicyAccessory)
        app.finishLaunching()
        self.icon = ui.A.NSImage.alloc().initWithSize_((32, 32))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.target = temp.name
        self.config = dict(
            path=self.target,
            interval=3600,
            types=['vulnerability'],
            severities=['unknown', 'high'],
            tree=True,
        )

    def interact(self, saved, action, *, enabled=False, loaded=False):
        ui = import_module('depwatcher.menu_settings')
        foundation = import_module('Foundation')
        app = ui.A.NSApp()
        errors = []

        def visible(view):
            for child in view.subviews():
                if not child.isHidden():
                    yield child
                    yield from visible(child)

        def drive(timer):
            try:
                panel = app.modalWindow()
                self.assertEqual(panel.title(), 'DepWatcher Settings')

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
            result = ui.edit_settings(dict(config=saved, enabled=enabled, loaded=loaded), self.icon)
        finally:
            timer.invalidate()
            watchdog.invalidate()
        if errors:
            raise errors[0]
        return result

    def test_advanced_filters_remain_accessible_without_system_symbols(self):
        ui = import_module('depwatcher.menu_settings')

        def interact(button, field):
            disclosure = button('Show Advanced')
            self.assertEqual(disclosure.toolTip(), 'Show scan filters')
            disclosure.performClick_(None)
            self.assertEqual(button('Hide Advanced').toolTip(), 'Hide scan filters')
            self.assertTrue(button('Vulnerability').state())
            button('Hide Advanced').performClick_(None)
            self.assertIsNotNone(button('Show Advanced'))
            self.assertIsNone(button('Vulnerability'))
            button('Cancel').performClick_(None)

        # Keep the real panel and controls; model only absence of the optional image API.
        with patch.object(ui.A, 'NSImage', object):
            self.assertIsNone(self.interact(self.config, interact))

    def test_cancel_save_and_advanced_preservation(self):
        config, target, interact = self.config, self.target, self.interact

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

    def test_mismatch_explained_and_window_close_discards_draft(self):
        ui = import_module('depwatcher.menu_settings')
        for enabled, issue in [(True, 'Agent is not running.'), (False, 'Agent is still running.')]:
            with self.subTest(enabled=enabled):

                def close(button, field, enabled=enabled, issue=issue):
                    box = button('Run recurring scans')
                    labels = [
                        v.stringValue()
                        for v in box.superview().subviews()
                        if isinstance(v, ui.A.NSTextField) and not v.isHidden()
                    ]
                    self.assertIn(f'{issue} Save to apply this setting.', labels)
                    self.assertEqual(bool(box.state()), enabled)
                    box.performClick_(None)
                    box.window().performClose_(None)

                result = self.interact(self.config, close, enabled=enabled, loaded=not enabled)
                self.assertIsNone(result)

    def test_browse_keeps_cancelled_path_and_saves_chosen_manifest(self):
        ui = import_module('depwatcher.menu_settings')
        manifest = Path(self.target) / 'pyproject.toml'
        manifest.touch()
        with patch.object(ui.A, 'NSOpenPanel') as panels:
            picker = panels.openPanel.return_value
            picker.URL.return_value = ui.NSURL.fileURLWithPath_(str(manifest))

            def browse(button, field):
                path = field('Project folder or manifest')
                path.setStringValue_('relative')
                picker.runModal.return_value = ui.A.NSModalResponseCancel
                button('Choose…').performClick_(None)
                self.assertEqual(path.stringValue(), 'relative')
                picker.setDirectoryURL_.assert_not_called()
                path.setStringValue_(self.target)
                picker.runModal.return_value = ui.A.NSModalResponseOK
                button('Choose…').performClick_(None)
                self.assertEqual(path.stringValue(), str(manifest))
                self.assertEqual(picker.setDirectoryURL_.call_args.args[0].path(), self.target)
                button('Advanced').performClick_(None)
                button('Save').performClick_(None)

            result = self.interact(self.config, browse)
        self.assertEqual(result, ({**self.config, 'path': str(manifest)}, False))

    def test_invalid_draft_explains_error_and_keeps_form_open_for_correction(self):
        ui = import_module('depwatcher.menu_settings')
        alert = ui.A.NSAlert.alloc().init()
        with patch.object(ui.A, 'NSAlert') as alerts:
            dialog = Mock(wraps=alert)
            dialog.runModal.return_value = ui.A.NSAlertFirstButtonReturn
            alerts.alloc.return_value.init.return_value = dialog

            def correct(button, field):
                path = field('Project folder or manifest')
                path.setStringValue_('missing')
                button('Save').performClick_(None)
                self.assertEqual(alert.messageText(), 'Choose a project folder or manifest')
                self.assertIn('absolute path', alert.informativeText())
                path.setStringValue_(self.target)
                interval = field('Scan interval')
                interval.setStringValue_('tomorrow')
                button('Save').performClick_(None)
                self.assertEqual(alert.messageText(), 'Invalid scan interval')
                self.assertIn('1 minute to 365 days', alert.informativeText())
                interval.setStringValue_('2')
                button('Save').performClick_(None)

            result = self.interact(self.config, correct)
            self.assertEqual(dialog.runModal.call_count, 2)
        self.assertEqual(result, ({**self.config, 'interval': 7200}, False))
