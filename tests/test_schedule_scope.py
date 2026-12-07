import io
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from importlib import import_module
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from depwatcher.alerts import AlertStore
from depwatcher.cli import main


@unittest.skipUnless(os.name == 'posix', 'POSIX filesystem and scheduler')
class ScheduleScopeTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.home = root / 'home'
        self.project = self.home / 'chosen project'
        self.project.mkdir(parents=True)
        stack.enter_context(patch.dict(os.environ, HOME=str(self.home)))
        stack.callback(os.chdir, Path.cwd())
        os.chdir(self.home)
        self.schedule = import_module('depwatcher.scheduler').Schedule(
            state_dir=root / 'state', launch_agents_dir=root / 'agents', executable=sys.executable
        )
        stack.enter_context(patch('depwatcher.scheduler.Schedule', return_value=self.schedule))
        self.loaded = None  # (registered plist path, bytes read at bootstrap)
        self.ctl = Mock(side_effect=self.launchctl)
        self.child = Mock(side_effect=AssertionError('unexpected child'))

        def run(args, **kwargs):
            if args[0] == '/bin/launchctl':
                return self.ctl(args)
            return self.child(args, **kwargs)

        stack.enter_context(patch('depwatcher.scheduler.subprocess.run', side_effect=run))
        self.alerts = AlertStore(root / 'alerts')
        stack.enter_context(patch('depwatcher.cli.AlertStore', return_value=self.alerts))

    def launchctl(self, args):
        action = args[1]
        if action == 'print':
            self.assertEqual(args[2:], [self.schedule.service])
            if self.loaded is None:
                return subprocess.CompletedProcess(args, 113, '', 'Could not find service')
            return subprocess.CompletedProcess(args, 0, f'path = {self.loaded[0]}\n', '')
        if action == 'bootout':
            self.assertEqual(args[2:], [self.schedule.service])
            self.assertIsNotNone(self.loaded)
            self.loaded = None
        else:
            self.assertEqual(args[1:3], ['bootstrap', self.schedule.domain])
            self.assertIsNone(self.loaded)
            path = Path(args[3])
            self.loaded = (path, path.read_bytes())
        return subprocess.CompletedProcess(args, 0, '', '')

    def command(self, *args):
        out, err = io.StringIO(), io.StringIO()
        # Exercise the scheduler with a simulated launchctl, not native launchd.
        # Override the CLI availability check on both macOS and other POSIX systems.
        with (
            redirect_stdout(out),
            redirect_stderr(err),
            patch('depwatcher.schedule_cli.sys', SimpleNamespace(platform='darwin', stderr=err)),
        ):
            try:
                code = main(['schedule', *args])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue() + err.getvalue()

    def status(self):
        code, text = self.command('status', '--format', 'json')
        self.assertEqual(code, 0, text)
        return json.loads(text)

    def configure_project(self):
        code, text = self.command(
            'set', '--every', '1h', '--', 'scan', str(self.project), '--type', 'malware'
        )
        self.assertEqual(code, 0, text)

    def enable(self):
        code, text = self.command('enable')
        self.assertEqual(code, 0, text)
        self.assertTrue(self.status()['enabled'] and self.loaded)

    def refused(self, *args):
        code, text = self.command(*args)
        self.assertEqual(code, 2, text)
        self.assertRegex(text.lower(), 'project|manifest')

    def seed_saved(self, target):
        config = dict(interval=3600, path=str(target), types=['malware'], severities=[], tree=False)
        self.schedule.root.mkdir(exist_ok=True)
        self.schedule.config_path.write_text(json.dumps(config))
        prior = dict(code=0, finished_at='2024-01-01T00:00:00+00:00')
        self.schedule.last.write_text(json.dumps(prior))
        self.schedule._history_path(target).write_text(json.dumps([{**prior, 'malware': 0}]))
        self.schedule.report.write_text('{"findings":[],"coverage":{"complete":true}}')
        self.alerts.record(self.home / 'another project', 1, True)
        return config

    def test_unconfigured_schedule_cannot_enable_or_run(self):
        code, text = self.command('status')
        self.assertEqual(code, 0, text)
        self.assertIn('No scan configured', text)
        for action in ('enable', 'run'):
            with self.subTest(action=action):
                code, text = self.command(action)
                self.assertEqual(code, 2, text)
                self.assertIn('Configure the scan target', text)
        self.assertIsNone(self.status()['last'])
        self.assertFalse(self.schedule.report.exists())
        self.assertIsNone(self.loaded)
        self.child.assert_not_called()

    def test_invalid_set_arguments_do_not_replace_project(self):
        self.configure_project()
        before = self.status()
        for interval, target, reason in (
            ('366d', self.project, '365d'),
            ('1m', self.project / 'absent', 'not a file or directory'),
        ):
            with self.subTest(interval=interval, target=target):
                code, text = self.command('set', '--every', interval, 'scan', str(target))
                self.assertEqual(code, 2, text)
                self.assertIn(reason, text)
                self.assertEqual(self.status(), before)

    def test_reconfigure_changes_loaded_interval_without_restarting_for_filters(self):
        self.configure_project()
        self.enable()
        self.ctl.reset_mock()
        self.enable()  # Already enabled.
        code, text = self.command('set', '--every', '1h', 'scan', str(self.project), '--tree')
        self.assertEqual(code, 0, text)
        self.assertTrue(self.status()['config']['tree'])
        self.assertTrue(all(call.args[0][1] == 'print' for call in self.ctl.call_args_list))

        code, text = self.command('set', '--every', '2h', 'scan', str(self.project))
        self.assertEqual(code, 0, text)
        self.assertEqual(self.status()['config']['interval'], 7200)
        path, contents = self.loaded
        self.assertEqual(path.read_bytes(), contents)
        self.assertEqual(plistlib.loads(contents)['StartInterval'], 7200)

    def test_config_write_failure_restores_previous_loaded_agent(self):
        self.configure_project()
        self.enable()
        before = self.status()
        old_agent = self.loaded
        replace = os.replace

        def fail_config_write(src, dst):
            if dst == self.schedule.config_path:
                raise OSError('config write failed')
            return replace(src, dst)

        with patch.object(os, 'replace', side_effect=fail_config_write):
            code, text = self.command('set', '--every', '2h', 'scan', str(self.project))
        self.assertEqual(code, 2, text)
        self.assertIn('config write failed', text)
        self.assertEqual(self.status(), before)
        self.assertEqual(self.loaded, old_agent)
        self.assertEqual(self.schedule.plist.read_bytes(), old_agent[1])

    def refuse_bootstrap(self, args):
        if args[1] == 'bootstrap':
            return subprocess.CompletedProcess(args, 5, '', 'bootstrap denied')
        return self.launchctl(args)

    def test_failed_reconfigure_of_unloaded_agent_restores_plist_without_loading(self):
        self.configure_project()
        self.enable()
        self.loaded = None  # e.g. booted out outside DepWatcher
        old_plist = self.schedule.plist.read_bytes()
        before = self.status()
        code, text = self.command('status')
        self.assertEqual(code, 0, text)
        self.assertIn('not loaded', text)
        self.ctl.side_effect = self.refuse_bootstrap
        code, text = self.command('set', '--every', '2h', 'scan', str(self.project))
        self.assertEqual(code, 2, text)
        self.assertIn('bootstrap denied', text)
        self.assertEqual(self.schedule.plist.read_bytes(), old_plist)
        self.assertEqual(self.status(), before)

    def test_failed_first_enable_does_not_leave_an_enabled_plist(self):
        self.configure_project()
        before = self.status()
        self.schedule.exe = str(self.project / 'missing-executable')
        code, text = self.command('enable')
        self.assertEqual(code, 2, text)
        self.assertIn('Cannot execute', text)
        self.assertEqual(self.status(), before)

        self.schedule.exe = sys.executable
        self.ctl.side_effect = self.refuse_bootstrap
        code, text = self.command('enable')
        self.assertEqual(code, 2, text)
        self.assertIn('bootstrap denied', text)
        self.assertEqual(self.status(), before)

    def test_foreign_registration_or_unmanaged_plist_cannot_be_disabled(self):
        self.configure_project()
        self.enable()
        managed = self.schedule.plist.read_bytes()
        other = self.project / 'other.plist'
        other.write_bytes(plistlib.dumps({'Label': self.schedule.label}))
        self.loaded = (other, other.read_bytes())
        code, text = self.command('disable')
        self.assertEqual(code, 2, text)
        self.assertIn('label already in use', text)
        self.assertEqual(self.loaded, (other, other.read_bytes()))
        self.assertEqual(self.schedule.plist.read_bytes(), managed)

        self.loaded = None
        self.schedule.plist.write_bytes(other.read_bytes())
        code, text = self.command('disable')
        self.assertEqual(code, 2, text)
        self.assertIn('unmanaged LaunchAgent', text)
        self.assertEqual(self.schedule.plist.read_bytes(), other.read_bytes())

    def test_loaded_agent_with_missing_plist_requires_disable_before_enable(self):
        self.configure_project()
        self.enable()
        active = self.loaded
        self.schedule.plist.unlink()
        code, text = self.command('enable')
        self.assertEqual(code, 2, text)
        self.assertIn('disable it first', text)
        self.assertEqual(self.loaded, active)
        self.assertFalse(self.schedule.plist.exists())
        self.assertEqual(self.command('disable')[0], 0)
        self.assertIsNone(self.loaded)
        self.enable()

    def test_unavailable_launchctl_does_not_report_a_disabled_schedule(self):
        for response, reason in (
            (subprocess.TimeoutExpired('launchctl', 15), 'timed out'),
            (subprocess.CompletedProcess([], 5, 'access denied', ''), 'access denied'),
        ):
            with self.subTest(reason=reason):
                self.ctl.side_effect = [response]
                code, text = self.command('status', '--format', 'json')
                self.assertEqual(code, 2, text)
                self.assertIn(reason, text)
                self.assertNotIn('"enabled"', text)

    def test_set_accepts_home_alias_and_cwd_without_enabling(self):
        alias = self.home.parent / 'alias'
        alias.symlink_to(self.home, target_is_directory=True)
        for cwd, target, expected in (
            (self.home, [], self.home),
            (self.home, [str(self.home)], self.home),
            (self.home, [str(alias)], self.home),
            (self.project, [], self.project),
        ):
            with self.subTest(cwd=cwd, target=target):
                os.chdir(cwd)
                code, text = self.command('set', '--every', '1h', '--', 'scan', *target)
                self.assertEqual(code, 0, text)
                status = self.status()
                self.assertEqual(status['config']['path'], str(expected))
                self.assertFalse(status['enabled'] or status['loaded'])

    def test_set_rejects_ancestors_and_alias_before_replacement(self):
        self.configure_project()
        self.enable()
        before = self.status()
        alias = self.home / 'parent-alias'
        alias.symlink_to(self.home.parent, target_is_directory=True)
        for target in (self.home.parent, Path('/'), alias):
            with self.subTest(target=target):
                self.refused('set', '--every', '6h', '--', 'scan', str(target))
                self.assertEqual(self.status(), before)

    def test_disabled_saved_ancestor_cannot_be_enabled_or_run(self):
        self.check_saved_ancestor(enabled=False)

    def test_enabled_saved_ancestor_cannot_run_and_can_be_disabled(self):
        self.configure_project()
        self.enable()
        self.check_saved_ancestor(enabled=True)

    def check_saved_ancestor(self, enabled):
        config = self.seed_saved(self.home.parent)
        previous = self.status()['history']
        report = self.schedule.report.read_bytes()
        alerts = self.alerts.pending()
        plist = self.schedule.plist.read_bytes() if enabled else None
        if not enabled:
            self.refused('enable')
        for _ in range(2):
            self.refused('run')
            self.child.assert_not_called()
            status = self.status()
            self.assertEqual(status['config'], config)
            self.assertEqual((status['enabled'], status['loaded']), (enabled, enabled))
            self.assertEqual(status['last']['code'], 2)
            self.assertEqual(status['history'][: len(previous)], previous)
            self.assertEqual(Path(status['report_path']).read_bytes(), report)
            self.assertEqual(self.alerts.pending(), alerts)
            if enabled:
                self.assertEqual(self.schedule.plist.read_bytes(), plist)
        self.assertEqual(self.command('disable')[0], 0)
        status = self.status()
        self.assertFalse(status['loaded'] or status['enabled'])
        self.assertEqual(status['config'], config)

    def test_persistent_target_resolution_failure_leaves_refusal_visible(self):
        config = self.seed_saved(self.project)
        history = self.schedule._history_path(self.project)
        prior_history = history.read_bytes()
        prior_report = self.schedule.report.read_bytes()
        resolve = Path.resolve
        for error in (OSError, RuntimeError):
            with self.subTest(error=error.__name__):

                def resolve_target(path, *args, error=error, **kwargs):
                    if path == self.project:
                        raise error('saved target unavailable')
                    return resolve(path, *args, **kwargs)

                with patch.object(Path, 'resolve', resolve_target):
                    self.refused('run')
                    self.child.assert_not_called()
                    last = json.loads(self.schedule.last.read_bytes())
                    self.assertEqual(last['code'], 2)
                    self.assertIn('scope', last['reason'].lower())
                    code, text = self.command('status')
                    self.assertEqual(code, 0, text)
                    self.assertIn(str(self.project), text)
                    self.assertIn('incomplete', text)
                    self.assertIn(last['reason'], text)
                    for snapshot in (self.status(), self.schedule.status()):
                        self.assertEqual(snapshot['config'], config)
                        self.assertEqual(snapshot['last'], last)
                self.assertEqual(history.read_bytes(), prior_history)
                self.assertEqual(self.schedule.report.read_bytes(), prior_report)

    def test_corrupt_history_is_not_reported_as_successful_status(self):
        self.seed_saved(self.project)
        self.schedule._history_path(self.project).write_text('{')
        with self.assertRaises(json.JSONDecodeError):
            self.schedule.status()
        self.assertEqual(self.command('status', '--format', 'json')[0], 2)

    def test_new_nested_project_retains_paginated_hit(self):
        self.configure_project()
        self.check_project(unreadable=False)

    def test_legacy_nested_project_retains_hit_with_unreadable_sibling(self):
        self.seed_saved(self.project)
        self.check_project(unreadable=True)

    def test_saved_disabled_home_retains_paginated_hit(self):
        self.seed_saved(self.home)
        self.project = self.home
        self.check_project(unreadable=False)

    def test_saved_enabled_home_retains_hit_with_unreadable_sibling(self):
        self.configure_project()
        self.enable()
        self.seed_saved(self.home)
        self.project = self.home
        self.ctl.reset_mock()
        self.check_project(unreadable=True)

    def check_project(self, unreadable):
        already_loaded = self.loaded is not None
        if not already_loaded:
            self.enable()
        before = self.status()
        prior_alerts = self.alerts.pending()
        nested = self.project / 'nested'
        nested.mkdir()
        lock = nested / 'package-lock.json'
        lock.write_text(
            json.dumps(
                {
                    'lockfileVersion': 3,
                    'packages': {
                        '': {'name': 'app', 'dependencies': {'demo-leaf': '2.0.0'}},
                        'node_modules/demo-leaf': {
                            'version': '2.0.0',
                            'resolved': 'https://registry.npmjs.org/demo-leaf/-/demo-leaf-2.0.0.tgz',
                        },
                    },
                }
            )
        )
        query = {'package': {'ecosystem': 'npm', 'name': 'demo-leaf'}, 'version': '2.0.0'}
        second = {**query, 'page_token': 'p2'}

        def batch(queries):
            if queries == [query]:
                return {'results': [{'next_page_token': 'p2'}]}
            self.assertEqual(queries, [second])
            return {'results': [{'vulns': [{'id': 'MAL-2099-103'}]}]}

        def scan(args, *, stdout, stderr, check):
            self.assertEqual(args[1:3], ['scan', str(self.project)])
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = main(args[1:])
            stdout.write(out.getvalue().encode())
            return subprocess.CompletedProcess(args, code)

        self.child.side_effect = scan
        with ExitStack() as stack:
            stack.enter_context(patch('depwatcher.osv.request_batch', side_effect=batch))
            if unreadable:
                blocked = self.project / 'blocked'
                blocked.mkdir()
                walk = os.walk

                def partial_walk(target, *, onerror):
                    for parent, dirs, names in walk(target, onerror=onerror):
                        if Path(parent) == self.project:
                            dirs.remove(blocked.name)
                            onerror(PermissionError(13, 'Permission denied', str(blocked)))
                        yield parent, dirs, names

                stack.enter_context(patch('depwatcher.core.os.walk', partial_walk))
            expected = 2 if unreadable else 1
            code, text = self.command('run')
            self.assertEqual(code, expected, text)
        status = self.status()
        self.assertEqual(status['config'], before['config'])
        code, text = self.command('status')
        self.assertEqual(code, 0, text)
        self.assertIn('incomplete' if unreadable else 'known malware', text)
        self.assertEqual(status['config']['interval'], 3600)
        report = json.loads(Path(status['report_path']).read_bytes())
        self.assertEqual(report['coverage']['complete'], not unreadable)
        self.assertEqual(report['filters']['types'], ['malware'])
        self.assertEqual(report['filters']['malware'], 1)
        (hit,) = report['findings']
        self.assertEqual(hit['id'], 'MAL-2099-103')
        self.assertEqual(hit['occurrence'], 'node_modules/demo-leaf')
        self.assertEqual(hit['path'], ['nested/package-lock.json', 'demo-leaf'])
        self.assertEqual(status['history'][:-1], before['history'])
        latest = status['history'][-1]
        self.assertEqual((latest['code'], latest['malware']), (expected, 1))
        alerts = self.alerts.pending()
        for prior in prior_alerts:
            self.assertIn(prior, alerts)
        (alert,) = [a for a in alerts if a['path'] == str(self.project)]
        self.assertEqual((alert['malware'], alert['complete']), (1, not unreadable))
        if already_loaded:
            self.assertTrue(all(call.args[0][1] == 'print' for call in self.ctl.call_args_list))
        report_bytes = Path(status['report_path']).read_bytes()
        self.assertEqual(self.command('disable')[0], 0)
        disabled = self.status()
        self.assertFalse(disabled['enabled'] or disabled['loaded'])
        self.assertEqual(disabled['config'], status['config'])
        self.assertEqual(disabled['history'], status['history'])
        self.assertEqual(Path(disabled['report_path']).read_bytes(), report_bytes)
        self.assertEqual(self.alerts.pending(), alerts)
