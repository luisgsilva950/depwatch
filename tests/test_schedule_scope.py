import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from importlib import import_module
from pathlib import Path
from unittest.mock import patch

from depwatcher.alerts import AlertStore
from depwatcher.cli import main


@unittest.skipUnless(sys.platform == 'darwin', 'macOS schedule CLI')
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
        self.loaded = False
        stack.enter_context(patch.object(self.schedule, '_ctl', side_effect=self.launchctl))
        self.child = stack.enter_context(
            patch(
                'depwatcher.scheduler.subprocess.run',
                side_effect=AssertionError('unexpected child'),
            )
        )
        self.alerts = AlertStore(root / 'alerts')
        stack.enter_context(patch('depwatcher.cli.AlertStore', return_value=self.alerts))

    def launchctl(self, action, *args, **kwargs):
        if action == 'print':
            return f'path = {self.schedule.plist}' if self.loaded else None
        self.assertIn(action, ('bootstrap', 'bootout'))
        self.loaded = action == 'bootstrap'

    def command(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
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

    def test_set_rejects_implicit_explicit_and_aliased_home_before_replacement(self):
        self.configure_project()
        self.enable()
        before = self.status()
        alias = self.home.parent / 'alias'
        alias.symlink_to(self.home, target_is_directory=True)
        for target in ([], [str(self.home)], [str(alias)]):
            with self.subTest(target=target):
                self.refused('set', '--every', '6h', '--', 'scan', *target)
                self.assertEqual(self.status(), before)

    def test_disabled_legacy_home_cannot_be_enabled_or_run(self):
        self.check_legacy_home(enabled=False)

    def test_enabled_legacy_home_cannot_run_and_can_be_disabled(self):
        self.configure_project()
        self.enable()
        self.check_legacy_home(enabled=True)

    def check_legacy_home(self, enabled):
        config = self.seed_saved(self.home)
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

    def check_project(self, unreadable):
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
