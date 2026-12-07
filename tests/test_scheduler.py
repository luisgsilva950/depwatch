import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib import import_module
from pathlib import Path
from unittest.mock import patch

from depwatcher.cli import main


@unittest.skipUnless(sys.platform == 'darwin', 'macOS LaunchAgent')
class ScheduleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.root = base / 'project'
        self.root.mkdir()
        home_dir = base / 'home'
        home_dir.mkdir()
        home = patch.dict(os.environ, HOME=str(home_dir))
        home.start()
        self.addCleanup(home.stop)
        self.Schedule = import_module('depwatcher.scheduler').Schedule
        self.schedule = self.Schedule(state_dir=base / 'state', launch_agents_dir=base / 'agents')
        self.config = dict(path=str(self.root), interval=3600, types=[], severities=[], tree=False)

    def test_invalid_configuration_preserves_saved_settings(self):
        self.schedule.configure(self.config)
        for changes, reason in (
            ({'interval': 59}, 'interval'),
            ({'interval': 31536001}, 'interval'),
            ({'interval': 60.5}, 'interval'),
            ({'path': 'relative'}, 'target'),
            ({'path': str(self.root / 'absent')}, 'target'),
            ({'tree': 'false'}, 'options'),
            ({'types': ['other']}, 'options'),
            ({'severities': ['other']}, 'options'),
        ):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(ValueError, reason):
                    self.schedule.configure({**self.config, **changes})
                self.assertEqual(json.loads(self.schedule.config_path.read_bytes()), self.config)

    def test_cannot_schedule_a_directory_containing_home(self):
        self.schedule.configure(self.config)
        with self.assertRaisesRegex(ValueError, 'project|manifest'):
            self.schedule.configure({**self.config, 'path': str(self.root.parent)})
        self.assertEqual(json.loads(self.schedule.config_path.read_bytes()), self.config)

    def test_cli_set_is_disabled_absolute_and_no_shell(self):
        target = self.root / 'project $(echo not-a-command)'
        target.mkdir()
        stdout = io.StringIO()
        with (
            patch('depwatcher.scheduler.Schedule', return_value=self.schedule),
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(
                main(
                    [
                        'schedule',
                        'set',
                        '--every',
                        '6h',
                        '--',
                        'scan',
                        str(target),
                        '--severity',
                        'high',
                        '--tree',
                    ]
                ),
                0,
            )
            for args in (
                ['--every', '0h', '--', 'scan', str(target)],
                ['--every', '1m', '--', 'echo', 'bad'],
            ):
                with self.assertRaises(SystemExit) as e:
                    main(['schedule', 'set', *args])
                self.assertEqual(e.exception.code, 2)
        self.assertFalse(self.schedule.plist.exists())
        self.assertEqual(
            json.loads(self.schedule.config_path.read_text()),
            {
                **self.config,
                'interval': 21600,
                'path': str(target.resolve()),
                'severities': ['high'],
                'tree': True,
            },
        )

    def test_real_scan_reports_and_overlap(self):
        self.schedule.configure(self.config)
        self.assertEqual(self.schedule.run(), 2)  # no supported manifest
        previous = json.loads(self.schedule.report.read_bytes())
        self.assertFalse(previous['coverage']['complete'])
        (self.root / 'package-lock.json').write_text('{"lockfileVersion":3,"packages":{"":{}}}')
        self.assertEqual(self.schedule.run(), 0)
        self.assertTrue(json.loads(self.schedule.report.read_bytes())['coverage']['complete'])
        with self.schedule._lock('running.lock'):
            with self.assertRaisesRegex(RuntimeError, 'already running'):
                self.schedule.run()
        self.schedule.exe = str(self.root / 'missing-executable')
        with self.assertRaises(FileNotFoundError):
            self.schedule.run()
        self.assertTrue(json.loads(self.schedule.report.read_bytes())['coverage']['complete'])
        self.assertIsNone(json.loads(self.schedule.last.read_bytes())['code'])
        self.assertEqual(
            [(r['code'], r['malware']) for r in self.history()], [(2, 0), (0, 0), (None, None)]
        )

    def scan_report(self, code, findings, *, filters=None, during_scan=None):
        report = {'findings': findings, 'coverage': {'complete': code != 2}}
        if filters is not None:
            report['filters'] = filters

        def scan(args, *, stdout, **kwargs):
            if during_scan:
                during_scan()
            stdout.write(json.dumps(report).encode())
            return subprocess.CompletedProcess(args, code)

        with patch('depwatcher.scheduler.subprocess.run', side_effect=scan):
            self.assertEqual(self.schedule.run(), code)

    def test_disappeared_project_records_incomplete_instead_of_scope_refusal(self):
        self.schedule.configure(self.config)
        self.root.rmdir()
        self.assertEqual(self.schedule.run(), 2)
        report = json.loads(self.schedule.report.read_bytes())
        self.assertFalse(report['coverage']['complete'])
        self.assertEqual([(row['code'], row['malware']) for row in self.history()], [(2, 0)])

    def test_invalid_child_output_preserves_report_and_records_no_verdict(self):
        self.schedule.configure({**self.config, 'tree': True})
        self.scan_report(1, [{'type': 'malware', 'id': 'MAL-1'}])
        previous = self.schedule.report.read_bytes()
        for code, output, error in (
            (9, previous, RuntimeError),
            (0, b'', RuntimeError),
            (0, b'{', ValueError),
            (0, b'[]', ValueError),
            (0, b'{"findings":{},"coverage":{}}', ValueError),
            (0, b'{"findings":[],"coverage":null}', ValueError),
        ):
            with self.subTest(code=code, output=output):
                history = self.history()

                def scan(args, *, stdout, stderr, check, output=output, code=code):
                    self.assertIn('--tree', args)
                    stdout.write(output)
                    stderr.write(b'child diagnostic')
                    return subprocess.CompletedProcess(args, code)

                with patch('depwatcher.scheduler.subprocess.run', side_effect=scan):
                    with self.assertRaises(error):
                        self.schedule.run()
                self.assertEqual(self.schedule.report.read_bytes(), previous)
                self.assertEqual(self.schedule.log.read_bytes(), b'child diagnostic')
                last = json.loads(self.schedule.last.read_bytes())
                self.assertIsNone(last['code'])
                self.assertEqual(self.history(), [*history, {**last, 'malware': None}])

    def test_denied_target_identity_records_incomplete_without_starting_scan(self):
        self.schedule.configure(self.config)
        self.scan_report(0, [])
        report = self.schedule.report.read_bytes()
        history = self.history()
        target = self.root.resolve()
        stat = Path.stat

        def deny_target(path, *args, **kwargs):
            if path == target:
                raise PermissionError('synthetic access denial')
            return stat(path, *args, **kwargs)

        diagnostic = io.StringIO()
        with (
            patch.object(Path, 'stat', deny_target),
            patch('depwatcher.scheduler.subprocess.run') as child,
            redirect_stderr(diagnostic),
        ):
            self.assertEqual(self.schedule.run(), 2)
            child.assert_not_called()
        self.assertRegex(diagnostic.getvalue().lower(), 'access|permission')
        with patch.object(self.schedule, '_loaded', return_value=False):
            status = self.schedule.status()
        self.assertEqual(status['last']['code'], 2)
        self.assertRegex(status['last']['reason'].lower(), 'project|manifest')
        self.assertEqual(status['history'], history)
        self.assertEqual(self.schedule.report.read_bytes(), report)

    def test_denied_home_identity_blocks_saved_project_before_scan(self):
        self.schedule.configure(self.config)
        self.scan_report(0, [])
        report = self.schedule.report.read_bytes()
        history = self.history()
        home = Path.home().resolve()
        stat = Path.stat

        def deny_home(path, *args, **kwargs):
            if path == home:
                raise PermissionError('synthetic home access denial')
            return stat(path, *args, **kwargs)

        with (
            patch.object(Path, 'stat', deny_home),
            patch('depwatcher.scheduler.subprocess.run') as child,
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(self.schedule.run(), 2)
            child.assert_not_called()
        self.assertEqual(self.history(), history)
        self.assertEqual(self.schedule.report.read_bytes(), report)
        self.assertEqual(json.loads(self.schedule.last.read_bytes())['code'], 2)

    def history(self):
        with patch.object(self.schedule, '_loaded', return_value=False):
            return self.schedule.status()['history']

    def test_history_keeps_prefilter_and_partial_counts_with_original_target(self):
        self.schedule.configure(self.config)
        self.schedule.last.write_text('{"code":0,"finished_at":"2024-01-01T00:00:00+00:00"}')
        self.assertEqual(self.history(), [])  # An old last-run has no known count.
        malware = {'type': 'malware', 'id': 'MAL-1'}
        vuln = {'type': 'vulnerability', 'id': 'GHSA-test'}
        self.scan_report(2, [malware, vuln, malware])
        other = self.root / 'other'
        other.mkdir()
        self.scan_report(
            1,
            [vuln],
            filters={'malware': 3},
            during_scan=lambda: self.schedule.configure({**self.config, 'path': str(other)}),
        )
        self.assertEqual(self.history(), [])
        self.scan_report(0, [vuln])
        self.assertEqual([r['malware'] for r in self.history()], [0])

        alias = self.root / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        self.schedule.configure({**self.config, 'path': str(alias)})
        history = self.history()
        self.assertEqual([(r['code'], r['malware']) for r in history], [(2, 2), (1, 3)])
        for record in history:
            self.assertEqual(set(record), {'code', 'finished_at', 'malware'})
            self.assertTrue(record['finished_at'].endswith('+00:00'))

    def test_history_keeps_only_the_latest_fifty_runs_in_order(self):
        self.schedule.configure(self.config)
        for count in range(1, 53):
            self.scan_report(1, [], filters={'malware': count})
        self.assertEqual([r['malware'] for r in self.history()], list(range(3, 53)))

    def test_refuses_to_overwrite_unrelated_agent(self):
        self.schedule.configure(self.config)
        self.schedule.plist.parent.mkdir()
        self.schedule.plist.write_text('not a depwatcher plist')
        with self.assertRaises(ValueError):
            self.schedule.enable()
        self.assertEqual(self.schedule.plist.read_text(), 'not a depwatcher plist')
