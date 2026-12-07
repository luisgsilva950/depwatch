import io
import plistlib
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from depwatcher import schedule_cli
from depwatcher.cli import main


class BackgroundMenuTests(unittest.TestCase):
    def invoke(self, run):
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(sys, 'platform', 'darwin'),
            patch.object(schedule_cli.os, 'getuid', return_value=501, create=True),
            patch.object(schedule_cli.subprocess, 'run', side_effect=run),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = main(['menubar', '--background'])
        return code, err.getvalue()

    def test_non_macos_cli_rejects_background_launch(self):
        diagnostic = io.StringIO()
        with (
            patch.object(sys, 'platform', 'linux'),
            patch.object(
                schedule_cli.subprocess, 'run', side_effect=AssertionError('unexpected job')
            ),
            redirect_stderr(diagnostic),
            self.assertRaises(SystemExit) as error,
        ):
            main(['menubar', '--background'])
        self.assertEqual(error.exception.code, 2)
        self.assertIn('require macOS', diagnostic.getvalue())

    def test_foreground_launch_reports_unavailable_menu_dependency(self):
        diagnostic = io.StringIO()
        with (
            patch.object(sys, 'platform', 'darwin'),
            patch.dict(sys.modules, {'depwatcher.menubar': None}),
            redirect_stderr(diagnostic),
        ):
            self.assertEqual(main(['menubar']), 2)
        self.assertIn('depwatcher.menubar', diagnostic.getvalue())

    def test_reuses_a_running_menu_without_restarting_it(self):
        calls = []

        def run(args, **kwargs):
            calls.append(args[1:])
            return subprocess.CompletedProcess(args, 0)

        self.assertEqual(self.invoke(run), (0, ''))
        self.assertEqual(calls, [['kickstart', 'gui/501/io.depwatcher.menubar']])

    def test_first_launch_uses_the_same_install_and_no_recurring_job(self):
        results = iter([1, 0, 0])
        jobs = []

        def run(args, **kwargs):
            if args[1] == 'bootstrap':
                jobs.append(plistlib.loads(Path(args[-1]).read_bytes()))
            return subprocess.CompletedProcess(args, next(results), '', '')

        self.assertEqual(self.invoke(run), (0, ''))
        self.assertEqual(
            jobs,
            [
                {
                    'Label': 'io.depwatcher.menubar',
                    'ProgramArguments': [
                        str(Path(sys.executable).with_name('depwatcher')),
                        'menubar',
                    ],
                }
            ],
        )

    def test_concurrent_registration_succeeds_if_the_menu_can_be_started(self):
        def run(args, **kwargs):
            if args[1] == 'bootstrap':
                return subprocess.CompletedProcess(args, 5, '', 'label already registered')
            return next(kickstarts)

        kickstarts = iter(
            [
                subprocess.CompletedProcess([], 1, '', 'not found'),
                subprocess.CompletedProcess([], 0),
            ]
        )
        self.assertEqual(self.invoke(run), (0, ''))

    def test_missing_gui_session_reports_failure(self):
        code, error = self.invoke(
            lambda args, **kw: subprocess.CompletedProcess(args, 1, '', 'No GUI')
        )
        self.assertEqual(code, 2)
        self.assertIn('No GUI', error)
