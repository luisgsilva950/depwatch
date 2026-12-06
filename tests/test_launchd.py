"""Opt-in macOS integration: no production paths, labels, targets, or OSV requests."""

import json
import os
import plistlib
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from importlib import import_module
from pathlib import Path


@unittest.skipUnless(
    sys.platform == 'darwin' and os.environ.get('DEPWATCH_TEST_LAUNCHD') == '1',
    'requires a logged-in macOS test session',
)
class LaunchdIntegration(unittest.TestCase):
    def test_isolated_agent_publishes_report_and_disables(self):
        schedule_class = import_module('depwatcher.scheduler').Schedule
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            label = 'io.depwatcher.test.' + uuid.uuid4().hex
            exe = root / 'depwatcher-test'
            kwargs = dict(
                state_dir=str(root / 'state'),
                launch_agents_dir=str(root / 'agents'),
                label=label,
                executable=str(exe),
            )
            sched = schedule_class(**kwargs)
            # Only the wrapper's service identity and state paths differ from production.
            real = str(Path(sys.executable).with_name('depwatcher'))
            exe.write_text(
                f'#!{sys.executable}\nimport sys, os\nfrom depwatcher.scheduler import Schedule\nif sys.argv[1:] == ["schedule", "run"]:\n    sys.exit(Schedule(**{kwargs!r}).run())\nos.execv({real!r}, [{real!r}, *sys.argv[1:]])\n'
            )
            exe.chmod(0o700)
            target = root / 'test project'
            target.mkdir()
            (target / 'package-lock.json').write_text('{"lockfileVersion":3,"packages":{"":{}}}')
            config = dict(path=str(target), interval=60, types=[], severities=[], tree=False)
            sched.configure(config)
            self.assertFalse(sched.status()['loaded'])
            try:
                sched.enable()
                sched.enable()
                self.assertTrue(sched.status()['loaded'])
                sched.configure({**config, 'interval': 120})
                self.assertEqual(plistlib.loads(sched.plist.read_bytes())['StartInterval'], 120)
                subprocess.run(
                    ['/bin/launchctl', 'kickstart', sched.service], check=True, timeout=20
                )
                deadline = time.monotonic() + 25
                while not sched.last.exists() and time.monotonic() < deadline:
                    time.sleep(0.2)
                state = sched.status()
                self.assertIsNotNone(state['last'], state)
                self.assertEqual(state['last']['code'], 0)
                self.assertTrue(json.loads(sched.report.read_bytes())['coverage']['complete'])
            finally:
                sched.disable()
            sched.disable()
            state = sched.status()
            self.assertFalse(state['loaded'] or state['enabled'])
            self.assertEqual(state['config']['interval'], 120)
