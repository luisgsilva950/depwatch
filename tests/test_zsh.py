import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[1] / 'src/depwatcher/depwatcher.plugin.zsh'
ZSH = '/bin/zsh' if sys.platform == 'darwin' else shutil.which('zsh')


@unittest.skipUnless(ZSH, 'requires Zsh; exercised on the native macOS runner')
class ZshPlugin(unittest.TestCase):
    def test_only_interactive_shells_read_pending_alerts_without_acknowledging(self):
        with tempfile.TemporaryDirectory() as tmp:
            cli = Path(tmp, 'depwatcher')
            cli.write_text('#!/bin/sh\nprintf "arg:%s\\n" "$@"\n')
            cli.chmod(0o700)
            env = {'HOME': tmp, 'ZDOTDIR': tmp, 'PATH': tmp, 'TERM': 'dumb'}
            for flags, expected in [('-dfc', ''), ('-dfic', 'arg:alerts\narg:--quiet\n')]:
                with self.subTest(flags=flags):
                    result = subprocess.run(
                        [ZSH, flags, 'source "$1"', 'plugin-test', os.fspath(PLUGIN)],
                        env=env,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        check=True,
                        timeout=5,
                    )
                    self.assertEqual(result.stdout, '')
                    self.assertEqual(result.stderr, expected)
