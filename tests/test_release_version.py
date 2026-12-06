import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/release-version'


@unittest.skipIf(sys.version_info < (3, 11), 'release tooling runs on Python 3.11+')
class ReleaseVersionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git('init', '-q', '-b', 'master')
        self.git('config', 'user.name', 'Release test')
        self.git('config', 'user.email', 'test@example.invalid')
        self.git('config', 'commit.gpgSign', 'false')
        self.series('0.5.0')
        self.commit('ci: publish releases')
        self.git('tag', 'v0.5.0')

    def git(self, *args):
        subprocess.run(['git', *args], cwd=self.root, check=True, capture_output=True)

    def commit(self, *paragraphs):
        args = [arg for paragraph in paragraphs for arg in ('-m', paragraph)]
        self.git('commit', '--allow-empty', *args)

    def series(self, version):
        (self.root / 'pyproject.toml').write_text(f'[project]\nversion = "{version}"\n')
        self.git('add', 'pyproject.toml')

    def version(self):
        return subprocess.check_output([sys.executable, SCRIPT], cwd=self.root, text=True).strip()

    def test_squash_rebase_and_graduation(self):
        self.assertEqual(self.version(), '0.5.0')
        self.commit('docs: document feat: syntax')
        self.assertEqual(self.version(), '0.5.1')
        self.commit('feat(cli): list projects (#42)')
        self.assertEqual(self.version(), '0.6.0')
        self.commit('fix(cli)!: remove a flag')
        self.assertEqual(self.version(), '0.7.0')
        self.series('1.0.0')
        self.commit('chore: graduate to stable')
        self.assertEqual(self.version(), '1.0.0')
        self.commit('fix: reject invalid input', 'BREAKING CHANGE: remove old input syntax')
        self.assertEqual(self.version(), '2.0.0')
        self.commit('feat: add filters')
        self.commit('fix: handle missing arguments')
        self.assertEqual(self.version(), '2.1.1')
        self.commit('refactor!: change the schema')
        self.assertEqual(self.version(), '3.0.0')

    def test_merge_uses_strongest_change_once(self):
        self.series('1.0.0')
        self.commit('chore: graduate to stable')
        self.git('switch', '-c', 'feature')
        self.commit('feat: add scanner')
        self.commit('fix: change defaults', 'BREAKING-CHANGE: replace old defaults')
        self.git('switch', 'master')
        self.git('merge', '--no-ff', 'feature', '-m', 'Merge pull request #10', '-m', 'fix: scan')
        self.assertEqual(self.version(), '2.0.0')
        self.git('switch', '-c', 'another')
        self.commit('fix: prepare support')
        self.git('switch', 'master')
        self.git('merge', '--no-ff', 'another', '-m', 'Merge pull request #11', '-m', 'feat: scan')
        self.assertEqual(self.version(), '2.1.0')
