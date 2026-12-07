import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/check-profiles'
SHIP = 'depwatcher-ship'
PRODUCT = 'depwatcher-product'
REVIEWER = 'depwatcher-code-reviewer'
ENGINEER = 'depwatcher-engineer'


class ProjectProfileTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.roles = self.root / '.agents/roles'
        self.roles.mkdir(parents=True)
        self.link = self.root / '.omp/agents'
        self.link.parent.mkdir()
        try:
            self.link.symlink_to('../.agents/roles', target_is_directory=True)
        except OSError as exc:
            if os.name == 'nt' and exc.winerror == 1314:
                self.skipTest('Directory symlinks require Windows developer mode or privilege')
            raise
        self.role(SHIP, ['task'], spawns=[PRODUCT, ENGINEER, REVIEWER])
        self.role(PRODUCT, ['read', 'grep'])
        self.role(REVIEWER, ['read', 'bash'])
        self.role(ENGINEER, ['read', 'edit'])

    def role(self, stem, tools, **extra):
        profile = {'name': stem, 'tools': tools, **extra}
        (self.roles / f'{stem}.md').write_text(
            f'---\n{yaml.safe_dump(profile)}---\nUnparsed body: [\n', encoding='utf-8'
        )

    def check(self, valid=False):
        result = subprocess.run(
            [sys.executable, SCRIPT], cwd=self.root, capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0 if valid else 1, result.stderr)
        self.assertNotIn('Traceback', result.stderr)

    def test_all_ship_handoffs_require_explicit_grants(self):
        self.check(valid=True)
        self.role(SHIP, ['task'])
        self.check()

    def test_copy_and_redirect_are_not_canonical_discovery(self):
        self.link.unlink()
        self.link.mkdir()
        self.check()
        self.link.rmdir()
        self.link.symlink_to('../.agents', target_is_directory=True)
        self.check()

    def test_name_cannot_shadow_another_role_or_escape_namespace(self):
        self.role('depwatcher-other', ['read'], name=PRODUCT)
        self.check()
        (self.roles / 'depwatcher-other.md').unlink()
        self.role('product', ['read'])
        self.check()

    def test_missing_handoff_role(self):
        (self.roles / f'{ENGINEER}.md').unlink()
        self.check()

    def test_undeclared_or_unreachable_handoff(self):
        other = 'depwatcher-explorer'
        self.role(other, ['read'])
        for spawns in ([PRODUCT, ENGINEER], [PRODUCT, ENGINEER, REVIEWER, other]):
            with self.subTest(spawns=spawns):
                self.role(SHIP, ['task'], spawns=spawns)
                self.check()
        self.role(SHIP, ['read'], spawns=[PRODUCT, ENGINEER, REVIEWER])
        self.check()

    def test_other_roles_resolve_spawn_names_case_sensitively(self):
        coordinator = 'depwatcher-coordinator'
        self.role(coordinator, ['task'], spawns=[ENGINEER])
        self.check(valid=True)
        for target in (ENGINEER.upper(), 'depwatcher-missing'):
            with self.subTest(target=target):
                self.role(coordinator, ['task'], spawns=[target])
                self.check()

    def test_tools_must_be_explicit_unique_project_names(self):
        for tools in (None, [], 'read', ['read', 'read'], ['reed'], [{'read': True}]):
            with self.subTest(tools=tools):
                self.role(ENGINEER, tools)
                self.check()

    def test_product_and_reviewer_capability_escalation(self):
        for stem, base, escalation in (
            (PRODUCT, ['read'], 'bash'),
            (PRODUCT, ['read'], 'write'),
            (REVIEWER, ['read', 'bash'], 'edit'),
            (REVIEWER, ['read', 'bash'], 'task'),
            (REVIEWER, ['read', 'bash'], 'approve'),
        ):
            with self.subTest(stem=stem, escalation=escalation):
                self.role(stem, [*base, escalation])
                self.check()
                self.role(stem, base)

    def test_ambiguous_or_malformed_frontmatter(self):
        path = self.roles / f'{PRODUCT}.md'
        for header in (
            f'name: {PRODUCT}\ntools: [bash]\ntools: [read]\n---',
            f'name: {PRODUCT}\ntools: [read\n---',
            f'name: {PRODUCT}\ntools: [read]',
            '[read]\n---',
        ):
            with self.subTest(header=header):
                path.write_text(f'---\n{header}\n', encoding='utf-8')
                self.check()
