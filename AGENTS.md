# Repository instructions

Use [Conventional Commits](.agents/skills/conventional-commits/SKILL.md) for new commits and squash titles. Keep unrelated work separate; never rewrite published history to retrofit a subject.

## Working on DepWatcher

Read the affected code, its callers, and the relevant tests before changing behavior. Prefer a direct implementation. Add a dependency or abstraction only when you can name the current problem it solves.

Respond in the contributor's language. Use English for repository documentation, issues, and commit subjects. Keep credentials, private package names, and unredacted user paths out of public artifacts.

Read the skill that matches the change:

- Scan inputs, OSV lookups, filters, and exit codes: [Scanner contracts](.agents/skills/depwatch-scanner/SKILL.md).
- CLI output, menu bar, security news, and README media: [User interfaces](.agents/skills/depwatch-surfaces/SKILL.md).
- Tests, CI, coverage, and platform support: [Verification](.agents/skills/depwatch-verification/SKILL.md).
- Audit test coverage and prioritize missed behaviors: [Coverage audit](.agents/skills/depwatch-coverage-audit/SKILL.md). Use this before assigning gaps or reviewing coverage claims.
- Turn a measured gap into a regression test: [Coverage tests](.agents/skills/depwatch-coverage-tests/SKILL.md). Supply the audit row when assigning the work.
- Versions, tags, PyPI, and Homebrew: [Releases](.agents/skills/depwatch-release/SKILL.md).

Before opening an issue, check open and closed issues for overlap. An issue defines intended behavior, not shipped functionality. When claiming support, identify the version, platform, and check that demonstrated it.

## Shipping implementations

Route new implementations through [`depwatcher-ship`](.agents/roles/depwatcher-ship.md). Local implementation does not authorize publication. Use the separate [OSV mission](docs/mission.md) only when requested; audit-only and local missions do not write to GitHub.
