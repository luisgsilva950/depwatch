# Repository instructions

Before creating a commit or proposing a squash title, follow [the Conventional Commits skill](.agents/skills/conventional-commits/SKILL.md). Use it for every change, including documentation, automation, and releases. Keep unrelated changes out of the commit. Do not bypass a failing commit check.

Apply this policy to new commits only. Never rewrite published history to retrofit commit messages.

## Working on DepWatcher

Read the affected code, its callers, and the relevant tests before changing behavior. Prefer a direct implementation. Add a dependency or abstraction only when you can name the current problem it solves.

Respond in the contributor's language. Use English for repository documentation, issues, and commit subjects. Keep credentials, private package names, and unredacted user paths out of public artifacts.

Read the skill that matches the change:

- Scan inputs, OSV lookups, filters, and exit codes: [Scanner contracts](.agents/skills/depwatch-scanner/SKILL.md).
- CLI output, menu bar, security news, and README media: [User interfaces](.agents/skills/depwatch-surfaces/SKILL.md).
- Tests, CI, coverage, and platform support: [Verification](.agents/skills/depwatch-verification/SKILL.md).
- Versions, tags, PyPI, and Homebrew: [Releases](.agents/skills/depwatch-release/SKILL.md).

Before opening an issue, check open and closed issues for overlap. An issue defines intended behavior, not shipped functionality. When claiming support, identify the version, platform, and check that demonstrated it.
