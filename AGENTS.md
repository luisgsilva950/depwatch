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
- Audit test coverage and prioritize missed behaviors: [Coverage audit](.agents/skills/depwatch-coverage-audit/SKILL.md). Use this before assigning gaps or reviewing coverage claims.
- Turn a measured gap into a regression test: [Coverage tests](.agents/skills/depwatch-coverage-tests/SKILL.md). Supply the audit row when assigning the work.
- Versions, tags, PyPI, and Homebrew: [Releases](.agents/skills/depwatch-release/SKILL.md).

Before opening an issue, check open and closed issues for overlap. An issue defines intended behavior, not shipped functionality. When claiming support, identify the version, platform, and check that demonstrated it.

## Shipping implementations

Route each new implementation through [`depwatcher-ship`](.agents/roles/depwatcher-ship.md): `depwatcher-product` defines the observable acceptance criteria, `depwatcher-engineer` implements them, and product checks the result. Local implementation alone does not authorize publication. When asked to ship, open or reuse a ready PR, have `depwatcher-code-reviewer` review its exact head, and merge into the upstream default branch only after checks and required approvals pass. Report the confirmed PR and merge commit, not just a pushed branch.

In OMP, delegate the request to `depwatcher-ship`, or start it from a trusted checkout with `omp --agent-name depwatcher-ship --append-system-prompt .agents/roles/depwatcher-ship.md 'Ship: <requested change>'`. The OSV discovery mission below retains its dedicated entry point.

## Reviewing the OSV malware mission

Use the [maintainer mission loop](docs/mission.md) to evaluate OSV malware detection. Project agent names must begin with `depwatcher-`. Explorer and coordinator may file distinct evidenced issues in delivery mode. The coordinator assigns an issue to the engineer, independently validates the resulting PR and merges only its reviewed, passing revision. Local and audit-only sessions do not write to GitHub.

Edit the canonical agent profiles in [`.agents/roles/`](.agents/roles/). `.omp/agents` points to that directory for native discovery; do not maintain a second copy.
