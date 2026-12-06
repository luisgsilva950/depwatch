---
name: conventional-commits
description: Use when splitting changes into commits, writing or reviewing commit messages, or choosing a squash title in DepWatcher.
---

Use [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/). Write an English subject in the form `type(scope): description`; omit `(scope)` when it adds no information. Use a concrete verb and describe one independently reviewable change.

- `feat` adds a capability; `fix` corrects behavior. Other allowed types: `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `style`, `revert`.
- A scope, when present, is a lowercase component name such as `menubar` or `osv`.
- For a breaking change, add `!` before the colon and explain migration in a `BREAKING CHANGE:` footer. Separate the subject, body, and footer blocks with blank lines.
- Examples: `feat(scan): read Bundler lockfiles`; `fix(osv): preserve incomplete scan status`; `docs: refresh the menu bar screenshots`.
- Prefer rebase merges, or squash with a conforming title; default `Merge …`, `Revert "…"`, and `fixup! …` subjects do not pass. Use `revert(scope): …` for a permanent revert.

With no custom hooks already in use, enable the local check with `git config --local core.hooksPath .githooks`. If there are existing hooks, chain `.githooks/commit-msg "$1"` from the active commit-msg hook instead of replacing the hook path. Existing history through `7eae1d52a1` is exempt; never reword it to satisfy this policy. To validate a proposed change in a full checkout, run `scripts/check-commits origin/<base>..HEAD`. CI checks the complete range against the PR base, or against the default branch for feature pushes. Pushes to the default branch check commits introduced since its previous tip. To prevent merging on failure, maintainers must require the **Conventional commit subjects** status check on the target branch.
