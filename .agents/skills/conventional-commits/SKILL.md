---
name: conventional-commits
description: Use when splitting changes into commits, writing or reviewing commit messages, or choosing a squash title in DepWatcher.
---

Use [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/). Write an English subject in the form `type(scope): description`; omit `(scope)` when it adds no information. Use a concrete verb and describe one independently reviewable change.

- Choose `feat` for a new capability and `fix` for corrected behavior. Use an informative component scope.
- For a breaking change, add `!` before the colon and explain migration in a `BREAKING CHANGE:` footer. Separate the subject, body, and footer blocks with blank lines.
- Prefer rebase or squash with a conforming title. Use `revert` for a permanent revert.

Validate the range with `scripts/check-commits origin/<base>..HEAD`. Enable `.githooks` only when no custom hook path is in use; otherwise chain its `commit-msg` from the active hook. Do not rewrite published history. Local hooks do not replace a required check on the protected branch.
