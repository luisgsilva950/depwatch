---
name: depwatch-verification
description: Use when changing tests, coverage gates, CI jobs, or platform support claims.
---

Start with the changed behavior and its callers. Use the project's locked tools and controlled OSV and resolver responses. Assert observable outcomes, not just that code ran. Report what passed, failed, was skipped, or was not exercised.

Use the exact-commit native coverage gate for #18; a single-platform report cannot stand in for a missing runner. Do not round up or exclude modules. `tests/test_zsh.py` exercises actual shell startup separately from Python coverage. Neither code coverage nor shell checks measure how many malicious packages the scanner detects.

Verify claims on the named platform. For Windows (#17), install the built wheel in a clean environment and run the installed CLI in native PowerShell, not WSL. Check paths with spaces and accents, redirected JSON, exit codes, and persisted alerts. For the macOS menu, a skipped GUI test does not demonstrate that the shield, actions, or chart work. A passing commit-subject workflow does not establish that scanner tests or release checks passed.
