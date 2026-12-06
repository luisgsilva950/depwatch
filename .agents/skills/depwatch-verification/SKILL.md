---
name: depwatch-verification
description: Use when changing tests, coverage gates, CI jobs, or platform support claims.
---

Start with the changed behavior and its callers. Use the project's locked tools and controlled OSV and resolver responses. Assert observable outcomes, not just that code ran. Report what passed, failed, was skipped, or was not exercised.

The coverage requirement (#18) is zero missing executable lines and zero missing branch outcomes across first-party Python code, including modules never imported by a test. Combine required jobs for the same commit; missing platform data must not pass. Do not round up or exclude platform modules to hit the threshold. Exercise the Zsh plugin with functional checks, separately from Python coverage. Do not confuse test coverage with the scanner's dependency coverage.

Verify claims on the named platform. For Windows (#17), install the built wheel in a clean environment and run the installed CLI in native PowerShell, not WSL. Check paths with spaces and accents, redirected JSON, exit codes, and persisted alerts. For the macOS menu, a skipped GUI test does not demonstrate that the shield, actions, or chart work. A passing commit-subject workflow does not establish that scanner tests or release checks passed.
