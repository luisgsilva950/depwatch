---
name: depwatch-coverage-tests
description: Implement focused DepWatcher behavior tests for measured missing statements or branch outcomes, then demonstrate the selected gap closed without hiding others.
---

# Cover one observed behavior

Start with one actionable row from [coverage audit](../depwatch-coverage-audit/SKILL.md) and the [verification contract](../depwatch-verification/SKILL.md). Record the source SHA, exact missing lines or branch destinations, target platform, public entry point, expected result and counterexample. If the source changed, remap the row before writing a test. If no measurement exists, audit first. Never infer expected behavior from the coverage report alone.

1. Read the public contract, caller and neighboring `unittest` cases. Choose the smallest real entry point whose output would distinguish correct behavior from a plausible bug. Extend an existing test where the added case belongs; otherwise add a named case beside its peers. Use subtests only when cases share the same contract. Name the user-visible failure the test prevents.
2. Capture a **focused baseline** on the unchanged source/test selection before adding the new method. Run the owning test module with branch coverage in a fresh data file; do not compare a single-module run to full-suite totals. Add an inert input that reaches the missing outcome and a contrasting control where it matters. For malware findings use exact synthetic OSV coordinates/IDs and the project's controlled transport, never a flagged package, live registry, executed manifest or global user configuration. Use a temporary store/home, controlled clock or process boundary only as required. Never mock the function under test or assert only a mock call or a line hit.
3. Assert the outcome a consumer relies on: finding identity, dependency path, exit status, JSON completeness, persisted unread state or visible warning. For example, for a store failure during a malware scan, assert malware remains in stdout JSON, the malware exit status survives, and stderr says persistence failed. A successful test on existing correct code is expected. If the assertion instead exposes a defect, report the failing reproducer; don't silently change the contract or fix production code in a tests-only assignment. Mission roles still obey their coordinator's phase and frozen expectations.
4. Repeat the **same** selection and environment with only the new tests added. From the root, set `MODULE` to the owning test module (for example `test_cli`) and `REPORT_DIR` to a fresh temporary directory for each run:

   ```sh
   export COVERAGE_FILE="$REPORT_DIR/.coverage"
   uv run --locked coverage run -m unittest discover -s tests -p "$MODULE.py" &&
     uv run --locked coverage json -o "$REPORT_DIR/coverage.json"
   ```

   Compare the target file's `missing_lines` and `missing_branches` pairs before/after. A line hit is insufficient if the assigned branch destination still appears. Spot any previously covered outcomes lost within the same selection. Run affected caller tests and the repo lint check; use full-project CI for project-wide totals. For native-only behavior require the target OS/session or mark it unverified. Don't lower thresholds, add `pragma: no cover`, omit modules, skip native tests, or switch off branch measurement. An existing exclusion or unreachable path needs a separate design decision, not a passing test manufactured for it.

Return: gap ID and SHA, test selector, setup and assertion, check commands/results, exact lines/arcs removed or still missing, platform and unverified remainder. If the intended branch stayed missing, investigate or report it open. Claim a project-wide percentage only from comparable project-wide evidence.
