---
name: depwatch-coverage-audit
description: Validate DepWatcher's test coverage for an exact revision, inventory missing lines and branch outcomes, and hand prioritized behavioral gaps to a test author.
---

# Audit test coverage

Use for “why is coverage low?”, a Codecov change, or choosing what to test next. This is an evidence task: do not edit tests, file issues, publish or change a gate. Follow the [verification contract](../depwatch-verification/SKILL.md). A badge is a pointer, not a measurement of malware detection.

## Establish the baseline

1. Record the requested ref and full SHA, event, workflow/run URL, OS, Python and coverage.py versions, test command, result and skips. For CI, inspect `ci.yml` **at that SHA**. Use the `python-coverage` artifact from its successful Ubuntu `Verify` job. Confirm the run's `head_sha`, branch and event; on a PR distinguish its head from the merge ref tested by checkout. Don't substitute a PR report for a missing `master` run.
2. Save the named artifact to a fresh directory: `report_dir=$(mktemp -d)`, then `gh run download "$RUN_ID" --name python-coverage --dir "$report_dir"` from the repo, with `RUN_ID` set to the verified run. Read `$report_dir/coverage.xml`: `lines-valid - lines-covered` is the missing statement count; `branches-valid - branches-covered` is the missing branch-outcome count. Resolve class `filename` against `<source>`. Enumerate zero-hit line numbers and `missing-branches` destinations, including `exit`. Compare the module inventory against the tracked Python files in `src/depwatcher` at the tested revision, including modules never imported by a test.
3. If exact arcs are absent or a local baseline is needed, use a clean checkout with locked dependencies and a fresh data file. Run the following from the repo root in an authorized test environment, not against user projects. For native GUI tests use the documented desktop checks and report those results separately.

   ```sh
   covdir=$(mktemp -d)
   export COVERAGE_FILE="$covdir/.coverage"
   uv run --locked coverage run -m unittest discover -s tests &&
     uv run --locked coverage report -m &&
     uv run --locked coverage json -o "$covdir/coverage.json"
   ```

   In coverage.py JSON, inspect `meta.branch_coverage`, `totals`, and each file's `missing_lines` and `missing_branches` pairs. A negative destination denotes an exit, not a source line to test. For every uncovered file list statement ranges and branches (or attach the complete file-by-file inventory and show its highest-risk entries). Check for absent modules, disabled branch measurement, missing jobs, skips, stale data and new exclusions before comparing percentages. Mark incomplete evidence explicitly. Codecov, Cobertura line rate and coverage.py's combined percentage are different metrics. Never average platform percentages or combine XML reports with `coverage combine`: same-revision compatible raw coverage.py data is needed for the cross-platform gate in #18.

For an upstream `master` push, inspect `native-coverage.yml` at the tested SHA. Its run calls the Ubuntu build/verify workflow and also produces the native union. For a separate maintainer-authorized measurement, dispatch `gh workflow run native-coverage.yml --ref master`; this does not publish a release. Neither path runs on PRs. Download `combined-coverage-<full SHA>` from the matching run; the JSON lists exact missing lines and arcs. A failing threshold still leaves the combined report when all three test jobs succeeded and the report was saved. A failed native test or missing runner is a failed measurement, not a zero-coverage or clean result.

If an open upstream PR needs macOS evidence for its patch check, wait for a signed head and the owner's exact-head project reviewer PASS. From the trusted workflow on `master`, dispatch `gh workflow run reviewed-pr-coverage.yml --ref master -f pr=NUMBER -f sha=FULL_HEAD_SHA`. This adds a macOS measurement to that PR only; it does not establish combined project coverage. A changed head needs a new review and dispatch.

This supplement runs trusted master tests against only the reviewed package sources. A second runner rebuilds the XML from raw branch data and checks the full Git inventory. A `workflow_run` publisher on the default branch accepts only the successful validation job's immutable artifact ID for that exact run attempt. It rechecks the signed head and review, then uses the same `CODECOV_TOKEN` as normal CI. No PR code executes in the publisher. No extra Environment or token is required. If master or the PR moves before publication, start a new measurement; never bypass the patch check.

## Turn missing outcomes into work

Read each candidate's code, public caller and nearest tests. A red line proves it was not measured in this run, **not** that the product is broken. Group arcs that a single user scenario should exercise. Prioritize missed malware warnings, false clean results, partial OSV evidence and lost alerts before parser edge cases or cosmetic progress output. Separate native-only paths from logic testable portably. Identify an actual OS/GUI requirement rather than faking its success on Ubuntu. Classify each candidate as **actionable**, **needs platform evidence** or **needs investigation**; do not add exclusions for the last category.

Return the baseline, raw missing counts, complete inventory location and a ranked handoff. Use one row per distinct behavior:

`priority | SHA + module:symbol + missing lines/arc | input and observable risk | public assertion + counterexample | target test/selector | platform`

For example: if a missing branch handles failure to persist a malware alert, drive a scan with an inert known finding and a failing local store. Check the warning **and** that the exit status and JSON still report malware. The control is a healthy store. Confirm that the branch is actually missing at the audited SHA before assigning it. Hand the top actionable row to [coverage tests](../depwatch-coverage-tests/SKILL.md). Never state “100%” unless the required platform evidence shows zero missing statements **and** zero missing branch outcomes.
