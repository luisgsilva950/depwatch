<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/depwatch-dark.svg">
    <img src="src/depwatcher/depwatch.svg" width="128" height="128" alt="DepWatcher shield with an eye">
  </picture>
</p>

# DepWatcher

DepWatcher scans Python, JavaScript and Ruby dependencies for [known malware and vulnerabilities](https://osv.dev/). Use the CLI to trace a finding back to a dependency. On macOS, the shield-and-eye menu shows the latest scan and lets you schedule the next one.

[Run your first scan](#first-scan) · [Interpret a result](#exit-codes-and-ci) · [Open the macOS menu](#macos-menu-bar-and-scheduled-scans)

DepWatcher looks up advisories, not package contents. **“No known malware” is not a safety verdict.** Check whether the scan was complete before acting on the count.

## Support and roadmap

| Area | ✅ Supported on `master` | 🔜 Planned |
|---|---|---|
| [Scan inputs](#what-gets-checked) | Python (requirements files, Pipenv, Poetry, uv), JavaScript (npm, pnpm) and Ruby (Bundler) | Yarn Classic and modern Yarn ([#12](https://github.com/luisgsilva950/depwatcher/issues/12)) |
| Scanner CLI | Linux and macOS, tested in CI | Native Windows with PowerShell ([#17](https://github.com/luisgsilva950/depwatcher/issues/17)) |
| Installation | [Homebrew on Apple silicon](#homebrew-on-apple-silicon), or from a checkout with `uv tool install .` or `pipx install .` | PyPI distribution ([#6](https://github.com/luisgsilva950/depwatcher/issues/6)) |

## First scan

From a checkout, run the included [npm lockfile](tests/fixtures/monorepo/frontend/package-lock.json) with Python 3.10+ and [uv](https://docs.astral.sh/uv/). No global install or `npm install` is needed:

```sh
git clone https://github.com/luisgsilva950/depwatcher.git
cd depwatcher
uv run --locked depwatcher scan --tree tests/fixtures/monorepo/frontend/package-lock.json
```

<img src="docs/images/v0.4.0/scan-complete.png" width="800" alt="Terminal scan: demo-leaf appears under demo-left and demo-right. All three OSV lookups completed and the command returned 0.">

The screenshot uses the same lockfile, with progress redirected to `scan.log`. There are **four occurrences but only three lookups**: both parents use `demo-leaf@2.0.0`. OSV returned no advisories in this run; future results can change.

For a `depwatcher` command on your `PATH`, run `uv tool install .` (or `pipx install .`) from the checkout. If needed, run `uv tool update-shell` and open a new terminal. PyPI publication is tracked in [#6](https://github.com/luisgsilva950/depwatcher/issues/6).

### Homebrew on Apple silicon

This repository also serves as the Homebrew tap. Register it once, then install the formula:

```sh
brew tap luisgsilva950/depwatcher https://github.com/luisgsilva950/depwatcher.git
brew install luisgsilva950/depwatcher/depwatcher
depwatcher --version
```

The formula installs the release wheel and its pinned dependencies in a private Python environment. Recurring scans start disabled. The tap tests the scanner and menu-bar startup on macOS 26 (Apple silicon).

To upgrade, run `brew update`, then `brew upgrade depwatcher`. If you enabled a schedule with the **0.5.1 Homebrew formula**, run `brew depwatcher-migrate-schedule` once after `brew update`, ideally before upgrading. Run it as the user who owns the schedule. If Homebrew asks you to trust the command, use `brew trust --command luisgsilva950/depwatcher/depwatcher-migrate-schedule`. It updates the saved executable path and reloads the agent if it was loaded. You can also use it after cleanup to repair a stale 0.5.1 path. If a scan is running, retry when it finishes.

Schedules enabled with the 0.5.2 formula or later use Homebrew’s stable `opt` path. They can stay enabled across upgrades and cleanup. To uninstall, run `depwatcher schedule disable` before `brew uninstall depwatcher`, then `brew untap luisgsilva950/depwatcher`. Disabling the schedule preserves settings, alerts and history.

### Upgrading from Depwatch 0.4.x

Version 0.5.0 renames the distribution and command to `depwatcher`. Install from the checkout as above and update scripts and shell hooks to call `depwatcher`. Existing alerts, settings and scan history use the same storage locations. Some screenshots show the previous name.

If recurring scans were enabled on macOS, run `depwatcher schedule disable` followed by `depwatcher schedule enable` from the new installation. This rewrites the saved LaunchAgent with the new executable and keeps the configured target and interval.

## Scan your project

```sh
depwatcher scan                                  # Search the current directory recursively
depwatcher scan ~/projects/my-app --tree         # Show where each dependency came from
depwatcher scan requirements-prod.txt            # Scan one manifest, not its siblings
depwatcher scan --type malware
depwatcher scan --type vulnerability --severity high --severity critical
depwatcher scan --format json > report.json 2> scan.log
```

`malware` selects OSV IDs starting with `MAL-`; `vulnerability` selects other advisories, even those without a CVE. Severity is an **exact** level: `none`, `low`, `medium`, `high`, `critical` or `unknown`. Repeated levels match any listed level; combining a type and a severity requires both. A severity filter fetches advisory details and uses `unknown` when no usable rating exists.

**Filters change what you see, not the exit code or malware alerts.** The same advisory in two package installations counts as two finding occurrences. A filtered report includes `filters.total` and `filters.malware` so you can see the counts before filtering.

### Exit codes and CI

| Exit | Meaning | What to do |
|---:|---|---|
| `0` | Coverage complete; no known malware found. Other advisories may still be present. | Inspect `findings` if your policy also gates on vulnerabilities. |
| `1` | Coverage complete; at least one known malware occurrence. | Review the affected project, dependency path and OSV record. |
| `2` | Coverage incomplete, **even if malware was found**. Includes no supported manifests. | Review findings first, then inspect `coverage.skipped` and `errors`. |

With `--format json`, stdout is a single JSON document (`schema_version: 1`); progress stays on stderr. `projects` describes the inputs, analysis environment and occurrence counts. `--tree` adds nodes and edges. `findings` contains the advisory ID, link, package version, project, occurrence and dependency path when known. `coverage` records successful lookups and gaps. A failed lookup is not an empty result.

**What an incomplete scan looks like.** This demo lockfile points to an alternative registry. DepWatcher kept the dependency in the tree but did not send its name to OSV. Zero findings **and exit `2`** means the package was not checked.

<img src="docs/images/v0.4.0/scan-incomplete.png" width="800" alt="Terminal scan of demo-internal: the alternative registry is skipped, zero OSV lookups are made, coverage is incomplete, and the shell reports exit 2.">

<details>
<summary>See a complete scan with vulnerabilities but no known malware</summary>

![Terminal report showing four OSV advisories and their dependency paths for lodash 4.17.20](docs/images/v0.4.0/terminal-report.png)

This run returned `0` because coverage was complete and none of the four advisories was classified as malware. If your CI also rejects vulnerabilities, inspect the JSON findings rather than relying on the exit code alone.

</details>

### What gets checked?

| Input | What the tree represents | Important limit |
|---|---|---|
| Python `requirements.txt` and variants | A wheel-only resolution against public PyPI for DepWatcher's Python and platform, including local `-r` includes and `-c` constraints. | Not an inventory of the installed environment. No source builds. If resolution fails, known active public pins can still be checked. |
| Pipenv `Pipfile.lock` spec 6 | Exact public PyPI pins in default, develop and custom groups, including transitive pins. Markers are evaluated for the scanner environment. | The lockfile records neither roots nor dependency edges. Each group entry is a separate occurrence. Private, local and ambiguous active pins make the scan incomplete. |
| pnpm `pnpm-lock.yaml` format 9.0 | Workspace importers and transitive snapshots, including peer-qualified versions. | Only a matching public npm tarball URL verifies origin. Integrity-only entries, private tarballs, patches and unresolved links make coverage incomplete. |
| uv `uv.lock` v1 (revisions 0–5) | Workspace roots, locked groups and extras, and transitive public PyPI pins for the scanner environment. | Requires a locked workspace root. Private, direct and ambiguous dependencies make coverage incomplete. |
| Poetry `poetry.lock` formats 2.0 and 2.1 | Public PyPI pins and transitive dependencies for the scanner environment, across locked groups and extras. Format 2.1 preserves per-group occurrences and markers. | Format 2.0 lacks per-group resolution data. Without a sibling `pyproject.toml`, project roots are unknown. Private, direct and ambiguous active dependencies make coverage incomplete. |
| Bundler `Gemfile.lock` (Bundler 1, 2 and 4 text format) | Public RubyGems specs and locked dependency edges across listed platforms. | Git, path, private or ambiguous sources and unsupported entries make coverage incomplete. No Ruby code is evaluated. |
| npm `package-lock.json` v2/v3 | Package occurrences and edges recorded in the lockfile, including nested dependencies and workspaces. | Does not run npm or lifecycle scripts. A bundled package with no independently verifiable public source stays in the tree but is not sent to OSV. |

A directory scan skips locations such as `.git`, virtual environments and `node_modules`. A missing compatible public wheel is reported under `coverage.not_found`; that alone does not make coverage incomplete. Unknown active sources, resolver failures and failed OSV requests can.

Use `depwatcher scan --tree path/to/pnpm-lock.yaml` or scan its directory. DepWatcher reads the lockfile without invoking pnpm.

Use `depwatcher scan --tree path/to/uv.lock` or pass the workspace directory to inspect locked uv dependencies without installing them.

Use `depwatcher scan --tree path/to/poetry.lock` or pass the project directory. DepWatcher reads a sibling `pyproject.toml` for declared roots, extras and repository settings. It does not run Poetry or a build backend.

Use `depwatcher scan --tree path/to/Gemfile.lock` to inspect Bundler dependency paths.

Scan a Pipenv project with `depwatcher scan path/to/Pipfile.lock` or pass its directory for discovery. DepWatcher reads named indexes from `_meta.sources`. An entry without an index can be checked only when all declared sources identify public PyPI.

**Network and privacy:** The lockfile adapters read local files. Python resolution may download wheels or metadata from PyPI. DepWatcher sends public package ecosystems, names and versions to OSV, not local paths, manifests or the graph. Reports and progress logs **do** contain local paths and package names; review them before sharing.

## macOS menu bar and scheduled scans

Run `depwatcher menubar --background` in a logged-in macOS session to open the **shield with an eye** near the clock and get your terminal prompt back. You can close the terminal. Repeating the command reuses the background menu; select **Quit DepWatcher** from the menu to stop it. This command does not enable scans or install a login item.

For a foreground session (for example, to see diagnostics), use `depwatcher menubar` without the flag.

<img src="docs/images/v0.4.0/menubar-history.png" width="360" alt="DepWatcher shield with badge 2 above the open menu. The latest scan found malware; the chart distinguishes clean, incomplete, and failed runs.">

This menu uses **demo history**. The `2` beside the shield is the pending malware count, not the number of runs. A bar marked `^` is a lower bound; `×` means the run failed without a result.

On first use, select **Choose a project…**, pick a folder or manifest, and save. **Run scan now** starts one scan. Recurring scans stay off until you enable them in **Settings…**. Expand **Advanced** only if you need filters or dependency trees.

<img src="docs/images/v0.4.0/menubar-settings.png" width="448" alt="DepWatcher Settings with a project picker, scan interval, recurring scans control and collapsed Advanced options">

<details>
<summary>Watch a terminal scan and the menu bar launch</summary>

![Terminal recording: a dependency scan finishes and depwatcher menubar starts](docs/images/v0.4.0/terminal-menubar.gif)

</details>

The CLI and menu share one schedule per user:

```sh
depwatcher schedule set --every 6h -- scan "$HOME/projects/my-app" --type malware
depwatcher schedule run                  # Run once with the saved settings
depwatcher schedule status                # Show the last result and report location
depwatcher schedule enable                # Start recurring scans
depwatcher schedule disable               # Stop recurring scans; keep settings
```

### Expand the scan overview

Choose **Expand scan overview…** in the shield menu to open a resizable window. The header shows the latest verdict. The chart shows up to 50 scheduled runs for the configured target, oldest first. Scroll below it for the schedule interval, agent status, targets with pending alerts, and individual runs in reverse chronological order.

<img src="docs/images/overview/overview-history.png" width="680" alt="Expanded DepWatcher window showing sample-project, a five-run malware chart, an hourly schedule and pending alerts.">

**Refresh** rereads local status. You can leave this window open while using the menu, or close and reopen it. Alerts stay pending until you review them.

<details>
<summary>Overview before choosing a project</summary>

<img src="docs/images/overview/overview-empty.png" width="680" alt="First-use overview with no project configured and no scheduled runs recorded.">

</details>

### Read the run history

Open **History → Run details · oldest first** for timestamps and counts. In the v0.4.0 capture below, the 11:00 UTC scan found *at least two* malware occurrences; the 12:00 scan failed without producing a result. Neither means zero.

<img src="docs/images/v0.4.0/menubar-run-details.png" width="408" alt="Run details for eight demo scans: 11:00 UTC is incomplete with at least two malware occurrences, 12:00 failed, and 15:00 completed with two.">

The [History submenu](docs/images/v0.4.0/menubar-history-options.png) also opens the latest report and changes the chart range.

The menu chart shows the last 10, 25 or 50 scheduled runs for the selected target, including **Run scan now**. Bars count malware occurrences *before* filtering. An incomplete run shows only what was found; a failed run without a report is not a zero. One-off `depwatcher scan` commands can raise alerts but do not enter the chart.

Scheduling uses a per-user LaunchAgent, not cron. Intervals range from `1m` to `365d`. Closing the menu does not stop the schedule. It does not wake a sleeping Mac, overlap scans or queue missed intervals. `latest.json` (last valid report) and `latest.log` (latest attempt) live in `~/Library/Application Support/depwatch/schedule/`. Disable the schedule before uninstalling.

### Malware alerts

Any scan that finds known malware records a local alert, including incomplete scans. Click **Review pending alerts…** to see the affected targets. **Close** keeps the alerts; **Mark reviewed** acknowledges only the alerts you saw. Neither a clean scan nor opening the menu clears them. From the terminal:

```sh
depwatcher alerts          # Review pending detections by target
depwatcher alerts --ack    # Acknowledge the displayed alerts; keep reports and history
```

To see pending alerts when opening a terminal tab, add this to your interactive Bash or Zsh startup file. It reads local alerts without scanning or contacting OSV:

```sh
if [[ $- == *i* ]] && command -v depwatcher >/dev/null; then depwatcher alerts --quiet >&2; fi
```

Alternatively, with Zsh completion initialized, `source <(depwatcher --zsh-plugin)` loads both completion and the alert hook.

## Versioning and compatibility

Run `depwatcher --version` to print `depwatcher X.Y.Z` for the installed distribution. DepWatcher uses Semantic Versioning for its CLI, scan exit codes, JSON reports and saved settings.

| Change | Before 1.0 | From 1.0 onward | Examples |
| --- | --- | --- | --- |
| Compatible fix | Patch | Patch | Correct help text or restore a documented exit code. |
| Compatible feature | Minor | Minor | Add an optional CLI flag or an optional JSON field. Readers should ignore unknown fields. |
| Breaking change | Minor | Major | Remove a flag, change the meaning of a scan exit code, rename a required JSON field or require users to reconfigure a saved schedule. |

The report's `schema_version` tracks the JSON format independently of the package version. Keep it for compatible additions and increment it when an existing reader must change. For saved settings, an upgrade that automatically migrates the target, interval and filters while preserving their meaning is compatible. Document migration steps for breaking changes in the release notes.

### Releases after merge

Every merge into the protected `master` branch triggers a GitHub Release, including documentation changes. Actions builds the wheel and source distribution once, installs both on Linux and macOS, and publishes those files with SHA256SUMS after both jobs pass. The release notes link to the source merge and include the upgrade command. [GitHub Releases](https://github.com/luisgsilva950/depwatcher/releases)

The first release was `v0.5.0`. Actions reads Conventional Commits to choose each subsequent version:

| Merged change | Release bump |
| --- | --- |
| `feat:` or `feat(scope):` | Minor |
| `!` before the colon, or a `BREAKING CHANGE:` or `BREAKING-CHANGE:` footer | Minor before 1.0, major from 1.0 onward. Takes precedence over the type. |
| `fix:` and other compatible changes, including `docs:` and `ci:` | Patch |

For squash merges, use the conventional PR title as the squash commit title. GitHub can default to the commit title on a single-commit PR, so check the title in the merge dialog. For a merge commit, Actions uses the strongest change in the merged commits and the GitHub merge message. For rebase merges it applies the rebased commits in order and publishes the resulting version for the push.

Normal releases need no version edit. To graduate to 1.0 deliberately, set `[project].version` to `1.0.0` and update `uv.lock` in the PR. An explicit series is a floor for the calculated version. Each tag points to the tested sources with the final version in both files. When stamping is necessary, the tagged commit is a child of the merge and changes only the two version files.

To recover from an interrupted run, use **Re-run failed jobs** on the original CI run. Publication resumes the draft, uploads missing assets and compares previously uploaded files byte for byte. A conflicting tag or differing file fails publication. Fix a published release with a new merge and version.

### Updating the Homebrew formula

Promote a verified release by opening a PR against `Formula/depwatcher.rb`. Point its URL at the published wheel and copy its digest from that release’s `SHA256SUMS`. Compare the tagged `uv.lock` to the formula resources and update wheel URLs and hashes for any changed runtime dependencies, including Cocoa on macOS. The Homebrew workflow installs the candidate and runs the formula tests and audit before promotion. The formula version follows its wheel URL.

## Development

```sh
uv sync --locked
make lint                                        # Ruff checks and formatting, read-only
uv run --locked python -m unittest discover -s tests
uv build --wheel
```

The [acceptance tests](tests/test_acceptance.py) exercise a mixed Python/npm [fixture](tests/fixtures/monorepo) with controlled pip and OSV responses. They can test malware findings and network failures without downloading or executing a malicious package.

CI runs on branch pushes and on opened, updated, or reopened pull requests, including PRs from forks. Use a fork and open a PR if you do not have write access to this repository. Build and verification jobs use read-only permissions. The release job gets write access after verification on the protected branch.

CI checks Ruff, runs fixture-based tests on Linux and macOS, and checks clean installs of both distribution formats. The desktop smoke check is separate: run `make gui-smoke` in a logged-in macOS desktop session. A successful hosted job with skipped AppKit tests is not evidence that the desktop check passed.

### OSV malware mission loop

This opt-in developer workflow asks: **for a supported manifest containing an affected public package version, does DepWatcher surface the OSV malware advisory and the right exit code?** It uses [omp](https://github.com/can1357/oh-my-pi) agents; it is not part of `depwatcher scan`, the menu bar, or GitHub Actions.

With `git`, `uv`, and a configured `omp` model provider, start in a disposable worktree so a proposed fix cannot overwrite your current work:

```sh
git worktree add -b review/osv-mission ../depwatcher-mission HEAD
cd ../depwatcher-mission
uv sync --locked
scripts/mission-loop                 # interactive; model calls may incur costs
```

For a read-only investigation, `scripts/mission-loop --audit-only` launches just the explorer, with no shell, edit, or delegation tools. To run only the fixture checks, use `scripts/mission-loop --check` (no model or live OSV queries).

- [`depwatcher-explorer`](.agents/roles/depwatcher-explorer.md) traces one supported input to its OSV lookup and report. It hands off a specific gap, a scoped no-gap result, or missing evidence.
- [`depwatcher-engineer`](.agents/roles/depwatcher-engineer.md) first writes a focused failing test, then changes the scanner **only after** the coordinator confirms the failure. It never needs a malicious package: use advisory metadata and controlled resolver/OSV responses.
- [`depwatcher-coordinator`](.agents/roles/depwatcher-coordinator.md) verifies the same test before and after the fix, runs the relevant adapter tests and the fixture checks, then sends the updated tree back to the explorer. It stops on no gap, missing evidence, a failed repair, or after three exploration rounds.

Review the final case ledger and diff before committing. No automatic publication. A passing run is evidence for the tested coordinates and behaviors, not proof that OSV lists every malicious package.

### Daily security news

Run `depwatcher news` or choose **Security news…** in the macOS shield menu to read advisories published today in your local time zone. Both use the [GitHub global security advisories API](https://docs.github.com/en/rest/security-advisories/global-advisories) across the ecosystems in its reviewed and malware feeds. The digest groups shared advisory identifiers and reports partial coverage if either feed fails. Use **Refresh** in the window or rerun the command to update. Reading news does not require a project.

The CLI and macOS menu show dates and times in the machine’s time zone, including the offset or abbreviation in effect when the event occurred. Saved timestamps and JSON output retain their ISO 8601 format.

The macOS window below shows a demo digest with one vulnerability and one malicious package. Each entry includes the affected package, publication time, severity and advisory link.

<img src="docs/images/daily-news.png" width="680" alt="Security news window with complete feed coverage, a high-severity vulnerability in demo-client and a malicious package advisory for demo-helper with unknown severity.">

## License

The [MIT License](LICENSE) covers the DepWatcher code, icons, screenshots and demo GIF.
