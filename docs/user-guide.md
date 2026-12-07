# DepWatcher user guide

This guide describes the source on `master`. For a packaged installation, run `depwatcher --version` and consult the matching [release notes](https://github.com/luisgsilva950/depwatcher/releases). Homebrew installs the wheel pinned in the [tap formula](../Formula/depwatcher.rb), not the tip of `master`.

[Install and upgrade](#install-and-upgrade) · [Scan inputs](#what-gets-checked) · [macOS menu and scheduling](#macos-menu-bar-and-scheduled-scans) · [Daily security news](#daily-security-news)

## Install and upgrade

For a `depwatcher` command on your `PATH`, run `uv tool install .` (or `pipx install .`) from the [checkout](../README.md#quick-start). If needed, run `uv tool update-shell` and open a new terminal. PyPI publication is tracked in [#6](https://github.com/luisgsilva950/depwatcher/issues/6).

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

Version 0.5.0 renames the distribution and command to `depwatcher`. Install from the [checkout](../README.md#quick-start) and update scripts and shell hooks to call `depwatcher`. Existing alerts, settings and scan history use the same storage locations. Some screenshots show the previous name.

If recurring scans were enabled on macOS, run `depwatcher schedule disable` followed by `depwatcher schedule enable` from the new installation. This rewrites the saved LaunchAgent with the new executable and keeps the configured target and interval.

## First scan

From a checkout, run the included [npm lockfile](../tests/fixtures/monorepo/frontend/package-lock.json) with Python 3.10+ and [uv](https://docs.astral.sh/uv/). No global install or `npm install` is needed:

```sh
git clone https://github.com/luisgsilva950/depwatcher.git
cd depwatcher
uv run --locked depwatcher scan --tree tests/fixtures/monorepo/frontend/package-lock.json
```

<img src="images/v0.4.0/scan-complete.png" width="800" alt="Terminal scan: demo-leaf appears under demo-left and demo-right. All three OSV lookups completed and the command returned 0.">

The screenshot uses the same lockfile, with progress redirected to `scan.log`. There are **four occurrences but only three lookups**: both parents use `demo-leaf@2.0.0`. OSV returned no advisories in this run; future results can change.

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

<img src="images/v0.4.0/scan-incomplete.png" width="800" alt="Terminal scan of demo-internal: the alternative registry is skipped, zero OSV lookups are made, coverage is incomplete, and the shell reports exit 2.">

<details>
<summary>See a complete scan with vulnerabilities but no known malware</summary>

![Terminal report showing four OSV advisories and their dependency paths for lodash 4.17.20](images/v0.4.0/terminal-report.png)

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
| NuGet `*.spdx.json` (SPDX 2.3) | Package occurrences by SPDXID. Only document `DESCRIBES` and package `DEPENDS_ON` relationships supply paths. | Requires exported restore metadata and a matching raw archive checksum. Does not scan `.csproj`, restore packages or infer a source from a lockfile or purl. |
| Maven `coursier-report.json` | One occurrence per unique `group:artifact:version`. Paths use `directDependencies`, not the transitive list. | Only unclassified release JARs with matching Maven Central URLs and numeric versions (e.g. `1`, `2.0.0`). |

**Coursier inventory:** Pass `coursier-report.json` directly or scan a directory containing it. Use [Coursier's JSON report format 0.1.0](https://github.com/coursier/coursier/blob/v2.1.27/doc/docs/json-report.md) with `--json-report-add-urls` so each artifact records its effective fetch URL after mirroring. DepWatcher requires the literal HTTPS artifact path under `repo1.maven.org/maven2` or `repo.maven.apache.org/maven2`. A private mirror, absent URL, unsupported version or unresolved direct dependency makes coverage incomplete. The scanner does not read the reported cache files, fetch artifacts, or run Maven or Coursier.

A directory scan skips locations such as `.git`, virtual environments and `node_modules`. A missing compatible public wheel is reported under `coverage.not_found`; that alone does not make coverage incomplete. Unknown active sources, resolver failures and failed OSV requests can.

Use `depwatcher scan --tree path/to/pnpm-lock.yaml` or scan its directory. DepWatcher reads the lockfile without invoking pnpm.

Use `depwatcher scan --tree path/to/uv.lock` or pass the workspace directory to inspect locked uv dependencies without installing them.

Use `depwatcher scan --tree path/to/poetry.lock` or pass the project directory. DepWatcher reads a sibling `pyproject.toml` for declared roots, extras and repository settings. It does not run Poetry or a build backend.

Use `depwatcher scan --tree path/to/Gemfile.lock` to inspect Bundler dependency paths.

Scan a Pipenv project with `depwatcher scan path/to/Pipfile.lock` or pass its directory for discovery. DepWatcher reads named indexes from `_meta.sources`. An entry without an index can be checked only when all declared sources identify public PyPI.

**NuGet inventory example:** `depwatcher scan tests/fixtures/nuget/nested/demo.spdx.json --format json`, or pass `tests/fixtures/nuget` for recursive discovery. Each package needs one matching NuGet purl, a canonical [public flat-container artifact URL](https://learn.microsoft.com/en-us/nuget/api/package-base-address-resource#download-package-content-nupkg), and a SHA512 checksum. Use lowercase ASCII IDs (letters and digits separated by single `.`, `_` or `-`) and exact three-component release versions such as `2.0.0`. Ranges, prereleases and versions needing normalization are not supported.

Beside the inventory, export `<inventory-filename>.nuget/<lower-id>/<normalized-version>/` with these two files from the same restore:

- `.nupkg.metadata`: [NuGet 5.9+ metadata](https://learn.microsoft.com/en-us/nuget/concepts/troubleshooting-installed-packages) with `version: 2`, a valid `contentHash`, and `source` exactly `https://api.nuget.org/v3/index.json`.
- `<lower-id>.<normalized-version>.nupkg.sha512`: the base64 SHA512 of the **raw archive**, matching the inventory's hexadecimal SHA512. NuGet's [PackageExtractor](https://github.com/NuGet/NuGet.Client/blob/dev/src/NuGet.Core/NuGet.Packaging/PackageExtractor.cs) records the **unsigned-content** hash in `contentHash`; it can differ for signed packages.

These are corroborating assertions from the export, not independent verification of package bytes. DepWatcher does not consult global caches, fetch packages or follow links in the export. Missing, malformed, private or ambiguous evidence leaves that occurrence unchecked (exit `2`); other validated packages can still produce findings.

**Network and privacy:** The lockfile adapters read local files. Python resolution may download wheels or metadata from PyPI. DepWatcher sends public package ecosystems, names and versions to OSV, not local paths, manifests or the graph. Reports and progress logs **do** contain local paths and package names; review them before sharing.

## macOS menu bar and scheduled scans

Run `depwatcher menubar --background` in a logged-in macOS session to open the **shield with an eye** near the clock and get your terminal prompt back. You can close the terminal. Repeating the command reuses the background menu; select **Quit DepWatcher** from the menu to stop it. This command does not enable scans or install a login item.

For a foreground session (for example, to see diagnostics), use `depwatcher menubar` without the flag.

<img src="images/v0.4.0/menubar-history.png" width="360" alt="DepWatcher shield with badge 2 above the open menu. The latest scan found malware; the chart distinguishes clean, incomplete, and failed runs.">

This menu uses **demo history**. The `2` beside the shield is the pending malware count, not the number of runs. A bar marked `^` is a lower bound; `×` means the run failed without a result.

On first use, select **Choose a project…**, pick a folder or manifest, and save. **Run scan now** starts one scan. Recurring scans stay off until you enable them in **Settings…**. Expand **Advanced** only if you need filters or dependency trees.

<img src="images/v0.4.0/menubar-settings.png" width="448" alt="DepWatcher Settings with a project picker, scan interval, recurring scans control and collapsed Advanced options">

<details>
<summary>Watch a terminal scan and the menu bar launch</summary>

![Terminal recording: a dependency scan finishes and depwatcher menubar starts](images/v0.4.0/terminal-menubar.gif)

</details>

The CLI and menu share one schedule per user:

```sh
depwatcher schedule set --every 6h -- scan "$HOME/projects/my-app" --type malware
depwatcher schedule run                  # Run once with the saved settings
depwatcher schedule status                # Show the last result and report location
depwatcher schedule enable                # Start recurring scans
depwatcher schedule disable               # Stop recurring scans; keep settings
```

If `schedule status` shows your home directory (or a directory containing it), run
`depwatcher schedule disable` to stop recurring scans without deleting settings or alerts.
Use `schedule set` as above with an explicit project directory or manifest, run it once,
and re-enable only if you want recurring scans. These commands also work on 0.5.3.
Versions with the scope check refuse home-wide scheduled runs as **incomplete** (exit 2).
The last valid report and scan history remain available; no new scan report is produced.
This restriction does not change foreground `depwatcher scan` discovery.

### Expand the scan overview

Choose **Expand scan overview…** in the shield menu to open a resizable window. The header shows the latest verdict. The chart shows up to 50 scheduled runs for the configured target, oldest first. Scroll below it for the schedule interval, agent status, targets with pending alerts, and individual runs in reverse chronological order.

<img src="images/overview/overview-history.png" width="680" alt="Expanded DepWatcher window showing sample-project, a five-run malware chart, an hourly schedule and pending alerts.">

**Refresh** rereads local status. You can leave this window open while using the menu, or close and reopen it. Alerts stay pending until you review them.

<details>
<summary>Overview before choosing a project</summary>

<img src="images/overview/overview-empty.png" width="680" alt="First-use overview with no project configured and no scheduled runs recorded.">

</details>

### Read the run history

Open **History → Run details · oldest first** for timestamps and counts. In the v0.4.0 capture below, the 11:00 UTC scan found *at least two* malware occurrences; the 12:00 scan failed without producing a result. Neither means zero.

<img src="images/v0.4.0/menubar-run-details.png" width="408" alt="Run details for eight demo scans: 11:00 UTC is incomplete with at least two malware occurrences, 12:00 failed, and 15:00 completed with two.">

The [History submenu](images/v0.4.0/menubar-history-options.png) also opens the latest report and changes the chart range.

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

## Daily security news

Run `depwatcher news` or choose **Security news…** in the macOS shield menu to read advisories published today in your local time zone. Both use the [GitHub global security advisories API](https://docs.github.com/en/rest/security-advisories/global-advisories) across the ecosystems in its reviewed and malware feeds. The digest groups shared advisory identifiers and reports partial coverage if either feed fails. Use **Refresh** in the window or rerun the command to update. Reading news does not require a project.

An advisory is highlighted if **any one affected package** has **more than 1,000,000 downloads in the last 30 days**, counting all of that package's versions. Exactly 1,000,000 is not enough. Counts are not added across packages, and a shared advisory appears only once. The digest shows the package and its count so you can see why it qualified.

DepWatcher looks up public advisory package names using [npm download counts](https://github.com/npm/registry/blob/main/docs/download-counts.md) and [PyPI Stats](https://pypistats.org/api/). If a registry has no supported 30-day metric or its lookup fails, the count is **downloads unavailable**, not zero. The advisory stays in **Other advisories** unless another affected package qualifies. Lifetime counts are never substituted.

Run `depwatcher news --all` for the other advisories, or use the **Show … other advisories** checkbox in the window. Expanding and collapsing use the digest already loaded; only **Refresh** fetches an update. No highlights does not mean no advisories. These sections affect news only: project scans and malware alerts are never filtered by package popularity.

The CLI and macOS menu show dates and times in the machine’s time zone, including the offset or abbreviation in effect when the event occurred. Saved timestamps and JSON output retain their ISO 8601 format.

The screenshot uses fictional package names, advisories and download counts to demonstrate the cutoff.

<img src="images/daily-news.png" width="680" alt="Example digest with a 1,000,001-download highlight and one other advisory available on demand">
