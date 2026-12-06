# Depwatch

Depwatch checks Python and npm dependencies against [OSV](https://osv.dev/). A finding tells you **which package version was flagged, which project contains it, and how it entered the dependency tree**. The report also tells you what Depwatch could not check. It looks up known advisories; it does not inspect package code or certify that a package is safe.

![Depwatch terminal report showing the dependency path and four OSV advisories for lodash 4.17.20](docs/images/v0.4.0/terminal-report.png)

In this `depwatch scan --tree` run, OSV returned four advisories for `lodash@4.17.20`. None was classified as known malware, so the complete scan exited with `0`. No npm package was installed or executed.

## First scan

With Python 3.10+ and [uv](https://docs.astral.sh/uv/), install the CLI from a checkout:

```sh
git clone https://github.com/luisgsilva950/depwatch.git
cd depwatch
uv tool install .
depwatch ecosystems
```

```text
📦  Python
📦  npm
```

If `depwatch` is not on your `PATH`, run `uv tool update-shell` and open a new terminal. Alternatively, use `pipx install .` from the checkout. To try it without installing a global command, use `uv run --locked depwatch`.

Try the included [npm fixture](tests/fixtures/monorepo/frontend/package-lock.json) before scanning your own project:

```sh
depwatch scan --tree tests/fixtures/monorepo/frontend/package-lock.json
```

The fixture has four package occurrences but only three distinct versions to look up: `demo-leaf@2.0.0` occurs under two different parents. Here is the output from one run (progress on stderr omitted):

```text
📁  package-lock.json — npm lockfile · 4 occurrences
🌳  package-lock.json
  📦  demo-left@1.0.0
    📦  demo-leaf@2.0.0
  📦  demo-right@1.0.0
    📦  demo-leaf@2.0.0

--------

📋  Final scan report
✅  Scan complete · 1 project · OSV lookups: 3/3
📊  Finding occurrences shown: 0 · known malware: 0 · other OSV advisories: 0
ℹ️  No advisories found in the checked packages.
```

## Scan your project

```sh
depwatch scan                                  # Search the current directory recursively
depwatch scan ~/projects/my-app --tree         # Show where each dependency came from
depwatch scan requirements-prod.txt            # Scan one manifest, not its siblings
depwatch scan --type malware
depwatch scan --type vulnerability --severity high --severity critical
depwatch scan --format json > report.json 2> scan.log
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

### What gets checked?

| Input | What the tree represents | Important limit |
|---|---|---|
| Python `requirements.txt` and variants | A wheel-only resolution against public PyPI for Depwatch's Python and platform, including local `-r` includes and `-c` constraints. | Not an inventory of the installed environment. No source builds. If resolution fails, known active public pins can still be checked. |
| npm `package-lock.json` v2/v3 | Package occurrences and edges recorded in the lockfile, including nested dependencies and workspaces. | Does not run npm or lifecycle scripts. A bundled package with no independently verifiable public source stays in the tree but is not sent to OSV. |

A directory scan skips locations such as `.git`, virtual environments and `node_modules`. A missing compatible public wheel is reported under `coverage.not_found`; that alone does not make coverage incomplete. Unknown active sources, resolver failures and failed OSV requests can.

**Network and privacy:** npm scanning reads the lockfile locally. Python resolution may download wheels or metadata from PyPI. Depwatch sends public package ecosystems, names and versions to OSV, not local paths, manifests or the graph. Reports and progress logs **do** contain local paths and package names; review them before sharing.

## macOS menu bar and scheduled scans

Run `depwatch menubar` in a logged-in macOS session and leave it running. Look for the **shield with an eye** in the menu bar. It adapts to the menu bar appearance; a number appears beside it only when malware alerts are pending.

![Depwatch terminal recording: a dependency scan finishes, then depwatch menubar starts and the shield appears in the macOS menu bar](docs/images/v0.4.0/terminal-menubar.gif)

On first use, click the shield and choose **Choose a project…**. Select a folder or manifest and save. **Run scan now** starts a single scan; recurring scans are off until you enable them in **Settings…**. Settings also controls the interval. Expand **Advanced** for finding types, severities and dependency trees. The menu and CLI share one schedule per user.

<img src="docs/images/v0.4.0/menubar-settings.png" width="448" alt="Depwatch Settings with a project picker, scan interval, recurring scans control and collapsed Advanced options">

```sh
depwatch schedule set --every 6h -- scan "$HOME/projects/my-app" --type malware
depwatch schedule run                  # Run once with the saved settings
depwatch schedule status                # Show the last result and report location
depwatch schedule enable                # Start recurring scans
depwatch schedule disable               # Stop recurring scans; keep settings
```

### Read the run history

Open the Depwatch menu to see the selected target, the latest scan verdict and the trend across runs. In this **demo history**, the latest scan completed with two known malware occurrences. The `2` beside the shield shows the pending count; `2+` would mean at least two.

<img src="docs/images/v0.4.0/menubar-history.png" width="360" alt="Open Depwatch menu for demo-project: latest scan found malware; eight runs are plotted, including clean, incomplete and failed runs.">

Open **History** for the latest report, chart range and individual runs. Choose **Run details · oldest first** for timestamps and counts. In this example, the 11:00 UTC scan found *at least two* occurrences; the 12:00 scan failed without a result. Neither means zero.

<img src="docs/images/v0.4.0/menubar-history-options.png" width="212" alt="History submenu with Open latest report, Run details and Chart range">

<img src="docs/images/v0.4.0/menubar-run-details.png" width="408" alt="Run details for eight demo scans: 11:00 UTC is incomplete with at least two malware occurrences, 12:00 failed, and 15:00 completed with two.">

The menu chart shows the last 10, 25 or 50 scheduled runs for the selected target, including **Run scan now**. Bars count malware occurrences *before* filtering. An incomplete run shows only what was found; a failed run without a report is not a zero. One-off `depwatch scan` commands can raise alerts but do not enter the chart.

Scheduling uses a per-user LaunchAgent, not cron. Intervals range from `1m` to `365d`. Closing the menu does not stop the schedule. It does not wake a sleeping Mac, overlap scans or queue missed intervals. `latest.json` (last valid report) and `latest.log` (latest attempt) live in `~/Library/Application Support/depwatch/schedule/`. Disable the schedule before uninstalling.

### Malware alerts

Any scan that finds known malware records a local alert, including incomplete scans. Click **Review pending alerts…** to see the affected targets. **Close** keeps the alerts; **Mark reviewed** acknowledges only the alerts you saw. Neither a clean scan nor opening the menu clears them. From the terminal:

```sh
depwatch alerts          # Review pending detections by target
depwatch alerts --ack    # Acknowledge the displayed alerts; keep reports and history
```

To see pending alerts when opening a terminal tab, add this to your interactive Bash or Zsh startup file. It reads local alerts without scanning or contacting OSV:

```sh
if [[ $- == *i* ]] && command -v depwatch >/dev/null; then depwatch alerts --quiet >&2; fi
```

Alternatively, with Zsh completion initialized, `source <(depwatch --zsh-plugin)` loads both completion and the alert hook.

## Development

```sh
uv sync --locked
make lint                                        # Ruff checks and formatting, read-only
uv run --locked python -m unittest discover -s tests
uv build --wheel
```

The [acceptance tests](tests/test_acceptance.py) exercise a mixed Python/npm [fixture](tests/fixtures/monorepo) with controlled pip and OSV responses. They can test malware findings and network failures without downloading or executing a malicious package.

CI runs on branch pushes and on opened, updated, or reopened pull requests, including PRs from forks. Use a fork and open a PR if you do not have write access to this repository. The workflow uses a read-only token; it does not publish packages or grant push access.

CI checks Ruff, runs fixture-based tests on Linux and macOS, and checks clean installs of both distribution formats. The desktop smoke check is separate: run `make gui-smoke` in a logged-in macOS desktop session. A successful hosted job with skipped AppKit tests is not evidence that the desktop check passed.
