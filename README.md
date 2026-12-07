<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/depwatch-dark.svg">
    <img src="src/depwatcher/depwatch.svg" width="128" height="128" alt="DepWatcher shield with an eye">
  </picture>
</p>

# DepWatcher

[![CI](https://github.com/luisgsilva950/depwatcher/actions/workflows/native-coverage.yml/badge.svg?branch=master&event=push)](https://github.com/luisgsilva950/depwatcher/actions/workflows/native-coverage.yml?query=branch%3Amaster+event%3Apush)
[![Codecov coverage on master](https://codecov.io/gh/luisgsilva950/depwatcher/branch/master/graph/badge.svg)](https://app.codecov.io/gh/luisgsilva950/depwatcher)

DepWatcher checks Python, JavaScript and Ruby dependency manifests against [OSV](https://osv.dev/) for known malware and vulnerabilities. Scan a project from the terminal to see which dependency introduced a finding. On macOS, the menu bar also supports scheduled scans and local malware alerts.

## Test coverage

| Sunburst · package to module | Grid · module footprint | Icicle · hierarchy by depth |
|:---:|:---:|:---:|
| [![Sunburst of core and adapter module coverage](docs/images/coverage/sunburst.svg)](docs/images/coverage/sunburst.svg) | [![Treemap of Python modules sized by measured code](docs/images/coverage/grid.svg)](docs/images/coverage/grid.svg) | [![Icicle of the package, code groups and modules](docs/images/coverage/icicle.svg)](docs/images/coverage/icicle.svg) |

These charts show a macOS test run at [`78abef8`](https://github.com/luisgsilva950/depwatcher/commit/78abef839285887ae24baeaefc9cae49ac4a3696), not live results. See [Codecov](https://app.codecov.io/gh/luisgsilva950/depwatcher) for CI coverage of DepWatcher's own code. Neither measures how many malicious packages the scanner can detect.

## Quick start

**Apple silicon macOS — install the Homebrew release:**

```sh
brew tap luisgsilva950/depwatcher https://github.com/luisgsilva950/depwatcher.git
brew install luisgsilva950/depwatcher/depwatcher
depwatcher --version
depwatcher scan --tree .
```

**Linux or macOS — try `master` without installing a global command.** With Python 3.10+ and [uv](https://docs.astral.sh/uv/), scan the included npm lockfile; no `npm install` is needed:

```sh
git clone https://github.com/luisgsilva950/depwatcher.git
cd depwatcher
uv run --locked depwatcher scan --tree tests/fixtures/monorepo/frontend/package-lock.json
```

Replace the fixture path with your project directory or a single manifest. To install the command from this checkout, use `uv tool install .` or `pipx install .`. See [installation and upgrades](docs/user-guide.md#install-and-upgrade), including migration of existing macOS schedules.

## Support and limits

The scanner on `master` supports Python requirements files, Pipenv, Poetry and uv; npm and pnpm; Ruby Bundler; NuGet SPDX 2.3 inventories with exported restore metadata; and Coursier reports for Maven Central artifacts. Routine CI exercises the CLI on Ubuntu. The [user guide](docs/user-guide.md#what-gets-checked) lists supported inputs, how dependency paths are reconstructed and where coverage can be incomplete.

Homebrew installs the released wheel pinned in the [formula](Formula/depwatcher.rb), not `master`. Check your installed version against its [release notes](https://github.com/luisgsilva950/depwatcher/releases). [Yarn](https://github.com/luisgsilva950/depwatcher/issues/12), [native Windows support](https://github.com/luisgsilva950/depwatcher/issues/17) and [PyPI distribution](https://github.com/luisgsilva950/depwatcher/issues/6) are planned, not advertised as available.

**No known malware is not a safety verdict.** DepWatcher checks advisories, not package contents. It sends public package coordinates to OSV, not manifests or local paths. Check coverage before interpreting a zero count.

## Exit codes and CI

| Exit | Scan result |
|---:|---|
| `0` | Complete; no known malware. Other vulnerabilities may still be present. |
| `1` | Complete; known malware found. |
| `2` | Incomplete, even if malware was found. Review findings, skipped inputs and errors. |

Use `depwatcher scan --format json > report.json` for CI: the report goes to stdout, progress to stderr. Filters change what is displayed, not the exit code or malware alerts. See the [report fields and worked examples](docs/user-guide.md#exit-codes-and-ci).

## macOS menu and security news

Start the menu with `depwatcher menubar --background`. Click the shield-and-eye icon, choose **Choose a project…**, then **Run scan now**. Recurring scans stay off until enabled in **Settings…**.

**Scan summary.** The latest scan of this demo project found two malware occurrences. **Review pending alerts…** shows the count for each affected target. For individual findings, choose **History → Open latest report** when a report is available.

<img src="docs/images/menubar-summary.png" width="360" alt="DepWatcher menu: two malware occurrences, pending alerts and a five-run chart with clean, incomplete and failed runs">

**Scan overview.** Choose **Expand scan overview…** to see the target, schedule and run history together. In the example below, the failed scan has *no result*; the incomplete scan found *at least one* malware occurrence. See the [menu guide](docs/user-guide.md#expand-the-scan-overview) for details.

<img src="docs/images/overview/overview-history.png" width="680" alt="Scan overview for sample-project: an hourly schedule, one target awaiting review and five timestamped scan results">

**Daily security news.** Choose **Security news…** or run `depwatcher news` for today's advisories affecting a package with **more than 1 million downloads in the last 30 days**. Advisories below the cutoff or without download data are still available in the window or with `depwatcher news --all`. This [news filter](docs/user-guide.md#daily-security-news) never suppresses project malware alerts.

<img src="docs/images/daily-news.png" width="680" alt="Example digest: a package with 1,000,001 downloads in 30 days is highlighted; one other advisory can be expanded">

## For maintainers

See [development and releases](docs/releasing.md) for local checks, desktop verification, versioning and Homebrew promotion.

For a new implementation, delegate to `depwatcher-ship` in OMP. To explicitly request delivery from a trusted checkout: `omp --agent-name depwatcher-ship --append-system-prompt .agents/roles/depwatcher-ship.md 'Ship: <requested change>'`. This is separate from the OSV discovery mission.

### OSV malware mission loop

Use the [mission guide](docs/mission.md) to investigate a supported package version against an OSV malware advisory. This is a maintainer workflow, not part of a scan or CI.

| Command | Purpose |
|---|---|
| `scripts/mission-loop --audit-only` | Read-only explorer; no live OSV lookups or GitHub writes. |
| `scripts/mission-loop --check` | Run fixture checks without a model or live OSV queries. |
| `scripts/mission-loop --deliver` | Explicitly enable GitHub delivery. Use only when authorized to write to the repository. |

## License

The [MIT License](LICENSE) covers the DepWatcher code, icons, screenshots and demo GIF.
