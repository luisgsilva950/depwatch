# Development and releases

## Development

```sh
uv sync --locked
make lint                                        # Ruff checks and formatting, read-only
uv run --locked python -m unittest discover -s tests
uv build --wheel
```

The [acceptance tests](../tests/test_acceptance.py) exercise a mixed Python/npm [fixture](../tests/fixtures/monorepo) with controlled pip and OSV responses. They can test malware findings and network failures without downloading or executing a malicious package.

CI runs on branch pushes and on opened, updated, or reopened pull requests, including PRs from forks. Use a fork and open a PR if you do not have write access to this repository. Build and verification jobs use read-only permissions. The release job gets write access after verification on the protected branch.

CI checks Ruff, runs fixture-based tests, and checks clean installs of both distribution formats on Ubuntu. The desktop smoke check is separate: run `make gui-smoke` in a logged-in macOS desktop session. A successful hosted job with skipped AppKit tests is not evidence that the desktop check passed.

Pull requests upload Ubuntu coverage to [Codecov](https://app.codecov.io/gh/luisgsilva950/depwatcher). The **python-coverage** artifact is the Ubuntu Cobertura report, including modules Linux did not import. Public fork PRs upload without a secret.

On an upstream `master` push, **Native coverage audit** calls the same Ubuntu build and verification jobs and publishes a single combined coverage report from Linux, macOS (including the desktop and launchd tests), and Windows for that commit. Download **combined-coverage-&lt;full SHA&gt;** from that run for the JSON with exact missing lines and branch outcomes. Release publication requires verified distributions, all three datasets, a successful Codecov upload using `CODECOV_TOKEN`, and zero missing statements and branch outcomes, without rounding ([#18](https://github.com/luisgsilva950/depwatcher/issues/18)).

On pull requests, the CI jobs are `build` and `Verify (ubuntu-latest)`. The separate commit-subject workflow checks Conventional Commit subjects. Neither native coverage nor release publication is part of the PR workflow. Dispatching **Native coverage audit** manually on upstream `master` measures coverage without publishing a release.

To audit a combined report, verify the run's event, platform jobs and head SHA before downloading `combined-coverage-<SHA>`. Run `python scripts/coverage-gaps "$sha" coverage.json` from the repository to check the file inventory and list exact missing lines and branch destinations (negative destinations mean exits). A file inventory is not proof of where a report came from. Compare focused before/after runs only with the same source, interpreter and test selection. Prioritize an observable risk, such as a lost alert or a false clean result, not a red line alone.

For a macOS-only PR patch, the separate `reviewed-pr-coverage.yml` workflow accepts a PR number and signed, owner-reviewed head SHA on trusted `master`. Its measurement is not a three-platform result. Do not bypass a failed check; measure again if the head or trusted base moves.

## Versioning and compatibility

Run `depwatcher --version` to print `depwatcher X.Y.Z` for the installed distribution. DepWatcher uses Semantic Versioning for its CLI, scan exit codes, JSON reports and saved settings.

| Change | Before 1.0 | From 1.0 onward | Examples |
| --- | --- | --- | --- |
| Compatible fix | Patch | Patch | Correct help text or restore a documented exit code. |
| Compatible feature | Minor | Minor | Add an optional CLI flag or an optional JSON field. Readers should ignore unknown fields. |
| Breaking change | Minor | Major | Remove a flag, change the meaning of a scan exit code, rename a required JSON field or require users to reconfigure a saved schedule. |

The report's `schema_version` tracks the JSON format independently of the package version. Keep it for compatible additions and increment it when an existing reader must change. For saved settings, an upgrade that automatically migrates the target, interval and filters while preserving their meaning is compatible. Document migration steps for breaking changes in the release notes.

### Releases after merge

Every merge into the protected `master` branch triggers a GitHub Release, including documentation changes. Actions builds the wheel and source distribution once, installs both on Ubuntu, and publishes the verified files with SHA256SUMS. The release notes link to the source merge and include the upgrade command. [GitHub Releases](https://github.com/luisgsilva950/depwatcher/releases)

The first release was `v0.5.0`. Actions reads Conventional Commits to choose each subsequent version:

| Merged change | Release bump |
| --- | --- |
| `feat:` or `feat(scope):` | Minor |
| `!` before the colon, or a `BREAKING CHANGE:` or `BREAKING-CHANGE:` footer | Minor before 1.0, major from 1.0 onward. Takes precedence over the type. |
| `fix:` and other compatible changes, including `docs:` and `ci:` | Patch |

For squash merges, use the conventional PR title as the squash commit title. GitHub can default to the commit title on a single-commit PR, so check the title in the merge dialog. For a merge commit, Actions uses the strongest change in the merged commits and the GitHub merge message. For rebase merges it applies the rebased commits in order and publishes the resulting version for the push.

Normal releases need no version edit. To graduate to 1.0 deliberately, set `[project].version` to `1.0.0` and update `uv.lock` in the PR. An explicit series is a floor for the calculated version. Each tag points to the tested sources with the final version in both files. When stamping is necessary, the tagged commit is a child of the merge and changes only the two version files.

To recover from an interrupted release, use **Re-run failed jobs** on the original `master` push run of **Native coverage audit**. Publication resumes the draft, uploads missing assets and compares previously uploaded files byte for byte. A conflicting tag or differing file fails publication. Fix a published release with a new merge and version.

### Updating the Homebrew formula

Promote a verified release by opening a PR against [`Formula/depwatcher.rb`](../Formula/depwatcher.rb). Point its URL at the published wheel and copy its digest from that release’s `SHA256SUMS`. Compare the tagged `uv.lock` to the formula resources and update wheel URLs and hashes for any changed runtime dependencies, including Cocoa on macOS. The Homebrew workflow installs the candidate and runs the formula tests and audit before promotion. The formula version follows its wheel URL.
