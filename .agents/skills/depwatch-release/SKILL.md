---
name: depwatch-release
description: Use when preparing or reviewing versions, release tags, package publication, or Homebrew distribution.
---

Classify the user-visible change under the project's SemVer policy (#1). Identify breaking changes to CLI flags, JSON reports, and exit codes, not just Python signatures. Treat a source commit, a tag, a GitHub Release, and an installable package as separate milestones.

For the release pipeline (#4–#7), check that the immutable `vX.Y.Z` tag, package metadata, and reported version agree. Build the wheel and sdist once. Verify installation outside the checkout and publish those same artifacts by checksum. Never replace a published tag or version, or publish from an untrusted pull-request workflow.

Verify the actual distribution name and released version before documenting a `pip install` command. Verify the tap, formula, and installed command before documenting a `brew install` command. For changes to Homebrew paths, verify saved macOS schedules after upgrade and cleanup (#8). Report each channel separately: a GitHub Release does not demonstrate that PyPI or Homebrew works. Documentation changes do not authorize publication.
