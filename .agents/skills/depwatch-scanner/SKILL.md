---
name: depwatch-scanner
description: Use when changing a dependency adapter, OSV lookup, finding, filter, or scan result.
---

Start with the adapter registry and a representative manifest fixture. Establish the public source, ecosystem, package name, and resolved version before querying OSV. A private package can share a public package's name. Do not send ambiguous coordinates or local paths, evaluate a project's manifest as code, or run package lifecycle scripts to discover dependencies.

Deduplicate lookups, not occurrences: a version under two parents can produce two findings from one lookup. Preserve dependency paths when known; never invent an edge. A new lockfile adapter needs a transitive finding, an ambiguous or private source, and a failed lookup in its offline tests before it is documented as supported.

Preserve the CLI contract: `0` means complete without known malware, even when other vulnerabilities exist; `1` means complete with known malware; `2` means incomplete, even if malware was found. Filters change presentation, not exit codes or pending alerts. Keep JSON reports on stdout and diagnostics on stderr. Never turn an OSV failure into an empty result.
