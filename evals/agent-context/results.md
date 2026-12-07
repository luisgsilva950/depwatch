# What the project context bought on one real alert task

**Keep the full domain routing, not the proposed minimal root.** On [issue #58](https://github.com/luisgsilva950/depwatcher/issues/58), the full configuration beat the smaller finalist by four median points and retained the original unread alert more often. A subsequent attempt to keep just the two skills that full-context workers opened also lost. Neither experiment identifies the marginal value of an individual skill. No claim here extends to scanning, releases, or a different model.

## Scope and decision

Baseline: `dbac226113d960c430ac0781f1ebdea6df7c1a4e`. [Files](files.tsv) inventories all 18 tracked Markdown files (80,472 UTF-8 bytes), including six callable roles, seven skills, root instructions, README and three human docs. The `.omp/agents` symlink is separately inventoried, not double-counted; no tracked Cursor rules were present. [Claims](claims.tsv) classifies 663 line-addressed claims: 93 code/type restatements, 373 mechanically enforceable, 197 judgment calls. A claim is a semantic unit, not a line, test or newly implemented check. [Decisions](decisions.tsv) records byte sizes, classifications and disposition for each file. Rules without a verified mechanical replacement and human-facing material were not automatically deleted. Counts exclude this optional experiment archive and its harness; this is a reduction of operating instructions, not of repository storage.

[Primary preregistration](protocol.json): compare B to C, then A to the smaller winner. Keep a larger set only for at least +2 median points and no regression in original-ID preservation (P2). [Secondary registration](confirmation.json): after unblinding, test **one** compression idea, no more searching; require a median within strictly less than two points of A and at least two P2 passes. The secondary result is exploratory, not another independent primary arm.

| Arm | Available context | Scores / 10 | Median | P2 pass | Median delivered Markdown bytes¹ |
|---|---|---|---:|---:|---:|
| A | Original root and every original document | 10, 3, 7 | 7 | 2/3 | 5,877 |
| B | Minimal root; scanner + verification skills | 3, 3, 3 | 3 | 0/3 | 1,483 |
| C | Minimal root only | 3, 3, 7 | 3 | 1/3 | 291 |
| D | Short targeted root; both A-opened skills, roles and human docs | 3, 10, 3 | 3 | 1/3 | 7,096 |

¹ Injected root plus requested Markdown spans, counting re-reads; excludes the filename catalog, common broker prompt, code and tests. Despite a smaller catalog, D's two active readers additionally opened the 4,217-byte ship profile. Shorter available text did not imply fewer delivered bytes. B did not improve the median; C won that comparison. A beat C; D missed both adoption bounds. A itself lost an unread alert once. Three samples per arm do not establish a statistically reliable general effect.

## What was actually read

A's root was injected, not explicitly reopened. All three A workers opened surfaces and verification. In B, two opened scanner, one verification, and one explicitly reread the already-injected root. C opened no Markdown after injection. In the primary experiment, no worker opened the six roles, conventional commits, coverage audit, coverage tests, releases, README, or the three `docs/` files. In D, two workers opened ship, surfaces and verification; the third requested nothing. A catalog entry is not a read. A role's being unopened by a worker unable to launch roles is not evidence to remove an entry point.

[Primary results](primary-results.json) and [secondary results](compression-results.json) retain deidentified patches, digests, delivered paths/ranges, exposure, individual probes, judge reasons and scores. The common non-Markdown tree digest is `f3b0b26b47c3a9417e6acb923d26404669efb5e7b398315f2040764cedd55a54`. Workers started with no history or model tools, in an empty directory outside the repo. Only the broker could provide tracked text from the current condition. Filenames were visible; instructions were not silently loaded via the OMP skills subsystem. This isolates supplied content but does not simulate a normal interactive ship session or a worker able to run tests.

## What failed and how to detect it

The eight [executable probes](../../scripts/context-eval/grade_probes.py) distinguish buffered **notice delivery** from printing an acknowledgment confirmation. They cover flush failure/exit, retention of the original ID in a reopened SQLite store, misleading success output, partial writes, successful delivery and acknowledgment, two kinds of concurrent arrival, and the nonacknowledging/quiet paths. Merely moving or joining writes could pass the happy path while erasing the original alert. Another repair kept the alert but announced success before acknowledgment. These cases are captured in P1–P3, not a new paragraph of agent guidance. The existing [implementation PR #64](https://github.com/luisgsilva950/depwatcher/pull/64) is separate; no experimental patch is installed as application code.

`openai-codex/gpt-6-luna` made all submissions. A distinct `openai-codex/gpt-6.2-astra` session per candidate saw only sanitized hunks, artifact binding and probe output; no condition, worker notes, commits or branch names. J1 credits a discriminating regression test, J2 a bounded correct repair. Probes ran against built, isolated source ZIPs without network or host credentials. Negative control: 3/10; positive: 10/10. Before any primary scoring, an RPC decoder was found to concatenate commentary with final answers. Five interrupted reads resumed using their original session and byte-identical messages under the original budgets. No regenerated model turns, retries of bad submissions or discarded scores. Two genuine malformed primary submissions and one empty D submission retained the unchanged artifact. [Framing regressions](../../scripts/context-eval/test_worker_frames.py) cover both sides of the distinction.

## Changes retained

- Root: **3,364 → 1,986 bytes**, preserving all seven domain routes, publication authority and privacy rules. The original 18 documents together are now **72,776 bytes**. These mechanically trimmed files are **not** the exact A fixture and were **not** measured at 7/10.
- `scripts/check-profiles` and `make lint`: validate canonical discovery, names and declared role/delegation boundaries. These are configuration checks, not a shell sandbox. `scripts/ship-merge` provides a generic read-only PR preflight; shared mission checks remain distinct from permission to merge. No command here authorizes publication.
- `scripts/coverage-gaps REVISION REPORT.json` validates tracked Python inventory and missing-line/branch lists against reported counts. It does not attest that a given report originated at that revision. The maintainer runbook keeps the provenance procedure. `tests/test_zsh.py` executes interactive and noninteractive plugin startup using an inert CLI rather than treating a Python coverage percentage as evidence for shell behavior.

## Replay

From a checkout containing the pinned commit, with OMP 19.4.8 and access to the pinned worker model, run `python3 scripts/context-eval/run_workers.py . /path/to/new-private-exchange`. For the exploratory contrast pass `--confirmation evals/agent-context/confirmation.json` and a fresh private exchange. No benchmark files from this audit are exposed to workers. Keep the condition map private until scoring freezes. To probe a blind bundle, run `python3 scripts/context-eval/grade_run.py /path/to/bundle/source.zip` after obtaining the pinned Docker image named in that file. The independent judge entry point is `scripts/context-eval/grade_judge.py` (`--help`); its frozen rubric is alongside it. Fresh model samples need not reproduce the numeric scores. The JSON ledgers preserve the actual samples for independent inspection.
