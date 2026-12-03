# OpZro private command center · release candidate 1

## Source and scope

**Observed.** The repository base is `HankHackerHill/OpZro` main at `b87ea6d3954f08a89b048ec6cd5eda2e7524a0d7`. Its existing cockpit review contract and fixture are in `apps/web/src/review.ts` and `apps/web/src/sample.ts`. The candidate adds a self-contained named-account application in `apps/command-center` and an **Export to OpZro** action in the existing web cockpit. The action emits the selected review snapshot’s findings and tasks with its engagement UUID. The private application records imported material as new open case records.

**Unverified.** The supplied engineering handoff describes a different SQLite release, a 40-test suite and a prior database format. The input was a Markdown document. The fetched branches and tags contained no matching release source or ZIP, and GitHub’s releases endpoint returned an empty list. This is the first release of the SQLite schema in this checkout. Migration of historical cases, demotion of historical validations without a captured revision, and rollback using the historical binary require that exact source and a synthetic backup. Never point this candidate at an older live database.

## Release checks

The checks below used synthetic inputs in temporary directories. The local runtime was Python 3.12.14 and SQLite 3.53.1 on x86-64 Linux. Chromium 156.0.8078.79 and Python Playwright 1.62.0 exercised real browser contexts. The shipped application has zero third-party runtime packages. The existing web cockpit retains its own locked JavaScript dependencies.

| Gate | Result | Command or evidence |
| --- | --- | --- |
| Domain, HTTP, imports, export integrity, backup and snapshot contract | Passed · 39 tests | `python3 -B -S -m unittest discover -p 'test_*.py' -v` |
| Desktop and mobile acceptance | Passed · 6 role/viewport combinations | `python3 -B qa/browser_check.py --chromium /usr/bin/chromium --output ../opzro-qa` |
| Current-format recovery and rollback rehearsal | Passed | `python3 -B -S qa/recovery_check.py` |
| Concurrent manifest and edits, case navigation | Passed · measurements below | `python3 -B -S qa/benchmark.py --samples 24` |
| Existing cockpit production build with intake download | Passed | In `apps/web`, run `npm ci --ignore-scripts --no-fund --no-audit`, then `npm run build`. A writable npm cache was supplied in the build environment. |
| Existing cockpit → OpZro format | Passed | Chromium downloaded 3 findings and 5 tasks from the built synthetic sample. The private parser accepted all eight. The browser suite separately committed the repository-format example through the private UI. |
| Reproducible archive and extraction | See accompanying verification bundle | `python3 -B -S qa/package_release.py ../OpZro-private.zip`. Compare independent archive hashes. Extract into a fresh directory and repeat the suite, browser and recovery commands. |
| Historical audited baseline and upgrade | Unverified | Historical SQLite implementation and matching synthetic backup unavailable. |
| Existing RedOps distributed stack and hosted integrations | Outside this release | The local service starts independently. Private deployment, SSO, MFA, external audit anchoring and hosted-provider integration require separate acceptance. |

The source archive includes the operator guide, release record, runnable application, tests and fixtures. The verification bundle contains the scoped repository patch, synthetic screenshots and final run results. The archive checksum is recorded alongside the two archives.

## Contention and paging

These are observed **SQLite operation latencies** in milliseconds. The synchronized test uses an editor connection and, in the two contended modes, a second exporter connection. The wide-lock comparator takes a write reservation before hashing. The released design verifies the full evidence inventory and bytes in a WAL read snapshot, then checks the session and case access again and records release in a short write transaction. A barrier near the start of hashing makes the competing write reproducible. All modes update the same revision-checked record. Mode order rotates across 24 samples per fixture. The comparator is constructed from the current implementation. The historical binary was unavailable.

| Records | Evidence | Edit alone, p50 / p95 / max | Wide lock, p50 / p95 / max | Split transactions, p50 / p95 / max |
| ---: | ---: | ---: | ---: | ---: |
| 100 | 8 × 16 KiB | 0.864 / 1.171 / 1.816 | 3.988 / 4.202 / 4.294 | 1.109 / 1.565 / 1.602 |
| 1000 | 8 × 16 KiB | 1.068 / 2.314 / 4.058 | 4.285 / 5.495 / 5.630 | 1.291 / 2.270 / 4.197 |
| 1000 | 64 × 16 KiB | 0.772 / 1.707 / 1.708 | 9.170 / 10.903 / 12.839 | 1.448 / 3.613 / 3.908 |
| 1000 | 64 × 512 KiB | 0.777 / 1.498 / 1.608 | 54.417 / 79.650 / 82.961 | 0.857 / 1.850 / 1.894 |

The benchmark used INTEL(R) XEON(R) PLATINUM 8573C with affinity to 5 logical CPUs. The largest fixture held 32 MiB of evidence. The runner checked 288 persisted edits and 192 complete manifests across the four fixtures, with zero mismatches or errors. Results include scheduling and filesystem effects on this machine. Hashing still reads all evidence bytes. An extended WAL reader can delay checkpointing.

The following query-and-serialization times cover the 1,000-record, 32-MiB fixture. The comparator loads all record details and audit events. The overview sends whole-case counts and bounded selections. Search and exports still operate over the entire engagement.

| Response | UTF-8 JSON bytes | p50 / p95 / max, ms |
| --- | ---: | ---: |
| All records + audit comparator | 938,843 | 14.567 / 15.980 / 16.334 |
| Overview | 15,730 | 2.662 / 3.904 / 4.134 |
| Audit page, 25 events | 9,834 | 0.182 / 0.305 / 0.394 |
| Register page, 25 records | 16,823 | 0.299 / 0.379 / 0.487 |

The overview query still aggregates the case. Substring search scans candidate fields, and full reports allocate memory proportional to exported metadata. These timings describe this fixture and two clients. They do not establish a deployment capacity. Keyset pages reflect live data. Refresh to see records inserted or moved above an earlier cursor.

## Triple audit

**Technical.** The repository cockpit exports through its normal UI. The new service serves local assets and stores named users, case memberships, records, reviews, evidence and audit events in SQLite. Source and API tests verified revision conflicts, case-wide counts, imports, scoped cursor use and rollback after an injected audit-write failure. A recovery check caught a change from WAL to DELETE mode on restore. Restored databases now retain WAL, and a regression test verifies that a concurrent edit completes while a restored database hashes a manifest.

**Adversarial.** Tests denied anonymous case reads, unassigned case reads and exports, viewer mutations, stale writes, self-review, substituted import receipts, sessions invalidated during export and downloads whose audit insert failed. Inventory reconciliation now compares evidence with the immutable ingest receipt. Tests cover complete evidence-row loss and altered content with a replacement digest. Sign-off and closure recheck linked original bytes. The enforcement boundary is the running application and its private OS account. A privileged host operator can replace the database and its audit history. The backup is sensitive and uses the host's storage protections.

**Acceptance.** Three named roles exercised the app at 1440×900 and 390×844. Checks cover navigation, case switching, modal dismissal, record creation, edits, filters, task board, linked evidence, independent review, closure, a private callback, sign-out, two routes to a single-incident handoff and manifest downloads. The runs detected zero unexpected HTTP failures, off-origin requests, horizontal overflow or uncaught JavaScript errors in those flows. An additional 121-observation import check paged through all 13 preview pages. This review corrected form label associations, exposed case creation to eligible analysts and made every preview row inspectable before commit.

**Delivery boundary.** Repository metadata reported public visibility. The release carries synthetic fixtures and source. A GitHub push, external deployment and use of operational data are separate operator actions.

## Pilot hardening update

The follow-up adds authenticated review recovery, an explicit draft reconciliation step and safe status-only resolution. Findings retain blank owners on edit. A case owner or administrator can cancel or reassign a pending plan with an audit reason. Cancellation cannot supersede a failed retest. The validated revision and evidence selection remain visible after resolution.

Daily workflows add named assignments, zoned deadlines, incident and review queues, timeline and playbook fields, contextual navigation, paging in both directions, a compact task view and revision-checked quick edits. Case administrators can transfer ownership and control which case resources a viewer may access. Reports include a counts-only printable preview and import supports reviewed, offline ticket observations. Original evidence uploads support up to 8 MiB.

Technical checks cover structured assignment, case policy, previous-page cursor scope, migration from the preceding Git candidate, independent cancellation and stale-write handling. Adversarial checks exercise revoked membership, reassignment to another case or to the finding author, new failed retest ordering, redaction allowlists and authenticated rejection of a changed encrypted backup. Operator acceptance exercises named roles at desktop and mobile sizes, with a separate workflow at 320 CSS px and automated accessibility checks. The synthetic GnuPG and predecessor rehearsal used real tools and a disposable local key. The backup was generated from candidate `0983f1b` and restored into a fresh directory. The earlier SQLite format from the original handoff remains unverified.

Case data and archive encryption, access prerequisites, disk readiness, externally held audit checkpoints, organization identity and recovery responsibilities are covered by [PILOT.md](PILOT.md). The repository includes the synthetic CI workflow. A production host, live identity provider, off-host audit store, and external ticket or detection feed have not been provisioned.
