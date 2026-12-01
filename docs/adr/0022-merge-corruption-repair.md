# ADR-0022: Repair of the 2026-11-30 Merge Corruption

**Status:** Proposed — implemented on branch `claude/gracious-bohr-kim0mr` at the
human owner's direct instruction ("fix any and all potential issues"). Merging it
to `main` is the owner's sign-off. This is a lane exception in the sense of
ADR-0016: the repair touches the Astra lane (M1 contracts, M2, M3, M4, M11) and
the Sol lane (M10 build gate) because the corruption spans all of them. Every
existing guard, signature check and test remains law; no invariant changes.

## Context

Between 2026-11-30 04:00 and 05:08 UTC, eight pull requests (#17, #23, #24,
#18, #19, #9, #11, #12) reached `main` through "Merge branch 'main' into …"
commits on their source branches. Each of those commits resolved textual
conflicts by **concatenating both sides without conflict markers**. The result
on `main` (e68d62e):

- 10 Python files do not compile (orchestrator `main.py`/`ledger.py`, policy-svc
  `main.py`, evidence-svc `ledger_link.py`, six test modules). `main.py` of
  policy-svc also repeated the `dependencies=` keyword (a compile-time error that
  `ast.parse` does not detect).
- The scoped-proxy crate does not build (`policy_client.rs`, `transport.rs`); a
  test function in `tests/forwarding.rs` was spliced into another.
- `db/schema.sql` declares `validation_plans.approved_action` twice and splices
  the finding-promotion guard into the approved-plan trigger function.
- `db/migrations/atlas.sum` is five sum files pasted together; three migrations
  share version `202611290001`; two pairs are duplicates of the same change.
- `packages/contracts-ts/index.ts` has a syntax error (TS1109), so the M10
  `tsc --noEmit` build gate fails.

A replay of every pull request merged since `85b608c` against its true merge
base shows that each landed tree up to and including `e8d53aa` (#22) equals a
clean merge, and that every later merge diverges exactly in its conflicted files.
At `e8d53aa` all suites pass (see Verification).

Two pairs of these pull requests fixed the **same finding twice**: #23 and #9
(`acf_4fdc2a63…`, exact validation-action binding) and #24 and #11
(`acf_c2d9a70b…`, active RoE manifest binding). #17, #18, #19 and #12 were already
contained in #22's integration commit `9d9ecb2`; replaying them on `e8d53aa`
changes nothing.

## Decision

Rebuild from `e8d53aa` and re-land, in order, only the work not already present:

1. **#23** (`4d03162`, exact validation-action binding).
2. **#24** (`d97828a`, active RoE manifest-digest binding).
3. From the superseded duplicates, only what neither survivor had: #9's global
   unique index on `approved_action->>'nonce'`, and #11's capstone change that
   signs `ROE_LOCKED` with `roe_manifest_hash`.

Conflicts were resolved by intent, not by text, under one rule: **the union of
both sides' guards, failing closed.**

- **ADR-0021 pause stays authoritative.** M2 keeps answering every
  `validation-admission` lookup with 423 `ACTIVE_VALIDATION_PAUSED`. M3 and M4
  consult it first at every admission and at M4's final pre-origin check, so no
  target egress is possible. In addition, as `main` already did after #24, M2
  rejects entry to `CONTROLLED_VALIDATION` with 403 `TRANSITION_UNAVAILABLE`.
  #24's extra hard-coded pause branches in M3/M4 are folded into the
  `validation-admission` gate: they were redundant, and they would have made the
  reviewed allow paths untestable.
- **Exact action binding (#23).** M3's `/evaluate` keeps `authenticate_m4` and
  adds the plan headers. M4's `check_authority` reads `validation-admission`
  (never `/state`) and binds the epoch and the exact plan. Approved plans are
  immutable once referenced by a ledger approval; approval nonces are unique.
- **Manifest-digest binding (#24).** Entry to `ROE_LOCKED`, including reset from
  `HALTED_KILLSWITCH`, requires `roe_manifest_hash` equal to the stored manifest
  digest. The digest is persisted atomically with the ledger row and cleared when
  the draft is replaced. Authenticated `GET /engagements/{id}/authority` returns
  `{state, roe_manifest_hash}`. Behind the pause gate, M3 and M4 require that
  digest to equal their provisioned manifest. M3 checks it inside every
  reservation retry with a constant-time compare, and M4 re-checks before
  asking M3 to reserve. M2 verifies human signatures before taking the row lock
  (so an unauthenticated request learns nothing about state) and again under it
  (so the signature binds the locked manifest).
- **Migrations.** `202611290001_exact_approved_action.sql` is renumbered
  `202611300001_exact_approved_action.sql`, and `atlas.sum` is regenerated with
  Atlas's `h1` algorithm. The algorithm was checked byte-for-byte against the
  last valid sum. The duplicates `202611290001_exact_action_binding.sql` and
  `202611290001_active_roe_manifest.sql` are not carried forward.

### Defects in the pull requests as authored, fixed while re-landing

- #23: `HttpRequest.headers` was a strict tuple. FastAPI validates decoded
  JSON in Python mode, so every evaluation with headers became
  `INVALID_REQUEST` (27 policy tests failed on #23's own commit). Only the
  container is relaxed; elements remain strict `ApprovedHeader` models.
- #23: `policy_client.rs` moved `response` while a header borrow was alive, so
  the crate did not compile on #23's own commit.
- #24: M3 and M4 read only `/authority`, which bypassed the `validation-admission`
  pause endpoint. A null digest was indistinguishable from a wrong state, any
  2xx was accepted, a test struct had a duplicate field (no build), and tests
  stubbed out `check_state`.

## Consequences

- Any environment that applied `main`'s duplicate `202611290001_*` migrations
  needs a manual reconcile. The schema in this ADR is the intended one, and
  `atlas migrate validate` will report the checksum change.
- Active validation remains paused end to end. The MS1 capstone stops at
  `CONTROLLED_VALIDATION` by design until a separately reviewed change lifts the
  pause (ADR-0021).
- The cockpit RoE-lock flow still omits `roe_manifest_hash`, so M2 rejects its
  lock with 422 `ROE_BINDING_REQUIRED`. That is ADR-0021's unresolved cockpit
  item, tracked as follow-up work.
- Root cause: unverified automated conflict resolution merged without a
  compile/test gate. CI is deferred to the owner (AGENTS.md). A required check
  running the commands below would have rejected every corrupted merge.

## Verification

All results are from disposable local services: PostgreSQL 16, Redis 7,
OPA 1.0.0, Python 3.12, Rust 1.97, Node 22. All data is synthetic, and no target
traffic was generated.

| Gate | `e8d53aa` baseline | This repair |
| --- | --- | --- |
| contracts-py pytest | 77 passed | 87 passed |
| orchestrator pytest (live PG + Redis) | 103 passed | 103 passed |
| policy-svc pytest (OPA + Redis) | 82 passed | 100 passed |
| evidence / graph / recon / agent-runtime pytest | 44 / 45 / 25 / 51 | 44 / 45 / 25 / 51 |
| report-svc pytest | 71 passed, 2 failed | 71 passed, 2 failed |
| `opa test packages/policy-bundles` | 7/7 | 7/7 |
| `cargo test` (scoped-proxy) | 78 passed, 1 ignored | 88 passed, 1 ignored |
| `cargo fmt --check` | 10 files differ | clean |
| `mypy --strict` (orchestrator, policy-svc) | — | clean |
| apps/web `tsc --noEmit` and `vite build` | pass | pass |
| `schema.sql` vs migration replay (`pg_dump --schema-only`) | 2 cosmetic diffs | same 2 + column order |

The two report-svc failures are PDF text-layout snapshots. They depend on the
installed font, Pango and pypdf stack, and they fail identically at the baseline.
`cargo clippy -- -D warnings` reports the same three pre-existing dead-code
warnings on both trees. The scoped-proxy delivery tests are timing-sensitive
under heavy CPU load on both trees.
