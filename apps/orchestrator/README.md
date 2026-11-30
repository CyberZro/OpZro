# Orchestrator API

## Emergency-stop authentication

`POST /engagements/{id}/killswitch` and halt events submitted through
`POST /engagements/{id}/transition` require exactly one bearer credential.
`POST /engagements/{id}/killswitch` requires exactly one bearer credential.
Provision `M4_KILLSWITCH_TOKEN` to the scoped proxy and orchestrator for breaker
delivery. Provision a distinct `OPERATOR_KILLSWITCH_TOKEN` to the authenticated
operator ingress; the ingress must remove any client-supplied authorization
value before injecting that credential. Either credential grants only emergency
stop authority. Missing, duplicate, wrong, or unconfigured credentials return
401 before the engagement row or immutable ledger is touched.

Authentication does not change stop semantics: every authenticated state may
For the transition endpoint, a service must authenticate with a caller identity explicitly authorized for the engagement and halt edge. A human halt requires both the signed event and an emergency-stop bearer credential.

After authorization, every authenticated state may
still halt, repeated requests remain idempotent, and Redis publication still
occurs after the database commit. Keep both credentials out of browser assets
and rotate them independently from `M4_AUDIT_TOKEN`.

## Engagement drafts and listings

`POST /engagements` accepts a complete `RoeManifest`, including its
`signatures` object. Its `engagement_id` supplies the engagement UUID. A new
draft starts in `INIT_SCOPING` and returns HTTP 201 with `engagement_id` and
`manifest_hash`. A duplicate ID returns 409. `PUT /engagements/{id}/roe`
replaces the draft and returns the same receipt with HTTP 200. If a transition
has already moved the engagement out of scoping, replacement returns 409
`STATE_MISMATCH`. Draft replacement clears any prior `roe_signature_hash`.

The manifest digest is lowercase SHA-256 of the UTF-8 bytes of
`RoeManifest.model_dump_json()`, the serialization used by the existing manifest
registry. Draft persistence, registry provisioning, and the signed transition
to `ROE_LOCKED` are separate operations. The lock event must set
`roe_manifest_hash` to that returned digest before signing. M2 recomputes the
stored draft under the engagement row lock and atomically persists the matching
digest as the active authority; missing and stale bindings are rejected without
changing state or appending a ledger row.

M3 and M4 authenticate `GET /engagements/{id}/authority` with the configured
`M4_AUDIT_TOKEN`. The response carries both state and `roe_manifest_hash`.
The existing unauthenticated `/state` response remains available for
operator-facing state display, but it is not an admission authority.

The cockpit currently prepares lock envelopes without `roe_manifest_hash`.
Those envelopes remain incompatible with this proposed contract and receive
`ROE_BINDING_REQUIRED`; the cockpit signing bridge must be updated before the
new lock workflow can be used. This compatibility gap does not lift the active
validation pause: `AWAITING_HITL_GATE → CONTROLLED_VALIDATION` still returns
403 `TRANSITION_UNAVAILABLE` without changing state or appending a ledger row.

`GET /engagements/{id}/tasks`, `/findings`, and `/plans` return arrays of
`WorkflowTask`, `Finding`, and `ValidationPlan` for the engagement, ordered by
text ID with PostgreSQL's `C` collation. An empty collection returns `[]`.
An unknown engagement returns 404.

## Promoting a finding

`POST /engagements/{id}/finding-promotions` is the status writer for human
review. The frozen request binds `event_id`, engagement and finding IDs,
expected and target statuses, operator identity and timestamp, plus the M7
artifact SHA-256 and ledger record hash. Sign the sorted-key, compact UTF-8 JSON
of every request field except `promotion_signature` with the operator's Ed25519
key. The signature object uses the existing `{signer_id, signature}` shape.

M7 must first accept `/link`, which persists an append-only PostgreSQL receipt
for the exact artifact, finding, engagement and ledger row. M2 locks the
engagement and finding, verifies that receipt, appends the human audit event and
updates status in one transaction. Replaying the same event and body returns the
original ledger hash; stale status, missing evidence, signature failure and
conflicting event reuse leave both status and ledger unchanged. New findings
still start at `HYPOTHESIS`. Append-only status history permanently consumes
each promotion event, including after a finding cycles through later statuses.

The upgrade intentionally does not trust the former service-local SQLite link
index. Re-submit existing `/link` requests to create durable receipts before
promoting or reporting those findings; CAS uploads remain idempotent.

## Signing a validation transition

This compatibility contract remains documented for a future, separately
approved removal of the active-validation pause; the endpoint currently returns
403 `TRANSITION_UNAVAILABLE` before applying a plan approval.
Every `HUMAN_OPERATOR` transition must carry a valid Ed25519 signature from
`ORCHESTRATOR_OPERATOR_PUBLIC_KEYS`, including transitions whose target is not
human-only. The signature authenticates the operator and binds the actor,
engagement, edge, event ID, timestamp, and optional plan fields in the canonical
envelope. Human-only target states retain the same signature and plan guards.

`AI_AGENT` and `SYSTEM` transition callers authenticate with a bearer credential
configured in `ORCHESTRATOR_TRANSITION_CALLERS`. This variable is a JSON array;
each entry has exactly `token`, `actor_type`, `actor_id`, `engagement_ids`, and
`transitions`. Tokens must contain at least 32 non-whitespace ASCII characters,
human actor types are rejected, and every engagement UUID and `[from, to]` edge
is an explicit allowlist entry. Missing or malformed configuration trusts no
non-human caller. For example:

```json
[{"token":"replace-with-a-long-random-service-secret","actor_type":"AI_AGENT","actor_id":"agent-runtime:triage","engagement_ids":["6f9619ff-8b86-d011-b42d-00cf4fc964ff"],"transitions":[["DISCOVERY_PASSIVE","ANALYTICAL_TRIAGE"]]}]
```

Provision these secrets through the service secret store and have production
ingress strip untrusted `Authorization` headers before adding the credential
for its authenticated workload. Rotate or remove an entry when its actor,
engagement assignment, or edge authority changes. The standalone killswitch
endpoint remains credential-free by design and records server-derived
`orchestrator:killswitch` attribution.

For `AWAITING_HITL_GATE → CONTROLLED_VALIDATION`, select the plan from the
engagement's plan listing. Compute its digest from the full returned object,
including `approved_action`, nulls, and both stored approval records. A Python client can hash
the decoded plan object with the following expression.

```python
canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
approved_plan_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
```

Set `approved_plan_id` to the plan UUID and `approved_plan_hash` to this
digest **before** signing `TransitionEvent.canonical_envelope()`. M2 checks the
signature, resolves the ID within the same engagement, and holds a shared lock
on the plan through the state update and ledger commit. A valid signature
with an incomplete binding receives 422 `PLAN_BINDING_REQUIRED`. A missing
plan receives 404 `PLAN_NOT_FOUND`. A stale digest receives 409
`PLAN_HASH_MISMATCH`; a plan without an exact action receives 422
`PLAN_ACTION_REQUIRED`. A rejected event leaves the state and ledger intact.

The frozen database uses a text plan key. ADR-0019 references the canonical
lowercase, hyphenated UUID spelling of that key. Legacy text IDs remain
listable. An activatable row additionally carries `approved_action` and
`action_digest`. The action binds scheme, normalized authority and explicit
port, method, raw path/query, canonical end-to-end header bytes, body SHA-256,
expected delta, maximum executions, expiry, and nonce. Each required approver
signs the raw 32-byte action digest. M2 verifies those signatures before the
transition, while the transition signer binds the complete plan row.

`GET /engagements/{id}/active-plan` succeeds only in `CONTROLLED_VALIDATION`
when the current plan row still matches the plan hash in the latest transition.
M3 and M4 use this live binding on every admission. Legacy or proposal rows with
no action remain listable but receive `PLAN_ACTION_REQUIRED` if submitted for
activation. Ledger verification uses historical event payloads and needs no
live plan lookup.
listable. The signed row covers `engagement_id`, `id`, `blast_radius`,
`approved_action`, `approver_sig`, and `second_approver_sig`. The action binds
scheme, normalized authority and explicit port, raw path and query, method,
all end-to-end caller headers, body digest, expected response delta, execution
count, expiry, and nonce. Stored approval signatures cover its canonical JSON.
Once the transition commits, a database trigger makes the referenced plan row
immutable. Ledger verification uses the historical event payload and needs no
live plan lookup.

While the engagement is in `CONTROLLED_VALIDATION`, `GET /state` also returns
the current `approval` only when the stored row still hashes to the signed
transition. M3 compares that action with M4's canonical live request before
reserving capacity, and M4 checks the same plan identity again immediately
before origin work.

## Audit delivery

State transitions and their ledger appends remain synchronous, signed where
required, and atomic under the existing engagement row lock. The default audit
API also retains its synchronous 201/200 ledger-receipt behavior.

ADR-0017 asynchronous non-transition audit delivery is opt-in. Configure
`ORCHESTRATOR_AUDIT_OUTBOX` to a persistent local SQLite file. All participating
orchestrator processes for an engagement must share that same outbox domain.
Separate host-local files cannot coordinate conflicting queued idempotency keys
before PostgreSQL append; this configuration is not a multi-host queue protocol.
Keep the outbox file and its WAL on persistent storage with a private parent
directory. Leaving the variable unset creates no queue or background worker.

Authenticated M4 callers send `Prefer: respond-async` and one UUID
`Idempotency-Key` to `POST /engagements/{id}/audit-events`. A 202 response means
SQLite WAL/FULL has durably accepted the validated event, not that PostgreSQL
has appended it. Duplicate keys with identical normalized payloads are stable;
conflicting payloads receive 409. Actor authentication, wire validation and
engagement checks remain required.

`GET /engagements/{id}/audit-events/{event_id}` uses the same M4 authentication
and returns 202 while queued, 200 with the committed ledger record, or 404 for an
unknown event. A worker retries accepted jobs using the existing idempotent
ledger writer. It acknowledges the queue only after PostgreSQL commits. A crash
between append and acknowledgment replays the same key and returns the original
record, continuing the hash chain once. No queue transaction is held while
waiting for a PostgreSQL engagement lock. Shutdown is bounded; unacknowledged
jobs remain on disk for restart.

Outbox mode keeps one idle SQLite WAL connection open while every writer still
commits with FULL durability. Non-transition audit requests and delivery use a
separate PostgreSQL pool with four connections, at most eight waiters, and a
250 ms acquisition timeout. Overload returns 503 before acceptance; the caller
retains its durable job for retry. State, transitions, and killswitch keep the
original pool. This also bounds audit requests waiting in shared HTTP workers;
it does not promise isolation from arbitrary traffic to other endpoints.

Back up and restore the outbox consistently with the ledger, and retain pending
jobs during outages. An unavailable/full outbox fails acceptance instead of
returning a false 202. Evidence promotion still requires the actual durable
artifact and ledger link through the existing evidence verification gate.

## Durable killswitch control

Every halt transition and signed reset already appends an immutable ledger row
in the same transaction as `engagements.current_state`; that row is the
killswitch outbox. Its sequence is exposed as `X-Killswitch-Epoch` on the state
API. M2 monotonically mirrors `<epoch>:<halted>` into
`redops:killswitch:v1:<engagement>` and publishes halt notices in the same Redis
Lua operation. A failed mirror never changes the committed halt: later state
reads replay the ledger-derived control, while M3 and M4 compare the durable
epoch and fail closed until Redis catches up.

Run the full suite with disposable `ORCHESTRATOR_TEST_DATABASE_URL` and
`ORCHESTRATOR_TEST_REDIS_URL`, followed by `mypy --strict` using this service's
configuration. New delivery tests cover durable acceptance, restart and lost
acknowledgment replay, synchronous/asynchronous conflicts, signature-preserving
transition interleaving, and storage failures.

## ADR-0018 and ADR-0019 verification

Local verification used Python 3.12.14, Pydantic 2.14.4, PostgreSQL 17.12
with the frozen `db/schema.sql`, and Redis 7.4.12. From the repository root,
the following commands used a disposable database and Redis instance.
`test.env` activated the scratch virtual environment, set
`ORCHESTRATOR_TEST_DATABASE_URL` and `ORCHESTRATOR_TEST_REDIS_URL`, and put
`packages/contracts-py` on `PYTHONPATH`.

```sh
source /workspace/work/test.env
set -o pipefail
python -m pytest -q --capture=tee-sys apps/orchestrator | tee /workspace/work/orchestrator-verification.log
python -m pytest -q packages/contracts-py
python -m pytest -q apps/orchestrator/tests/test_contract_database_parity.py
python -m mypy --strict --config-file apps/orchestrator/pyproject.toml --cache-dir /workspace/work/checks-mypy-orchestrator apps/orchestrator
python -m mypy --strict --config-file packages/contracts-py/pyproject.toml --cache-dir /workspace/work/checks-mypy-contracts packages/contracts-py
```

The orchestrator passed 92 tests, contracts passed 77, and the separate live
parity run passed all 9 tests. No tests skipped. The sole orchestrator warning
was the upstream Starlette/httpx deprecation. The killswitch measured p99s
were 13.91, 14.72, and 14.82 ms, giving a median of 14.72 ms against the
50 ms gate. Strict mypy 2.4.1 passed on 15 orchestrator files and 11 contracts
files. The historical two-row ledger fixture reproduced both original digests
and the pre-ADR human signature.

TypeScript was regenerated with the schema command in
`packages/contracts-py/pyproject.toml` and `json-schema-to-typescript@15.0.4`.
A second generation compared byte-for-byte equal with `cmp`. The generator
emitted Node deprecation DEP0187. The field-level serializer requires Pydantic
2.12 or later. All 77 contracts tests also passed at the 2.12.0 floor, with
two upstream union-serialization warnings.
