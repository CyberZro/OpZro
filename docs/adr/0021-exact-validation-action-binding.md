# ADR-0021: Exact Validation Action Binding

**Status:** Proposed — human owner acceptance required.

Validation plans may remain actionless while they are proposals, but only a plan
containing a canonical action envelope can authorize `CONTROLLED_VALIDATION`.
The envelope binds scheme, normalized authority with explicit port, method, raw
path and query, sorted end-to-end header bytes, body SHA-256, expected delta,
execution count, expiry, and nonce. Required operators sign the raw action-digest
bytes; the existing transition signature separately binds the complete stored
plan row and its approvals. The database requires the nonce to be globally
unique, preventing an approval signature from being copied into another plan.

M2 exposes the full plan only when its current row still hashes to the latest
ledger-bound validation transition. M4 resolves that active plan identity and
sends it with a canonical representation of the live request. M3 independently
resolves the same active plan, denies every component mismatch, and atomically
increments durable per-plan execution use in the same Redis CAS that creates the
egress reservation. Expired or exhausted plans deny before origin connection.

Legacy actionless rows remain listable for audit and proposal workflows, but can
never activate or authorize traffic.
**Status:** Proposed — extend ADR-0019's plan-row binding with an immutable
`ApprovedAction` containing scheme, normalized authority with explicit port,
method, raw path and query, ordered end-to-end headers, body digest, expected
delta, maximum executions, expiry, and nonce. Human plan signatures cover its
canonical JSON, and the transition signature continues to cover the complete
plan-row digest. M2 exposes an active plan only while its stored row still
matches that signed digest. M4 derives the same canonical request from the
request it will forward; M3 denies any component or plan-identity mismatch
before its atomic rate/count reservation, and M4 rechecks the plan identity
with the killswitch epoch immediately before origin work. Draft plans may omit
the action, but cannot enter `CONTROLLED_VALIDATION` until an action is present.
