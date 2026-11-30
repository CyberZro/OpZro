# ADR-0021: Exact Validation Action Binding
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
