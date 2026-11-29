# ADR-0021: Active RoE Manifest Digest Binding
**Status:** Proposed — pending human-owner sign-off. The transition to
ROE_LOCKED carries the canonical RoE manifest SHA-256 in the signed
TransitionEvent envelope. While holding the engagement row lock, M2 verifies
the human signature, recomputes the digest from the stored frozen manifest,
and atomically persists it with the state transition and immutable ledger row.
An authenticated authority endpoint returns the active digest with state.
M3 and M4 compare their exact provisioned digest on every admission and fail
closed on absent, stale, malformed, or mismatched authority responses. Legacy
events omit the optional field so their signatures and ledger hashes remain
byte-for-byte stable; legacy engagements without an active digest cannot admit
target traffic.
