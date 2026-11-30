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

This proposal does not lift the existing active-validation pause. M2 continues
to reject entry to `CONTROLLED_VALIDATION`; M3 grants no reservation for that
state; and M4 rejects it at both listener and final admission checks, even when
all three services report the same digest. Ordinary post-lock state progression,
evidence review, remediation, reporting, and killswitch behavior remain active.

**Unresolved cockpit compatibility:** the current cockpit canonicalizer omits
`roe_manifest_hash` from lock envelopes, so its detached `ROE_LOCKED` signature
cannot satisfy this contract. The cockpit and its signing bridge require a
separately owned update before this proposal can be accepted; M2 fails closed in
the meantime.
