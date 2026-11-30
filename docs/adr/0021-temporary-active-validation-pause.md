# ADR-0021. Pause active validation while signed bindings are unavailable

The stored approvals do not bind both the exact outbound action and the manifest digest approved at RoE lock. This applies to all engagements on the current schema, including ones already in CONTROLLED_VALIDATION.

M2 returns HTTP 423 with ACTIVE_VALIDATION_PAUSED for every validation-admission lookup. There is no allow setting or per-engagement exception. M3 consults this endpoint before granting a reservation. M4 uses it before HTTP or CONNECT processing and again for the final pre-origin check. A missing endpoint or an unavailable authority denies admission. The ordinary state endpoint continues to serve review, reporting, and kill-switch reconciliation. The pause does not change stored engagement state.

When deploying containment, quiesce and drain the old proxy and policy instances before reopening ingress. Already dispatched requests cannot be recalled. Confirm both HTTP and CONNECT are refused and no reservation or origin connection is created. The service processes must call the orchestrator directly or through routing that preserves the exact admission path. Keep the pause until a separate reviewed change verifies the signed request and locked manifest together and tests legacy approvals fail closed. Restoring the old state-only admission path would reopen both findings.
