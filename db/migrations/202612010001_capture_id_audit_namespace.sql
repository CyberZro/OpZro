-- A capture_event_id names a scoped-proxy audit event. The orchestrator keeps
-- audit-only event IDs (payload ? 'actor_kind') in a namespace separate from
-- transition event IDs, so the capture uniqueness guard counts audit rows only.
-- A transition that reuses a capture's event_id no longer voids its link.
CREATE OR REPLACE VIEW verified_finding_evidence AS
SELECT l.engagement_id,
       l.payload->'payload'->>'finding_id' AS finding_id,
       l.payload->'payload'->>'evidence_sha256' AS sha256,
       l.record_hash, l.seq_id AS ledger_seq_id
FROM immutable_audit_log l
JOIN findings f
  ON f.engagement_id = l.engagement_id
 AND f.id = l.payload->'payload'->>'finding_id'
WHERE l.payload->>'actor_kind' = 'SYSTEM'
  AND l.payload->>'actor_id' = 'scoped-proxy'
  AND l.payload->>'event_type' = 'FINDING_EVIDENCE_LINKED'
  AND l.payload->'payload'->>'engagement_id' = l.engagement_id::text
  AND l.payload->'payload'->>'evidence_purpose' = 'FINDING_VALIDATION'
  AND l.payload->'payload'->'evidence_acknowledged' = 'true'::jsonb
  AND (
      SELECT count(*) FROM immutable_audit_log duplicate
      WHERE duplicate.record_hash = l.record_hash
  ) = 1
  AND (
      SELECT count(*) FROM immutable_audit_log capture_id
      WHERE capture_id.engagement_id = l.engagement_id
        AND capture_id.payload ? 'actor_kind'
        AND capture_id.payload->>'event_id' =
            l.payload->'payload'->>'capture_event_id'
  ) = 1
  AND EXISTS (
      SELECT 1 FROM immutable_audit_log capture
      WHERE capture.engagement_id = l.engagement_id
        AND capture.payload->>'event_id' =
            l.payload->'payload'->>'capture_event_id'
        AND capture.seq_id < l.seq_id
        AND capture.payload->>'actor_kind' = 'SYSTEM'
        AND capture.payload->>'actor_id' = 'scoped-proxy'
        AND capture.payload->>'event_type' IN ('PROXY_REQUEST_COMPLETED', 'PROXY_REQUEST_INCOMPLETE')
        AND capture.payload->'payload'->>'evidence_sha256' =
            l.payload->'payload'->>'evidence_sha256'
        AND capture.payload->'payload'->'evidence_acknowledged' = 'true'::jsonb
  );
