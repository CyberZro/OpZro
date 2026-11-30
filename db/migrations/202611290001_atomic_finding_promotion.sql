-- Persist the evidence link in the authoritative database. Existing final
-- findings remain readable during upgrade, but M9 refuses them until they are
-- relinked and promoted through the guarded writer.
ALTER TABLE findings ADD COLUMN status_event_id uuid;

ALTER TABLE findings ADD CONSTRAINT finding_status_event_required
    CHECK (status = 'HYPOTHESIS' OR status_event_id IS NOT NULL) NOT VALID;

CREATE UNIQUE INDEX findings_status_event_id_idx
    ON findings (engagement_id, status_event_id) WHERE status_event_id IS NOT NULL;

ALTER TABLE immutable_audit_log
    ADD CONSTRAINT immutable_audit_log_evidence_receipt_key
    UNIQUE (engagement_id, seq_id, record_hash);

CREATE TABLE finding_evidence_receipts (
    engagement_id uuid NOT NULL,
    finding_id text NOT NULL,
    sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    ledger_seq_id bigint NOT NULL CHECK (ledger_seq_id > 0),
    record_hash char(64) NOT NULL CHECK (record_hash ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (engagement_id, finding_id, sha256, ledger_seq_id),
    FOREIGN KEY (engagement_id, finding_id) REFERENCES findings (engagement_id, id),
    FOREIGN KEY (engagement_id, ledger_seq_id, record_hash)
        REFERENCES immutable_audit_log (engagement_id, seq_id, record_hash)
);

CREATE VIEW verified_finding_evidence AS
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

CREATE FUNCTION reject_evidence_receipt_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'finding_evidence_receipts is append-only (%)', TG_OP
        USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER finding_evidence_receipts_append_only
BEFORE UPDATE OR DELETE OR TRUNCATE ON finding_evidence_receipts
FOR EACH STATEMENT EXECUTE FUNCTION reject_evidence_receipt_mutation();

CREATE TABLE finding_status_history (
    engagement_id uuid NOT NULL,
    finding_id text NOT NULL,
    event_id uuid NOT NULL,
    from_status finding_status NOT NULL,
    to_status finding_status NOT NULL,
    PRIMARY KEY (engagement_id, event_id),
    FOREIGN KEY (engagement_id, finding_id) REFERENCES findings (engagement_id, id)
);

CREATE FUNCTION reject_finding_status_history_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'finding_status_history is append-only (%)', TG_OP
        USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER finding_status_history_append_only
BEFORE UPDATE OR DELETE OR TRUNCATE ON finding_status_history
FOR EACH STATEMENT EXECUTE FUNCTION reject_finding_status_history_mutation();

CREATE FUNCTION enforce_finding_status_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    promotion jsonb;
    qualifying_evidence boolean;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'HYPOTHESIS' OR NEW.status_event_id IS NOT NULL THEN
            RAISE EXCEPTION 'new findings must start as HYPOTHESIS'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.status IS NOT DISTINCT FROM OLD.status THEN
        IF NEW.status_event_id IS DISTINCT FROM OLD.status_event_id THEN
            RAISE EXCEPTION 'status_event_id may change only with finding status'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.status_event_id IS NULL OR NEW.status_event_id IS NOT DISTINCT FROM OLD.status_event_id THEN
        RAISE EXCEPTION 'finding status changes require a new promotion audit event'
            USING ERRCODE = '23514';
    END IF;

    EXECUTE format(
        'SELECT l.payload->''payload'' FROM %I.immutable_audit_log AS l
         WHERE l.engagement_id = $1 AND l.payload->>''event_id'' = $2
           AND l.payload->>''actor_kind'' = ''HUMAN_OPERATOR''
           AND l.payload->>''event_type'' = ''finding.status_changed''
           AND l.payload->''payload''->>''finding_id'' = $3
           AND l.payload->''payload''->>''from_status'' = $4
           AND l.payload->''payload''->>''to_status'' = $5',
        TG_TABLE_SCHEMA
    ) INTO promotion USING NEW.engagement_id, NEW.status_event_id::text,
        NEW.id, OLD.status::text, NEW.status::text;

    IF promotion IS NULL THEN
        RAISE EXCEPTION 'finding status change is not bound to its human audit event'
            USING ERRCODE = '23514';
    END IF;

    IF NEW.status <> 'HYPOTHESIS' THEN
        EXECUTE format(
            'SELECT EXISTS (SELECT 1 FROM %I.finding_evidence_receipts AS receipt
             WHERE receipt.engagement_id = $1 AND receipt.finding_id = $2
               AND receipt.sha256::text = $3 AND receipt.record_hash::text = $4)',
            TG_TABLE_SCHEMA
             JOIN %I.verified_finding_evidence AS link
               USING (engagement_id, finding_id, sha256, ledger_seq_id, record_hash)
             WHERE receipt.engagement_id = $1 AND receipt.finding_id = $2
               AND receipt.sha256::text = $3 AND receipt.record_hash::text = $4)',
            TG_TABLE_SCHEMA, TG_TABLE_SCHEMA
        ) INTO qualifying_evidence USING NEW.engagement_id, NEW.id,
            promotion->>'evidence_sha256', promotion->>'evidence_record_hash';
        IF NOT qualifying_evidence THEN
            RAISE EXCEPTION 'finding status change requires immutable linked evidence'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    EXECUTE format(
        'INSERT INTO %I.finding_status_history
             (engagement_id, finding_id, event_id, from_status, to_status)
         VALUES ($1, $2, $3, $4, $5)',
        TG_TABLE_SCHEMA
    ) USING NEW.engagement_id, NEW.id, NEW.status_event_id, OLD.status, NEW.status;

    RETURN NEW;
END;
$$;

CREATE TRIGGER finding_status_guard
BEFORE INSERT OR UPDATE OF status, status_event_id ON findings
FOR EACH ROW EXECUTE FUNCTION enforce_finding_status_change();

REVOKE UPDATE (status, status_event_id) ON findings FROM PUBLIC;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON finding_evidence_receipts FROM PUBLIC;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON finding_status_history FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION enforce_finding_status_change() FROM PUBLIC;
