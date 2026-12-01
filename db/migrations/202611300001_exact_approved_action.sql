ALTER TABLE validation_plans ADD COLUMN approved_action jsonb CHECK (approved_action IS NULL OR (
    jsonb_typeof(approved_action) = 'object'
    AND approved_action - ARRAY[
        'scheme', 'authority', 'method', 'path_and_query', 'headers', 'body_sha256',
        'expected_delta', 'max_executions', 'expires_at', 'nonce'
    ] = '{}'::jsonb
    AND approved_action ->> 'scheme' IN ('http', 'https')
    AND jsonb_typeof(approved_action -> 'authority') = 'string'
    AND jsonb_typeof(approved_action -> 'method') = 'string'
    AND jsonb_typeof(approved_action -> 'path_and_query') = 'string'
    AND jsonb_typeof(approved_action -> 'headers') = 'array'
    AND approved_action ->> 'body_sha256' ~ '^[0-9a-f]{64}$'
    AND jsonb_typeof(approved_action -> 'expected_delta') = 'string'
    AND jsonb_typeof(approved_action -> 'max_executions') = 'number'
    AND jsonb_typeof(approved_action -> 'expires_at') = 'string'
    AND jsonb_typeof(approved_action -> 'nonce') = 'string'
) IS TRUE);

-- An approval nonce is global: an operator's signature over one canonical action
-- cannot be copied into a second plan row (carried over from PR #9's binding).
CREATE UNIQUE INDEX validation_plans_action_nonce_idx
    ON validation_plans ((approved_action ->> 'nonce'))
    WHERE approved_action IS NOT NULL;

CREATE FUNCTION reject_approved_plan_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM immutable_audit_log
        WHERE engagement_id = OLD.engagement_id
          AND payload->>'to_state' = 'CONTROLLED_VALIDATION'
          AND payload->>'approved_plan_id' = OLD.id
    ) THEN
        RAISE EXCEPTION 'an approved validation plan is immutable (%)', TG_OP
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER approved_plan_immutable
BEFORE UPDATE OR DELETE ON validation_plans
FOR EACH ROW EXECUTE FUNCTION reject_approved_plan_mutation();

CREATE FUNCTION reject_validation_plan_truncate() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM validation_plans AS p
        JOIN immutable_audit_log AS l ON l.engagement_id = p.engagement_id
        WHERE l.payload->>'to_state' = 'CONTROLLED_VALIDATION'
          AND l.payload->>'approved_plan_id' = p.id
    ) THEN
        RAISE EXCEPTION 'validation plans containing approvals cannot be truncated'
            USING ERRCODE = '55000';
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER validation_plan_no_truncate
BEFORE TRUNCATE ON validation_plans
FOR EACH STATEMENT EXECUTE FUNCTION reject_validation_plan_truncate();
