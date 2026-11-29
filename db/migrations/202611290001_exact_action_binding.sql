-- Legacy/proposed plans remain visible but cannot be activated until an operator
-- supplies a complete canonical action, its digest, and an approval signature.
ALTER TABLE validation_plans
    ADD COLUMN approved_action jsonb,
    ADD COLUMN action_digest char(64),
    ADD CONSTRAINT validation_plans_action_digest_check
        CHECK (action_digest ~ '^[0-9a-f]{64}$'),
    ADD CONSTRAINT validation_plans_action_pair_check
        CHECK ((approved_action IS NULL) = (action_digest IS NULL)),
    ADD CONSTRAINT validation_plans_action_approval_check
        CHECK (approved_action IS NULL OR (
            jsonb_typeof(approved_action) = 'object' AND approver_sig IS NOT NULL
        ) IS TRUE);

CREATE UNIQUE INDEX validation_plans_action_nonce_idx
    ON validation_plans ((approved_action ->> 'nonce'))
    WHERE approved_action IS NOT NULL;
