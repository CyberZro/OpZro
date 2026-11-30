-- atlas:txmode file

ALTER TABLE engagements ADD COLUMN active_roe_manifest_hash char(64)
    CHECK (active_roe_manifest_hash ~ '^[0-9a-f]{64}$');
