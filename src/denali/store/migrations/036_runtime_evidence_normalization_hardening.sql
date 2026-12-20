ALTER TABLE runtime_evidence_normalization_job
    ADD COLUMN available_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE runtime_evidence_object_cleanup_job
    ADD COLUMN available_at timestamptz NOT NULL DEFAULT now();

DROP INDEX runtime_evidence_job_claim_idx;
CREATE INDEX runtime_evidence_job_claim_idx
    ON runtime_evidence_normalization_job
       (state, available_at, lease_expires_at, created_at, id)
    WHERE state IN ('queued', 'running');

DROP INDEX runtime_evidence_cleanup_claim_idx;
CREATE INDEX runtime_evidence_cleanup_claim_idx
    ON runtime_evidence_object_cleanup_job
       (state, available_at, lease_expires_at, created_at, id)
    WHERE state IN ('queued', 'running');

ALTER TABLE activity_event
    ADD CONSTRAINT activity_event_tenant_id_unique
    UNIQUE USING INDEX activity_event_tenant_id_id_idx;

CREATE TABLE runtime_evidence_activity_link (
    tenant_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    activity_id uuid NOT NULL,
    relation text NOT NULL CHECK (relation IN ('observed', 'duplicate')),
    record_sha256 text NOT NULL CHECK (record_sha256 ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, receipt_id, activity_id),
    CONSTRAINT runtime_evidence_activity_link_receipt_fk
        FOREIGN KEY (tenant_id, receipt_id)
        REFERENCES runtime_evidence_receipt (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_evidence_activity_link_activity_fk
        FOREIGN KEY (tenant_id, activity_id)
        REFERENCES activity_event (tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX runtime_evidence_activity_link_activity_idx
    ON runtime_evidence_activity_link (tenant_id, activity_id, receipt_id);

CREATE FUNCTION deny_runtime_evidence_activity_link_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'runtime evidence activity links are append-only';
END;
$$;

CREATE TRIGGER runtime_evidence_activity_link_append_only
    BEFORE UPDATE OR DELETE ON runtime_evidence_activity_link
    FOR EACH ROW EXECUTE FUNCTION deny_runtime_evidence_activity_link_mutation();
