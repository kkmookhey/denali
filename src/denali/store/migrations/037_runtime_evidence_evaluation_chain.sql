CREATE TABLE runtime_evidence_evaluation_job (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    normalization_job_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    behavior_job_id uuid,
    state text NOT NULL DEFAULT 'queued' CHECK (
        state IN ('queued', 'running', 'succeeded', 'failed')
    ),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 5),
    max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 5),
    available_at timestamptz NOT NULL DEFAULT now(),
    modal_call_id text CHECK (modal_call_id IS NULL OR char_length(modal_call_id) <= 256),
    result jsonb CHECK (result IS NULL OR jsonb_typeof(result) = 'object'),
    error_code text CHECK (error_code IS NULL OR char_length(error_code) BETWEEN 1 AND 64),
    error_summary text CHECK (error_summary IS NULL OR char_length(error_summary) <= 500),
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    completed_at timestamptz,
    lease_expires_at timestamptz,
    CHECK (attempt_count <= max_attempts),
    CHECK ((state = 'succeeded') = (result IS NOT NULL)),
    CHECK (
        (state = 'queued' AND completed_at IS NULL AND lease_expires_at IS NULL)
        OR
        (state = 'running' AND started_at IS NOT NULL
          AND completed_at IS NULL AND lease_expires_at IS NOT NULL)
        OR
        (state IN ('succeeded', 'failed')
          AND completed_at IS NOT NULL AND lease_expires_at IS NULL)
    ),
    CONSTRAINT runtime_evidence_evaluation_normalization_fk
        FOREIGN KEY (tenant_id, normalization_job_id)
        REFERENCES runtime_evidence_normalization_job (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_evidence_evaluation_receipt_fk
        FOREIGN KEY (tenant_id, receipt_id)
        REFERENCES runtime_evidence_receipt (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_evidence_evaluation_behavior_fk
        FOREIGN KEY (tenant_id, behavior_job_id)
        REFERENCES runtime_behavior_job (tenant_id, id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, normalization_job_id),
    UNIQUE (tenant_id, receipt_id)
);

CREATE INDEX runtime_evidence_evaluation_claim_idx
    ON runtime_evidence_evaluation_job
       (state, available_at, lease_expires_at, created_at, id)
    WHERE state IN ('queued', 'running');

CREATE INDEX runtime_evidence_evaluation_tenant_created_idx
    ON runtime_evidence_evaluation_job (tenant_id, created_at DESC, id);

ALTER TABLE runtime_behavior_job
    ADD COLUMN available_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN error_code text CHECK (
        error_code IS NULL OR char_length(error_code) BETWEEN 1 AND 64
    );

CREATE INDEX runtime_behavior_job_claim_idx
    ON runtime_behavior_job (state, available_at, lease_expires_at, created_at, id)
    WHERE state IN ('queued', 'running');
