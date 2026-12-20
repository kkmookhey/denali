ALTER TABLE runtime_evidence_normalization_job
    ADD CONSTRAINT runtime_evidence_normalization_job_receipt_identity
    UNIQUE (tenant_id, id, receipt_id);

CREATE TABLE runtime_evidence_evaluation_job (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    normalization_job_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'queued' CHECK (
        state IN ('queued', 'running', 'succeeded', 'failed')
    ),
    coverage_state text CHECK (
        coverage_state IS NULL OR coverage_state IN (
            'complete', 'partial', 'unknown', 'not_supported', 'failed'
        )
    ),
    behavior_state text NOT NULL DEFAULT 'not_requested' CHECK (
        behavior_state IN (
            'not_requested', 'pending', 'queued', 'running', 'complete',
            'unsupported', 'inconclusive', 'unavailable', 'abstained', 'failed'
        )
    ),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 5),
    max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 5),
    available_at timestamptz NOT NULL DEFAULT now(),
    modal_call_id text CHECK (
        modal_call_id IS NULL OR char_length(modal_call_id) BETWEEN 1 AND 256
    ),
    result jsonb CHECK (
        result IS NULL OR (
            jsonb_typeof(result) = 'object'
            AND octet_length(result::text) <= 32768
        )
    ),
    error_code text CHECK (
        error_code IS NULL OR error_code IN (
            'evaluation_failed', 'lease_exhausted',
            'worker_timeout', 'worker_unavailable'
        )
    ),
    error_summary text CHECK (error_summary IS NULL OR char_length(error_summary) <= 500),
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    completed_at timestamptz,
    lease_expires_at timestamptz,
    CHECK (attempt_count <= max_attempts),
    CHECK (
        (state = 'queued'
          AND result IS NULL AND coverage_state IS NULL
          AND completed_at IS NULL AND lease_expires_at IS NULL)
        OR
        (state = 'running'
          AND result IS NULL AND coverage_state IS NULL
          AND started_at IS NOT NULL AND completed_at IS NULL
          AND lease_expires_at IS NOT NULL
          AND error_code IS NULL AND error_summary IS NULL)
        OR
        (state = 'succeeded'
          AND result IS NOT NULL
          AND coverage_state IN ('complete', 'partial', 'unknown', 'not_supported')
          AND completed_at IS NOT NULL AND lease_expires_at IS NULL
          AND error_code IS NULL AND error_summary IS NULL)
        OR
        (state = 'failed'
          AND result IS NULL AND coverage_state = 'failed'
          AND completed_at IS NOT NULL AND lease_expires_at IS NULL
          AND error_code IS NOT NULL AND error_summary IS NOT NULL)
    ),
    CONSTRAINT runtime_evidence_evaluation_normalization_fk
        FOREIGN KEY (tenant_id, normalization_job_id, receipt_id)
        REFERENCES runtime_evidence_normalization_job
                   (tenant_id, id, receipt_id) ON DELETE RESTRICT,
    CONSTRAINT runtime_evidence_evaluation_receipt_fk
        FOREIGN KEY (tenant_id, receipt_id)
        REFERENCES runtime_evidence_receipt (tenant_id, id) ON DELETE RESTRICT,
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
    ADD COLUMN source_evaluation_job_id uuid,
    ADD COLUMN available_at timestamptz,
    ADD COLUMN max_attempts integer NOT NULL DEFAULT 5 CHECK (
        max_attempts BETWEEN 1 AND 5
    ),
    ADD COLUMN error_code text CHECK (
        error_code IS NULL OR error_code IN (
            'evaluation_failed', 'lease_exhausted',
            'worker_timeout', 'worker_unavailable'
        )
    ),
    ADD COLUMN reasoner_status text CHECK (
        reasoner_status IS NULL OR reasoner_status IN (
            'pending', 'running', 'complete', 'unsupported',
            'inconclusive', 'unavailable', 'abstained', 'failed'
        )
    ),
    ADD CONSTRAINT runtime_behavior_job_attempt_limit
        CHECK (attempt_count <= max_attempts),
    ADD CONSTRAINT runtime_behavior_job_source_evaluation_fk
        FOREIGN KEY (tenant_id, source_evaluation_job_id)
        REFERENCES runtime_evidence_evaluation_job (tenant_id, id) ON DELETE RESTRICT;

UPDATE runtime_behavior_job
SET available_at = created_at
WHERE available_at IS NULL;

ALTER TABLE runtime_behavior_job
    ALTER COLUMN available_at SET DEFAULT now(),
    ALTER COLUMN available_at SET NOT NULL;

CREATE UNIQUE INDEX runtime_behavior_job_source_evaluation_idx
    ON runtime_behavior_job (tenant_id, source_evaluation_job_id)
    WHERE source_evaluation_job_id IS NOT NULL;

-- Keep runtime_behavior_job_active_idx during the rolling deployment. Old
-- containers still use its partial conflict target, and the new reconciler
-- serializes source-bound jobs behind any active legacy/manual job.
CREATE INDEX runtime_behavior_job_claim_idx
    ON runtime_behavior_job (state, available_at, lease_expires_at, created_at, id)
    WHERE state IN ('queued', 'running');
