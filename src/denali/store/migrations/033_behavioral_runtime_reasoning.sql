CREATE UNIQUE INDEX IF NOT EXISTS activity_event_tenant_id_id_idx
    ON activity_event (tenant_id, id);

CREATE TABLE runtime_behavior_job (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES denali_tenant(id) ON DELETE CASCADE,
    state text NOT NULL DEFAULT 'queued' CHECK (
        state IN ('queued', 'running', 'succeeded', 'failed')
    ),
    window_hours integer NOT NULL DEFAULT 24 CHECK (window_hours BETWEEN 1 AND 168),
    requested_by text NOT NULL CHECK (char_length(requested_by) BETWEEN 1 AND 256),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 5),
    modal_call_id text,
    result jsonb CHECK (result IS NULL OR jsonb_typeof(result) = 'object'),
    error_summary text CHECK (error_summary IS NULL OR char_length(error_summary) <= 500),
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    completed_at timestamptz,
    lease_expires_at timestamptz,
    UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX runtime_behavior_job_active_idx
    ON runtime_behavior_job (tenant_id)
    WHERE state IN ('queued', 'running');

CREATE INDEX runtime_behavior_job_tenant_created_idx
    ON runtime_behavior_job (tenant_id, created_at DESC, id);

CREATE TABLE runtime_behavior_evaluation (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    job_id uuid NOT NULL,
    execution_key text NOT NULL CHECK (char_length(execution_key) = 64),
    window_started_at timestamptz NOT NULL,
    window_ended_at timestamptz NOT NULL,
    anomaly_score integer NOT NULL CHECK (anomaly_score BETWEEN 0 AND 100),
    signals jsonb NOT NULL CHECK (jsonb_typeof(signals) = 'array'),
    evidence_quality text NOT NULL CHECK (
        evidence_quality IN ('sufficient', 'partial', 'insufficient')
    ),
    reasoner_verdict text NOT NULL CHECK (
        reasoner_verdict IN ('allowed', 'suspicious', 'violation', 'inconclusive', 'not_run')
    ),
    disposition text NOT NULL CHECK (
        disposition IN ('no_candidate', 'behavioral_candidate', 'inconclusive')
    ),
    model_name text NOT NULL CHECK (char_length(model_name) BETWEEN 1 AND 256),
    model_revision text NOT NULL CHECK (char_length(model_revision) BETWEEN 1 AND 256),
    policy_digest text NOT NULL CHECK (char_length(policy_digest) = 64),
    input_digest text NOT NULL CHECK (char_length(input_digest) = 64),
    reason_codes jsonb NOT NULL CHECK (jsonb_typeof(reason_codes) = 'array'),
    missing_evidence jsonb NOT NULL CHECK (jsonb_typeof(missing_evidence) = 'array'),
    rationale text NOT NULL CHECK (char_length(rationale) <= 1000),
    detection_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT runtime_behavior_evaluation_window_order CHECK (
        window_ended_at >= window_started_at
    ),
    CONSTRAINT runtime_behavior_evaluation_job_fk
        FOREIGN KEY (tenant_id, job_id)
        REFERENCES runtime_behavior_job (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_behavior_evaluation_detection_fk
        FOREIGN KEY (tenant_id, detection_id)
        REFERENCES runtime_detection (tenant_id, id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, job_id, execution_key),
    UNIQUE (tenant_id, id)
);

CREATE INDEX runtime_behavior_evaluation_tenant_created_idx
    ON runtime_behavior_evaluation (tenant_id, created_at DESC, id);

CREATE INDEX runtime_behavior_evaluation_candidate_idx
    ON runtime_behavior_evaluation (tenant_id, disposition, created_at DESC)
    WHERE disposition = 'behavioral_candidate';

CREATE TABLE runtime_behavior_evaluation_activity (
    tenant_id uuid NOT NULL,
    evaluation_id uuid NOT NULL,
    activity_id uuid NOT NULL,
    role text NOT NULL CHECK (char_length(role) BETWEEN 1 AND 64),
    CONSTRAINT runtime_behavior_evaluation_activity_evaluation_fk
        FOREIGN KEY (tenant_id, evaluation_id)
        REFERENCES runtime_behavior_evaluation (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_behavior_evaluation_activity_event_fk
        FOREIGN KEY (tenant_id, activity_id)
        REFERENCES activity_event (tenant_id, id) ON DELETE RESTRICT,
    PRIMARY KEY (tenant_id, evaluation_id, activity_id)
);

CREATE TABLE runtime_behavior_evaluation_asset (
    tenant_id uuid NOT NULL,
    evaluation_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    role text NOT NULL CHECK (char_length(role) BETWEEN 1 AND 64),
    CONSTRAINT runtime_behavior_evaluation_asset_evaluation_fk
        FOREIGN KEY (tenant_id, evaluation_id)
        REFERENCES runtime_behavior_evaluation (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_behavior_evaluation_asset_asset_fk
        FOREIGN KEY (tenant_id, asset_id)
        REFERENCES asset (tenant_id, id) ON DELETE RESTRICT,
    PRIMARY KEY (tenant_id, evaluation_id, asset_id)
);

CREATE FUNCTION deny_runtime_behavior_evaluation_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'runtime behavior evaluations are append-only';
END;
$$;

CREATE TRIGGER runtime_behavior_evaluation_append_only
    BEFORE UPDATE OR DELETE ON runtime_behavior_evaluation
    FOR EACH ROW EXECUTE FUNCTION deny_runtime_behavior_evaluation_mutation();

CREATE TRIGGER runtime_behavior_evaluation_activity_append_only
    BEFORE UPDATE OR DELETE ON runtime_behavior_evaluation_activity
    FOR EACH ROW EXECUTE FUNCTION deny_runtime_behavior_evaluation_mutation();

CREATE TRIGGER runtime_behavior_evaluation_asset_append_only
    BEFORE UPDATE OR DELETE ON runtime_behavior_evaluation_asset
    FOR EACH ROW EXECUTE FUNCTION deny_runtime_behavior_evaluation_mutation();
