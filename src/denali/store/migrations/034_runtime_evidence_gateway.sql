CREATE TABLE runtime_sensor_enrollment (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES denali_tenant(id) ON DELETE RESTRICT,
    token_digest text NOT NULL UNIQUE CHECK (token_digest ~ '^[0-9a-f]{64}$'),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 120),
    environment text NOT NULL CHECK (
        char_length(environment) BETWEEN 1 AND 64
        AND environment ~ '^[a-z0-9][a-z0-9_-]*$'
    ),
    source_contract text NOT NULL CHECK (
        source_contract IN ('openshell', 'runtime_sensor')
    ),
    workload_asset_id uuid,
    expected_cadence_seconds integer NOT NULL CHECK (
        expected_cadence_seconds BETWEEN 10 AND 86400
    ),
    state text NOT NULL DEFAULT 'pending' CHECK (
        state IN ('pending', 'consumed', 'expired', 'revoked')
    ),
    created_by text NOT NULL CHECK (char_length(created_by) BETWEEN 1 AND 256),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    CHECK (expires_at > created_at),
    CHECK ((state = 'consumed') = (consumed_at IS NOT NULL)),
    CHECK ((state = 'revoked') = (revoked_at IS NOT NULL)),
    CONSTRAINT runtime_sensor_enrollment_workload_fk
        FOREIGN KEY (tenant_id, workload_asset_id)
        REFERENCES asset (tenant_id, id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, id)
);

CREATE INDEX runtime_sensor_enrollment_tenant_state_idx
    ON runtime_sensor_enrollment (tenant_id, state, created_at DESC, id);

CREATE TABLE runtime_sensor (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES denali_tenant(id) ON DELETE RESTRICT,
    enrollment_id uuid NOT NULL,
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 120),
    environment text NOT NULL CHECK (
        char_length(environment) BETWEEN 1 AND 64
        AND environment ~ '^[a-z0-9][a-z0-9_-]*$'
    ),
    source_contract text NOT NULL CHECK (
        source_contract IN ('openshell', 'runtime_sensor')
    ),
    workload_asset_id uuid,
    expected_cadence_seconds integer NOT NULL CHECK (
        expected_cadence_seconds BETWEEN 10 AND 86400
    ),
    epoch integer NOT NULL DEFAULT 1 CHECK (epoch BETWEEN 1 AND 2147483647),
    lifecycle_state text NOT NULL DEFAULT 'active' CHECK (
        lifecycle_state IN ('active', 'disabled', 'deleted')
    ),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    disabled_at timestamptz,
    deleted_at timestamptz,
    schema_rejection_count bigint NOT NULL DEFAULT 0 CHECK (schema_rejection_count >= 0),
    last_schema_rejection_at timestamptz,
    last_unsupported_schema_version text CHECK (
        last_unsupported_schema_version IS NULL
        OR (
            char_length(last_unsupported_schema_version) BETWEEN 1 AND 64
            AND last_unsupported_schema_version ~ '^[a-z0-9][a-z0-9._-]*$'
        )
    ),
    CHECK ((schema_rejection_count = 0) = (last_schema_rejection_at IS NULL)),
    CHECK (
        (lifecycle_state = 'active' AND disabled_at IS NULL AND deleted_at IS NULL)
        OR (lifecycle_state = 'disabled' AND disabled_at IS NOT NULL AND deleted_at IS NULL)
        OR (lifecycle_state = 'deleted' AND deleted_at IS NOT NULL)
    ),
    CONSTRAINT runtime_sensor_enrollment_fk
        FOREIGN KEY (tenant_id, enrollment_id)
        REFERENCES runtime_sensor_enrollment (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_sensor_workload_fk
        FOREIGN KEY (tenant_id, workload_asset_id)
        REFERENCES asset (tenant_id, id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, enrollment_id)
);

CREATE INDEX runtime_sensor_tenant_lifecycle_idx
    ON runtime_sensor (tenant_id, lifecycle_state, updated_at DESC, id);

CREATE TABLE runtime_sensor_key (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    sensor_id uuid NOT NULL,
    key_version integer NOT NULL CHECK (key_version BETWEEN 1 AND 1000000),
    algorithm text NOT NULL DEFAULT 'ed25519' CHECK (algorithm = 'ed25519'),
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    public_key_fingerprint text NOT NULL CHECK (
        public_key_fingerprint ~ '^[0-9a-f]{64}$'
    ),
    state text NOT NULL DEFAULT 'active' CHECK (
        state IN ('active', 'superseded', 'revoked')
    ),
    created_at timestamptz NOT NULL DEFAULT now(),
    superseded_at timestamptz,
    revoked_at timestamptz,
    CHECK ((state = 'superseded') = (superseded_at IS NOT NULL)),
    CHECK ((state = 'revoked') = (revoked_at IS NOT NULL)),
    CONSTRAINT runtime_sensor_key_sensor_fk
        FOREIGN KEY (tenant_id, sensor_id)
        REFERENCES runtime_sensor (tenant_id, id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, sensor_id, id),
    UNIQUE (tenant_id, sensor_id, key_version),
    UNIQUE (tenant_id, sensor_id, public_key_fingerprint)
);

CREATE UNIQUE INDEX runtime_sensor_key_active_idx
    ON runtime_sensor_key (tenant_id, sensor_id)
    WHERE state = 'active';

CREATE TABLE runtime_sensor_nonce (
    tenant_id uuid NOT NULL,
    sensor_id uuid NOT NULL,
    key_id uuid NOT NULL,
    nonce_digest text NOT NULL CHECK (nonce_digest ~ '^[0-9a-f]{64}$'),
    signed_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (expires_at >= signed_at),
    CONSTRAINT runtime_sensor_nonce_sensor_fk
        FOREIGN KEY (tenant_id, sensor_id)
        REFERENCES runtime_sensor (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT runtime_sensor_nonce_key_fk
        FOREIGN KEY (tenant_id, sensor_id, key_id)
        REFERENCES runtime_sensor_key (tenant_id, sensor_id, id) ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, sensor_id, key_id, nonce_digest)
);

CREATE INDEX runtime_sensor_nonce_expiry_idx
    ON runtime_sensor_nonce (expires_at);

CREATE TABLE runtime_sensor_rate_window (
    tenant_id uuid NOT NULL,
    sensor_id uuid NOT NULL,
    window_started_at timestamptz NOT NULL,
    initiation_count integer NOT NULL DEFAULT 0 CHECK (initiation_count >= 0),
    accepted_batch_count integer NOT NULL DEFAULT 0 CHECK (accepted_batch_count >= 0),
    accepted_bytes bigint NOT NULL DEFAULT 0 CHECK (accepted_bytes >= 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT runtime_sensor_rate_window_sensor_fk
        FOREIGN KEY (tenant_id, sensor_id)
        REFERENCES runtime_sensor (tenant_id, id) ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, sensor_id, window_started_at)
);

CREATE INDEX runtime_sensor_rate_window_expiry_idx
    ON runtime_sensor_rate_window (window_started_at, tenant_id, sensor_id);

CREATE TABLE runtime_evidence_upload_intent (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    sensor_id uuid NOT NULL,
    key_id uuid NOT NULL,
    sensor_epoch integer NOT NULL CHECK (sensor_epoch BETWEEN 1 AND 2147483647),
    state text NOT NULL DEFAULT 'staging' CHECK (
        state IN ('staging', 'accepted', 'expired', 'rejected')
    ),
    source_contract text NOT NULL CHECK (
        source_contract IN ('openshell', 'runtime_sensor')
    ),
    requested_schema_version text NOT NULL CHECK (
        char_length(requested_schema_version) BETWEEN 1 AND 64
        AND requested_schema_version ~ '^[a-z0-9][a-z0-9._-]*$'
    ),
    resolved_schema_version text NOT NULL CHECK (
        char_length(resolved_schema_version) BETWEEN 1 AND 64
        AND resolved_schema_version ~ '^[a-z0-9][a-z0-9._-]*$'
    ),
    CHECK (
        (source_contract = 'openshell'
          AND requested_schema_version = '1' AND resolved_schema_version = '1')
        OR
        (source_contract = 'runtime_sensor'
          AND requested_schema_version = '1' AND resolved_schema_version = '1')
    ),
    content_type text NOT NULL CHECK (content_type IN ('application/gzip', 'application/zip')),
    object_key text CHECK (
        object_key IS NULL
        OR object_key =
          'runtime-evidence/v1/' || tenant_id::text || '/' || sensor_id::text || '/'
          || sensor_epoch::text || '/' || id::text
          || CASE content_type
               WHEN 'application/zip' THEN '.zip'
               WHEN 'application/gzip' THEN '.gz'
             END
    ),
    expected_bytes bigint NOT NULL CHECK (expected_bytes BETWEEN 1 AND 262144000),
    batch_digest text NOT NULL CHECK (batch_digest ~ '^[0-9a-f]{64}$'),
    storage_observed_bytes bigint CHECK (
        storage_observed_bytes IS NULL
        OR storage_observed_bytes BETWEEN 0 AND 262144000
    ),
    storage_observed_digest text CHECK (
        storage_observed_digest IS NULL
        OR storage_observed_digest ~ '^[0-9a-f]{64}$'
    ),
    storage_checked_at timestamptz,
    sequence_start bigint NOT NULL CHECK (
        sequence_start BETWEEN 1 AND 9223372036854775806
    ),
    sequence_end bigint NOT NULL CHECK (
        sequence_end BETWEEN sequence_start AND 9223372036854775806
    ),
    source_observed_started_at timestamptz NOT NULL,
    source_observed_ended_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    accepted_at timestamptz,
    rejected_at timestamptz,
    rejection_code text CHECK (
        rejection_code IS NULL OR char_length(rejection_code) BETWEEN 1 AND 64
    ),
    CHECK (source_observed_ended_at >= source_observed_started_at),
    CHECK (expires_at > created_at),
    CHECK ((state = 'accepted') = (accepted_at IS NOT NULL)),
    CHECK ((state = 'rejected') = (rejected_at IS NOT NULL)),
    CHECK ((state = 'rejected') = (rejection_code IS NOT NULL)),
    CHECK (
        (storage_observed_bytes IS NULL)
        = (storage_observed_digest IS NULL)
        AND (storage_observed_bytes IS NULL) = (storage_checked_at IS NULL)
    ),
    CHECK (
        state <> 'accepted'
        OR (
            storage_observed_bytes IS NOT NULL
            AND storage_observed_digest IS NOT NULL
            AND storage_checked_at IS NOT NULL
            AND storage_observed_bytes = expected_bytes
            AND storage_observed_digest = batch_digest
        )
    ),
    CONSTRAINT runtime_evidence_upload_sensor_fk
        FOREIGN KEY (tenant_id, sensor_id)
        REFERENCES runtime_sensor (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_evidence_upload_key_fk
        FOREIGN KEY (tenant_id, sensor_id, key_id)
        REFERENCES runtime_sensor_key (tenant_id, sensor_id, id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, sensor_id, id),
    UNIQUE (tenant_id, sensor_id, key_id, sensor_epoch, id)
);

CREATE INDEX runtime_evidence_upload_sensor_state_idx
    ON runtime_evidence_upload_intent
       (tenant_id, sensor_id, state, created_at DESC, id);

CREATE INDEX runtime_evidence_upload_expiry_idx
    ON runtime_evidence_upload_intent (expires_at, id)
    INCLUDE (tenant_id)
    WHERE state = 'staging';

CREATE UNIQUE INDEX runtime_evidence_upload_object_key_idx
    ON runtime_evidence_upload_intent (object_key)
    WHERE object_key IS NOT NULL;

CREATE UNIQUE INDEX runtime_evidence_upload_active_digest_idx
    ON runtime_evidence_upload_intent
       (tenant_id, sensor_id, sensor_epoch, batch_digest)
    WHERE state = 'staging';

CREATE TABLE runtime_evidence_receipt (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    sensor_id uuid NOT NULL,
    key_id uuid NOT NULL,
    upload_intent_id uuid,
    sensor_epoch integer NOT NULL CHECK (sensor_epoch BETWEEN 1 AND 2147483647),
    receipt_kind text NOT NULL CHECK (receipt_kind IN ('evidence', 'loss')),
    source_contract text NOT NULL CHECK (
        source_contract IN ('openshell', 'runtime_sensor')
    ),
    requested_schema_version text NOT NULL CHECK (
        char_length(requested_schema_version) BETWEEN 1 AND 64
        AND requested_schema_version ~ '^[a-z0-9][a-z0-9._-]*$'
    ),
    resolved_schema_version text NOT NULL CHECK (
        char_length(resolved_schema_version) BETWEEN 1 AND 64
        AND resolved_schema_version ~ '^[a-z0-9][a-z0-9._-]*$'
    ),
    CHECK (
        (source_contract = 'openshell'
          AND requested_schema_version = '1' AND resolved_schema_version = '1')
        OR
        (source_contract = 'runtime_sensor'
          AND requested_schema_version = '1' AND resolved_schema_version = '1')
    ),
    batch_digest text CHECK (batch_digest IS NULL OR batch_digest ~ '^[0-9a-f]{64}$'),
    byte_count bigint NOT NULL CHECK (byte_count BETWEEN 0 AND 262144000),
    sequence_start bigint NOT NULL CHECK (
        sequence_start BETWEEN 1 AND 9223372036854775806
    ),
    sequence_end bigint NOT NULL CHECK (
        sequence_end BETWEEN sequence_start AND 9223372036854775806
    ),
    source_observed_started_at timestamptz,
    source_observed_ended_at timestamptz,
    server_received_at timestamptz NOT NULL DEFAULT now(),
    loss_reason text CHECK (loss_reason IS NULL OR char_length(loss_reason) BETWEEN 1 AND 64),
    CHECK (
        (receipt_kind = 'evidence' AND upload_intent_id IS NOT NULL
          AND batch_digest IS NOT NULL AND byte_count > 0 AND loss_reason IS NULL
          AND source_observed_started_at IS NOT NULL AND source_observed_ended_at IS NOT NULL)
        OR
        (receipt_kind = 'loss' AND upload_intent_id IS NULL
          AND batch_digest IS NULL AND byte_count = 0 AND loss_reason IS NOT NULL)
    ),
    CHECK (
        (source_observed_started_at IS NULL) = (source_observed_ended_at IS NULL)
    ),
    CHECK (
        source_observed_started_at IS NULL
        OR source_observed_ended_at >= source_observed_started_at
    ),
    CONSTRAINT runtime_evidence_receipt_sensor_fk
        FOREIGN KEY (tenant_id, sensor_id)
        REFERENCES runtime_sensor (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_evidence_receipt_key_fk
        FOREIGN KEY (tenant_id, sensor_id, key_id)
        REFERENCES runtime_sensor_key (tenant_id, sensor_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_evidence_receipt_upload_fk
        FOREIGN KEY (tenant_id, sensor_id, key_id, sensor_epoch, upload_intent_id)
        REFERENCES runtime_evidence_upload_intent
                   (tenant_id, sensor_id, key_id, sensor_epoch, id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, sensor_id, id),
    UNIQUE (tenant_id, sensor_id, sensor_epoch, id)
);

CREATE UNIQUE INDEX runtime_evidence_receipt_upload_idx
    ON runtime_evidence_receipt (tenant_id, upload_intent_id)
    WHERE upload_intent_id IS NOT NULL;

CREATE UNIQUE INDEX runtime_evidence_receipt_digest_idx
    ON runtime_evidence_receipt (tenant_id, sensor_id, sensor_epoch, batch_digest)
    WHERE receipt_kind = 'evidence';

CREATE UNIQUE INDEX runtime_evidence_loss_receipt_idx
    ON runtime_evidence_receipt
       (tenant_id, sensor_id, sensor_epoch, sequence_start, sequence_end, loss_reason)
    WHERE receipt_kind = 'loss';

CREATE INDEX runtime_evidence_receipt_sequence_idx
    ON runtime_evidence_receipt
       (tenant_id, sensor_id, sensor_epoch, sequence_start, sequence_end, server_received_at);

ALTER TABLE runtime_evidence_upload_intent
    ADD COLUMN accepted_receipt_id uuid,
    ADD CONSTRAINT runtime_evidence_upload_accepted_receipt_fk
        FOREIGN KEY (tenant_id, sensor_id, sensor_epoch, accepted_receipt_id)
        REFERENCES runtime_evidence_receipt
                   (tenant_id, sensor_id, sensor_epoch, id) ON DELETE RESTRICT,
    ADD CONSTRAINT runtime_evidence_upload_accepted_receipt_state CHECK (
        (state = 'accepted') = (accepted_receipt_id IS NOT NULL)
    );

CREATE FUNCTION validate_runtime_evidence_accepted_intent()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state = 'accepted' AND NOT EXISTS (
        SELECT 1
        FROM runtime_evidence_receipt receipt
        WHERE receipt.tenant_id = NEW.tenant_id
          AND receipt.sensor_id = NEW.sensor_id
          AND receipt.key_id = NEW.key_id
          AND receipt.sensor_epoch = NEW.sensor_epoch
          AND receipt.id = NEW.accepted_receipt_id
          AND receipt.receipt_kind = 'evidence'
          AND receipt.source_contract = NEW.source_contract
          AND receipt.requested_schema_version = NEW.requested_schema_version
          AND receipt.resolved_schema_version = NEW.resolved_schema_version
          AND receipt.batch_digest = NEW.batch_digest
          AND receipt.byte_count = NEW.expected_bytes
          AND receipt.sequence_start = NEW.sequence_start
          AND receipt.sequence_end = NEW.sequence_end
          AND receipt.source_observed_started_at = NEW.source_observed_started_at
          AND receipt.source_observed_ended_at = NEW.source_observed_ended_at
    ) THEN
        RAISE EXCEPTION 'accepted runtime evidence metadata does not match its receipt';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER runtime_evidence_accepted_intent_matches_receipt
    BEFORE INSERT OR UPDATE ON runtime_evidence_upload_intent
    FOR EACH ROW EXECUTE FUNCTION validate_runtime_evidence_accepted_intent();

CREATE TABLE runtime_sensor_checkpoint (
    tenant_id uuid NOT NULL,
    sensor_id uuid NOT NULL,
    sensor_epoch integer NOT NULL CHECK (sensor_epoch BETWEEN 1 AND 2147483647),
    highest_contiguous_sequence bigint NOT NULL DEFAULT 0 CHECK (
        highest_contiguous_sequence >= 0
    ),
    highest_accepted_sequence bigint NOT NULL DEFAULT 0 CHECK (highest_accepted_sequence >= 0),
    accepted_count bigint NOT NULL DEFAULT 0 CHECK (accepted_count >= 0),
    duplicate_count bigint NOT NULL DEFAULT 0 CHECK (duplicate_count >= 0),
    contradiction_count bigint NOT NULL DEFAULT 0 CHECK (contradiction_count >= 0),
    loss_count bigint NOT NULL DEFAULT 0 CHECK (loss_count >= 0),
    last_accepted_at timestamptz,
    last_normalized_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (highest_accepted_sequence >= highest_contiguous_sequence),
    CONSTRAINT runtime_sensor_checkpoint_sensor_fk
        FOREIGN KEY (tenant_id, sensor_id)
        REFERENCES runtime_sensor (tenant_id, id) ON DELETE RESTRICT,
    PRIMARY KEY (tenant_id, sensor_id, sensor_epoch)
);

CREATE TABLE runtime_evidence_order_event (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL,
    sensor_id uuid NOT NULL,
    sensor_epoch integer NOT NULL CHECK (sensor_epoch BETWEEN 1 AND 2147483647),
    event_type text NOT NULL CHECK (event_type IN (
        'duplicate', 'gap_detected', 'gap_resolved', 'loss', 'contradiction',
        'clock_skew', 'late_delivery'
    )),
    sequence_start bigint NOT NULL CHECK (
        sequence_start BETWEEN 1 AND 9223372036854775806
    ),
    sequence_end bigint NOT NULL CHECK (
        sequence_end BETWEEN sequence_start AND 9223372036854775806
    ),
    receipt_id uuid,
    related_receipt_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT runtime_evidence_order_event_sensor_fk
        FOREIGN KEY (tenant_id, sensor_id)
        REFERENCES runtime_sensor (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_evidence_order_event_receipt_fk
        FOREIGN KEY (tenant_id, sensor_id, sensor_epoch, receipt_id)
        REFERENCES runtime_evidence_receipt
                   (tenant_id, sensor_id, sensor_epoch, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_evidence_order_event_related_receipt_fk
        FOREIGN KEY (tenant_id, sensor_id, sensor_epoch, related_receipt_id)
        REFERENCES runtime_evidence_receipt
                   (tenant_id, sensor_id, sensor_epoch, id) ON DELETE RESTRICT
);

CREATE INDEX runtime_evidence_order_event_sensor_idx
    ON runtime_evidence_order_event
       (tenant_id, sensor_id, sensor_epoch, created_at DESC, id);

CREATE UNIQUE INDEX runtime_evidence_gap_detected_interval_idx
    ON runtime_evidence_order_event
       (tenant_id, sensor_id, sensor_epoch, sequence_start, sequence_end)
    WHERE event_type = 'gap_detected';

CREATE UNIQUE INDEX runtime_evidence_gap_resolved_interval_idx
    ON runtime_evidence_order_event
       (tenant_id, sensor_id, sensor_epoch, sequence_start, sequence_end)
    WHERE event_type = 'gap_resolved';

CREATE TABLE runtime_evidence_normalization_job (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'queued' CHECK (
        state IN ('queued', 'running', 'succeeded', 'failed')
    ),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 5),
    max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 5),
    modal_call_id text CHECK (modal_call_id IS NULL OR char_length(modal_call_id) <= 256),
    result jsonb CHECK (result IS NULL OR jsonb_typeof(result) = 'object'),
    error_code text CHECK (error_code IS NULL OR char_length(error_code) BETWEEN 1 AND 64),
    error_summary text CHECK (error_summary IS NULL OR char_length(error_summary) <= 500),
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    completed_at timestamptz,
    lease_expires_at timestamptz,
    CHECK (
        (state = 'queued' AND completed_at IS NULL AND lease_expires_at IS NULL)
        OR
        (state = 'running' AND started_at IS NOT NULL
          AND completed_at IS NULL AND lease_expires_at IS NOT NULL)
        OR
        (state IN ('succeeded', 'failed')
          AND completed_at IS NOT NULL AND lease_expires_at IS NULL)
    ),
    CHECK (attempt_count <= max_attempts),
    CHECK ((state = 'succeeded') = (result IS NOT NULL)),
    CONSTRAINT runtime_evidence_job_receipt_fk
        FOREIGN KEY (tenant_id, receipt_id)
        REFERENCES runtime_evidence_receipt (tenant_id, id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, receipt_id)
);

CREATE INDEX runtime_evidence_job_claim_idx
    ON runtime_evidence_normalization_job (state, lease_expires_at, created_at, id)
    WHERE state IN ('queued', 'running');

CREATE INDEX runtime_evidence_job_tenant_created_idx
    ON runtime_evidence_normalization_job (tenant_id, created_at DESC, id);

CREATE TABLE runtime_evidence_object_cleanup_job (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    upload_intent_id uuid NOT NULL,
    cleanup_reason text NOT NULL CHECK (cleanup_reason IN (
        'duplicate', 'rejected', 'expired', 'normalized',
        'normalization_failed', 'sensor_teardown'
    )),
    state text NOT NULL DEFAULT 'queued' CHECK (
        state IN ('queued', 'running', 'succeeded', 'failed')
    ),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 5),
    max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 5),
    generation integer NOT NULL DEFAULT 1 CHECK (generation BETWEEN 1 AND 100),
    total_attempt_count integer NOT NULL DEFAULT 0 CHECK (
        total_attempt_count BETWEEN 0 AND 500
    ),
    error_code text CHECK (error_code IS NULL OR char_length(error_code) BETWEEN 1 AND 64),
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    completed_at timestamptz,
    lease_expires_at timestamptz,
    last_requeued_at timestamptz,
    CHECK (attempt_count <= max_attempts),
    CHECK (
        (state = 'queued' AND completed_at IS NULL AND lease_expires_at IS NULL)
        OR
        (state = 'running' AND started_at IS NOT NULL
          AND completed_at IS NULL AND lease_expires_at IS NOT NULL)
        OR
        (state IN ('succeeded', 'failed')
          AND completed_at IS NOT NULL AND lease_expires_at IS NULL)
    ),
    CONSTRAINT runtime_evidence_cleanup_upload_fk
        FOREIGN KEY (tenant_id, upload_intent_id)
        REFERENCES runtime_evidence_upload_intent (tenant_id, id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, upload_intent_id)
);

CREATE INDEX runtime_evidence_cleanup_claim_idx
    ON runtime_evidence_object_cleanup_job (state, lease_expires_at, created_at, id)
    WHERE state IN ('queued', 'running');

CREATE FUNCTION guard_runtime_sensor_key_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF ROW(NEW.id, NEW.tenant_id, NEW.sensor_id, NEW.key_version, NEW.algorithm,
           NEW.public_key, NEW.public_key_fingerprint, NEW.created_at)
       IS DISTINCT FROM
       ROW(OLD.id, OLD.tenant_id, OLD.sensor_id, OLD.key_version, OLD.algorithm,
           OLD.public_key, OLD.public_key_fingerprint, OLD.created_at)
    THEN
        RAISE EXCEPTION 'runtime sensor key identity is immutable';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER runtime_sensor_key_identity_immutable
    BEFORE UPDATE ON runtime_sensor_key
    FOR EACH ROW EXECUTE FUNCTION guard_runtime_sensor_key_identity();

CREATE FUNCTION deny_runtime_evidence_receipt_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'runtime evidence receipts are append-only';
END;
$$;

CREATE TRIGGER runtime_evidence_receipt_append_only
    BEFORE UPDATE OR DELETE ON runtime_evidence_receipt
    FOR EACH ROW EXECUTE FUNCTION deny_runtime_evidence_receipt_mutation();

CREATE FUNCTION deny_runtime_evidence_order_event_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'runtime evidence order events are append-only';
END;
$$;

CREATE TRIGGER runtime_evidence_order_event_append_only
    BEFORE UPDATE OR DELETE ON runtime_evidence_order_event
    FOR EACH ROW EXECUTE FUNCTION deny_runtime_evidence_order_event_mutation();
