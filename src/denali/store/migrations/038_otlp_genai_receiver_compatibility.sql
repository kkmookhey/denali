-- Compatibility layer for the metadata-only OTLP GenAI receiver.
--
-- Intake remains disabled in this release.  These forward-only constraints and
-- tables let every reader and worker understand the future source before any
-- otlp_genai enrollment or receipt can be created.

DO $$
DECLARE
    constraint_row record;
    replaced_constraint_count integer := 0;
BEGIN
    FOR constraint_row IN
        SELECT conrelid::regclass AS relation_name, conname
        FROM pg_constraint
        WHERE contype = 'c'
          AND conrelid IN (
              'runtime_sensor_enrollment'::regclass,
              'runtime_sensor'::regclass,
              'runtime_evidence_upload_intent'::regclass,
              'runtime_evidence_receipt'::regclass
          )
          AND pg_get_constraintdef(oid) LIKE '%source_contract%'
    LOOP
        replaced_constraint_count := replaced_constraint_count + 1;
        EXECUTE format(
            'ALTER TABLE %s DROP CONSTRAINT %I',
            constraint_row.relation_name,
            constraint_row.conname
        );
    END LOOP;
    IF replaced_constraint_count <> 6 THEN
        RAISE EXCEPTION
            'expected six runtime evidence source constraints, found %',
            replaced_constraint_count;
    END IF;
END;
$$;

ALTER TABLE runtime_sensor_enrollment
    ADD CONSTRAINT runtime_sensor_enrollment_source_contract_v2_check CHECK (
        source_contract IN ('openshell', 'runtime_sensor', 'otlp_genai')
    ) NOT VALID;

ALTER TABLE runtime_sensor
    ADD CONSTRAINT runtime_sensor_source_contract_v2_check CHECK (
        source_contract IN ('openshell', 'runtime_sensor', 'otlp_genai')
    ) NOT VALID;

ALTER TABLE runtime_evidence_upload_intent
    ADD CONSTRAINT runtime_evidence_upload_source_contract_v2_check CHECK (
        source_contract IN ('openshell', 'runtime_sensor', 'otlp_genai')
    ) NOT VALID,
    ADD CONSTRAINT runtime_evidence_upload_schema_v2_check CHECK (
        requested_schema_version = '1'
        AND resolved_schema_version = '1'
        AND source_contract IN ('openshell', 'runtime_sensor', 'otlp_genai')
    ) NOT VALID,
    ADD COLUMN transport_kind text NOT NULL DEFAULT 'client_presigned',
    ADD CONSTRAINT runtime_evidence_upload_transport_kind_check CHECK (
        (source_contract IN ('openshell', 'runtime_sensor')
          AND transport_kind = 'client_presigned')
        OR
        (source_contract = 'otlp_genai'
          AND transport_kind = 'server_projection')
    ) NOT VALID;

ALTER TABLE runtime_evidence_receipt
    ADD CONSTRAINT runtime_evidence_receipt_source_contract_v2_check CHECK (
        source_contract IN ('openshell', 'runtime_sensor', 'otlp_genai')
    ) NOT VALID,
    ADD CONSTRAINT runtime_evidence_receipt_schema_v2_check CHECK (
        requested_schema_version = '1'
        AND resolved_schema_version = '1'
        AND source_contract IN ('openshell', 'runtime_sensor', 'otlp_genai')
    ) NOT VALID;

ALTER TABLE runtime_sensor_enrollment
    VALIDATE CONSTRAINT runtime_sensor_enrollment_source_contract_v2_check;
ALTER TABLE runtime_sensor
    VALIDATE CONSTRAINT runtime_sensor_source_contract_v2_check;
ALTER TABLE runtime_evidence_upload_intent
    VALIDATE CONSTRAINT runtime_evidence_upload_source_contract_v2_check;
ALTER TABLE runtime_evidence_upload_intent
    VALIDATE CONSTRAINT runtime_evidence_upload_schema_v2_check;
ALTER TABLE runtime_evidence_upload_intent
    VALIDATE CONSTRAINT runtime_evidence_upload_transport_kind_check;
ALTER TABLE runtime_evidence_receipt
    VALIDATE CONSTRAINT runtime_evidence_receipt_source_contract_v2_check;
ALTER TABLE runtime_evidence_receipt
    VALIDATE CONSTRAINT runtime_evidence_receipt_schema_v2_check;

ALTER TABLE runtime_sensor_rate_window
    ADD COLUMN otlp_request_count integer NOT NULL DEFAULT 0
        CHECK (otlp_request_count >= 0),
    ADD COLUMN otlp_request_bytes bigint NOT NULL DEFAULT 0
        CHECK (otlp_request_bytes >= 0);

ALTER TABLE runtime_sensor
    ADD COLUMN otlp_rejection_count bigint NOT NULL DEFAULT 0
        CHECK (otlp_rejection_count >= 0),
    ADD COLUMN last_otlp_rejection_at timestamptz,
    ADD COLUMN last_otlp_rejection_code text CHECK (
        last_otlp_rejection_code IS NULL
        OR last_otlp_rejection_code IN (
            'capacity_exceeded',
            'attempt_expired',
            'invalid_payload',
            'profile_rejected',
            'rate_limited',
            'request_too_large',
            'unsupported_scope_schema',
            'unsupported_signal'
        )
    ),
    ADD CONSTRAINT runtime_sensor_otlp_rejection_state_check CHECK (
        (otlp_rejection_count = 0
          AND last_otlp_rejection_at IS NULL
          AND last_otlp_rejection_code IS NULL)
        OR
        (otlp_rejection_count > 0
          AND last_otlp_rejection_at IS NOT NULL
          AND last_otlp_rejection_code IS NOT NULL)
    );

CREATE TABLE runtime_otlp_ingress_attempt (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    sensor_id uuid NOT NULL,
    key_id uuid NOT NULL,
    sensor_epoch integer NOT NULL CHECK (sensor_epoch BETWEEN 1 AND 2147483647),
    signal text NOT NULL CHECK (signal IN ('traces', 'logs')),
    requested_schema_version text NOT NULL CHECK (requested_schema_version = '1'),
    resolved_schema_version text NOT NULL CHECK (resolved_schema_version = '1'),
    profile_schema text NOT NULL CHECK (
        profile_schema = 'denali.otlp_genai.metadata.v1'
    ),
    request_digest text NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    request_bytes integer NOT NULL CHECK (request_bytes BETWEEN 1 AND 4194304),
    sequence_start bigint NOT NULL CHECK (
        sequence_start BETWEEN 1 AND 9223372036854775806
    ),
    sequence_end bigint NOT NULL CHECK (
        sequence_end BETWEEN sequence_start AND 9223372036854775806
    ),
    state text NOT NULL DEFAULT 'projecting' CHECK (
        state IN ('projecting', 'staged', 'accepted', 'rejected', 'expired')
    ),
    rejection_code text CHECK (
        rejection_code IS NULL
        OR rejection_code IN (
            'capacity_exceeded',
            'attempt_expired',
            'invalid_payload',
            'profile_rejected',
            'rate_limited',
            'request_too_large',
            'unsupported_scope_schema',
            'unsupported_signal'
        )
    ),
    upload_intent_id uuid,
    receipt_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    completed_at timestamptz,
    purge_after timestamptz NOT NULL DEFAULT (now() + interval '7 days'),
    CHECK (expires_at > created_at),
    CHECK (purge_after > created_at),
    CHECK (purge_after <= created_at + interval '7 days'),
    CHECK (completed_at IS NULL OR purge_after > completed_at),
    CHECK (
        (state = 'projecting' AND upload_intent_id IS NULL
          AND receipt_id IS NULL AND rejection_code IS NULL AND completed_at IS NULL)
        OR
        (state = 'staged' AND upload_intent_id IS NOT NULL
          AND receipt_id IS NULL AND rejection_code IS NULL AND completed_at IS NULL)
        OR
        (state = 'accepted' AND upload_intent_id IS NOT NULL
          AND receipt_id IS NOT NULL AND rejection_code IS NULL AND completed_at IS NOT NULL)
        OR
        (state IN ('rejected', 'expired') AND receipt_id IS NULL
          AND rejection_code IS NOT NULL AND completed_at IS NOT NULL)
    ),
    CONSTRAINT runtime_otlp_ingress_sensor_fk
        FOREIGN KEY (tenant_id, sensor_id)
        REFERENCES runtime_sensor (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_otlp_ingress_key_fk
        FOREIGN KEY (tenant_id, sensor_id, key_id)
        REFERENCES runtime_sensor_key (tenant_id, sensor_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_otlp_ingress_checkpoint_fk
        FOREIGN KEY (tenant_id, sensor_id, sensor_epoch)
        REFERENCES runtime_sensor_checkpoint
                   (tenant_id, sensor_id, sensor_epoch) ON DELETE RESTRICT,
    CONSTRAINT runtime_otlp_ingress_upload_fk
        FOREIGN KEY (tenant_id, sensor_id, key_id, sensor_epoch, upload_intent_id)
        REFERENCES runtime_evidence_upload_intent
                   (tenant_id, sensor_id, key_id, sensor_epoch, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_otlp_ingress_receipt_fk
        FOREIGN KEY (tenant_id, sensor_id, sensor_epoch, receipt_id)
        REFERENCES runtime_evidence_receipt
                   (tenant_id, sensor_id, sensor_epoch, id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, sensor_id, id),
    UNIQUE (tenant_id, sensor_id, sensor_epoch, request_digest)
);

CREATE INDEX runtime_otlp_ingress_active_idx
    ON runtime_otlp_ingress_attempt (tenant_id, sensor_id, state, expires_at, id)
    WHERE state IN ('projecting', 'staged');

CREATE INDEX runtime_otlp_ingress_replay_idx
    ON runtime_otlp_ingress_attempt
       (tenant_id, sensor_id, sensor_epoch, request_digest,
        sequence_start, sequence_end, created_at DESC, id);

CREATE INDEX runtime_otlp_ingress_expiry_idx
    ON runtime_otlp_ingress_attempt (expires_at, id)
    WHERE state IN ('projecting', 'staged');

CREATE INDEX runtime_otlp_ingress_sensor_created_idx
    ON runtime_otlp_ingress_attempt
       (tenant_id, sensor_id, sensor_epoch, created_at DESC, id);

CREATE INDEX runtime_otlp_ingress_terminal_purge_idx
    ON runtime_otlp_ingress_attempt (purge_after, id)
    WHERE state IN ('accepted', 'rejected', 'expired');

CREATE FUNCTION validate_runtime_otlp_ingress_attempt_update()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF ROW(
        NEW.id, NEW.tenant_id, NEW.sensor_id, NEW.key_id, NEW.sensor_epoch,
        NEW.signal, NEW.requested_schema_version, NEW.resolved_schema_version,
        NEW.profile_schema, NEW.request_digest, NEW.request_bytes,
        NEW.sequence_start, NEW.sequence_end, NEW.created_at, NEW.expires_at
    ) IS DISTINCT FROM ROW(
        OLD.id, OLD.tenant_id, OLD.sensor_id, OLD.key_id, OLD.sensor_epoch,
        OLD.signal, OLD.requested_schema_version, OLD.resolved_schema_version,
        OLD.profile_schema, OLD.request_digest, OLD.request_bytes,
        OLD.sequence_start, OLD.sequence_end, OLD.created_at, OLD.expires_at
    ) THEN
        RAISE EXCEPTION 'OTLP ingress attempt identity is immutable';
    END IF;
    IF OLD.state IN ('accepted', 'rejected', 'expired') THEN
        RAISE EXCEPTION 'terminal OTLP ingress attempts are immutable';
    END IF;
    IF OLD.state = 'staged' AND NEW.state = 'projecting' THEN
        RAISE EXCEPTION 'OTLP ingress attempt state cannot regress';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER runtime_otlp_ingress_attempt_update_guard
    BEFORE UPDATE ON runtime_otlp_ingress_attempt
    FOR EACH ROW EXECUTE FUNCTION validate_runtime_otlp_ingress_attempt_update();

CREATE FUNCTION validate_runtime_otlp_ingress_attempt()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    sensor_source_contract text;
    current_sensor_epoch integer;
BEGIN
    SELECT sensor.source_contract, sensor.epoch
    INTO sensor_source_contract, current_sensor_epoch
    FROM runtime_sensor sensor
    WHERE sensor.tenant_id = NEW.tenant_id
      AND sensor.id = NEW.sensor_id;
    IF sensor_source_contract IS DISTINCT FROM 'otlp_genai' THEN
        RAISE EXCEPTION 'OTLP ingress attempt does not match its sensor source';
    END IF;
    IF TG_OP = 'INSERT' AND current_sensor_epoch IS DISTINCT FROM NEW.sensor_epoch THEN
        RAISE EXCEPTION 'OTLP ingress attempt does not match its sensor epoch';
    END IF;
    IF NEW.upload_intent_id IS NOT NULL AND NOT EXISTS (
        SELECT 1
        FROM runtime_evidence_upload_intent upload
        WHERE upload.tenant_id = NEW.tenant_id
          AND upload.sensor_id = NEW.sensor_id
          AND upload.key_id = NEW.key_id
          AND upload.sensor_epoch = NEW.sensor_epoch
          AND upload.id = NEW.upload_intent_id
          AND upload.source_contract = 'otlp_genai'
          AND upload.requested_schema_version = NEW.requested_schema_version
          AND upload.resolved_schema_version = NEW.resolved_schema_version
          AND upload.transport_kind = 'server_projection'
    ) THEN
        RAISE EXCEPTION 'OTLP ingress attempt does not match its projected upload';
    END IF;
    IF NEW.state = 'accepted' AND NOT EXISTS (
        SELECT 1
        FROM runtime_evidence_receipt receipt
        JOIN runtime_evidence_upload_intent upload
          ON upload.tenant_id = receipt.tenant_id
         AND upload.sensor_id = receipt.sensor_id
         AND upload.key_id = receipt.key_id
         AND upload.sensor_epoch = receipt.sensor_epoch
         AND upload.id = receipt.upload_intent_id
        WHERE receipt.tenant_id = NEW.tenant_id
          AND receipt.sensor_id = NEW.sensor_id
          AND receipt.key_id = NEW.key_id
          AND receipt.sensor_epoch = NEW.sensor_epoch
          AND receipt.id = NEW.receipt_id
          AND receipt.upload_intent_id = NEW.upload_intent_id
          AND receipt.receipt_kind = 'evidence'
          AND receipt.source_contract = 'otlp_genai'
          AND receipt.requested_schema_version = NEW.requested_schema_version
          AND receipt.resolved_schema_version = NEW.resolved_schema_version
          AND upload.transport_kind = 'server_projection'
    ) THEN
        RAISE EXCEPTION 'accepted OTLP ingress attempt does not match its receipt';
    END IF;
    RETURN NEW;
END;
$$;

CREATE CONSTRAINT TRIGGER runtime_otlp_ingress_attempt_matches_evidence
    AFTER INSERT OR UPDATE ON runtime_otlp_ingress_attempt
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION validate_runtime_otlp_ingress_attempt();

CREATE FUNCTION runtime_otlp_redacted_families_are_canonical(value text[])
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT cardinality(value) <= 32
       AND COALESCE(array_ndims(value), 1) = 1
       AND array_position(value, NULL) IS NULL
       AND value = ARRAY(
           SELECT DISTINCT family
           FROM unnest(value) AS family
           ORDER BY family
       );
$$;

CREATE TABLE runtime_evidence_otlp_projection (
    tenant_id uuid NOT NULL,
    receipt_id uuid NOT NULL,
    sensor_id uuid NOT NULL,
    sensor_epoch integer NOT NULL CHECK (sensor_epoch BETWEEN 1 AND 2147483647),
    profile_schema text NOT NULL CHECK (
        profile_schema = 'denali.otlp_genai.metadata.v1'
    ),
    signal text NOT NULL CHECK (signal IN ('traces', 'logs')),
    record_count integer NOT NULL CHECK (record_count BETWEEN 1 AND 5000),
    resource_group_count integer NOT NULL CHECK (
        resource_group_count BETWEEN 1 AND 128
    ),
    scope_group_count integer NOT NULL CHECK (scope_group_count BETWEEN 1 AND 256),
    otel_genai_record_count integer NOT NULL CHECK (otel_genai_record_count >= 0),
    openinference_record_count integer NOT NULL CHECK (openinference_record_count >= 0),
    redacted_attribute_count bigint NOT NULL CHECK (redacted_attribute_count >= 0),
    redacted_families text[] NOT NULL DEFAULT '{}'::text[] CHECK (
        runtime_otlp_redacted_families_are_canonical(redacted_families)
        AND redacted_families <@ ARRAY[
            'arbitrary_metadata', 'document_content', 'embedding_content',
            'evaluation_content', 'invocation_parameters', 'log_body',
            'message_content', 'model_input', 'model_output', 'multimodal_content',
            'prompt_content', 'prompt_templates', 'retrieval_documents',
            'retrieval_queries', 'severity_text', 'span_name', 'status_message',
            'system_instructions', 'tool_arguments', 'tool_definitions',
            'tool_descriptions', 'tool_results', 'event_name'
        ]::text[]
    ),
    unmapped_attribute_count bigint NOT NULL CHECK (unmapped_attribute_count >= 0),
    upstream_dropped_attributes_count bigint NOT NULL CHECK (
        upstream_dropped_attributes_count >= 0
    ),
    upstream_dropped_events_count bigint NOT NULL CHECK (
        upstream_dropped_events_count >= 0
    ),
    upstream_dropped_links_count bigint NOT NULL CHECK (
        upstream_dropped_links_count >= 0
    ),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, receipt_id),
    CONSTRAINT runtime_evidence_otlp_projection_receipt_fk
        FOREIGN KEY (tenant_id, sensor_id, sensor_epoch, receipt_id)
        REFERENCES runtime_evidence_receipt
                   (tenant_id, sensor_id, sensor_epoch, id) ON DELETE RESTRICT,
    CHECK (otel_genai_record_count + openinference_record_count = record_count)
);

CREATE INDEX runtime_evidence_otlp_projection_sensor_idx
    ON runtime_evidence_otlp_projection
       (tenant_id, sensor_id, sensor_epoch, created_at DESC, receipt_id);

CREATE FUNCTION validate_runtime_evidence_otlp_projection()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM runtime_evidence_receipt receipt
        JOIN runtime_evidence_upload_intent upload
          ON upload.tenant_id = receipt.tenant_id
         AND upload.sensor_id = receipt.sensor_id
         AND upload.key_id = receipt.key_id
         AND upload.sensor_epoch = receipt.sensor_epoch
         AND upload.id = receipt.upload_intent_id
        WHERE receipt.tenant_id = NEW.tenant_id
          AND receipt.sensor_id = NEW.sensor_id
          AND receipt.sensor_epoch = NEW.sensor_epoch
          AND receipt.id = NEW.receipt_id
          AND receipt.receipt_kind = 'evidence'
          AND receipt.source_contract = 'otlp_genai'
          AND receipt.requested_schema_version = '1'
          AND receipt.resolved_schema_version = '1'
          AND upload.transport_kind = 'server_projection'
    ) THEN
        RAISE EXCEPTION 'OTLP projection does not match its runtime evidence receipt';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER runtime_evidence_otlp_projection_matches_receipt
    BEFORE INSERT ON runtime_evidence_otlp_projection
    FOR EACH ROW EXECUTE FUNCTION validate_runtime_evidence_otlp_projection();

CREATE FUNCTION deny_runtime_evidence_otlp_projection_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'runtime evidence OTLP projections are append-only';
END;
$$;

CREATE TRIGGER runtime_evidence_otlp_projection_append_only
    BEFORE UPDATE OR DELETE ON runtime_evidence_otlp_projection
    FOR EACH ROW EXECUTE FUNCTION deny_runtime_evidence_otlp_projection_mutation();
