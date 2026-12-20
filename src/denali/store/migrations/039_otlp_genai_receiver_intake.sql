-- Enable the authenticated OTLP receiver on top of the dark compatibility schema.
--
-- The API projects bounded OTLP synchronously, so an API-container replacement
-- needs a durable, generation-fenced request lease before object staging.  Raw
-- OTLP bytes are never stored in this table or in private object storage.

DROP TRIGGER runtime_otlp_ingress_attempt_update_guard
    ON runtime_otlp_ingress_attempt;
DROP TRIGGER runtime_otlp_ingress_attempt_matches_evidence
    ON runtime_otlp_ingress_attempt;

-- Release A bounded every attempt to seven days from creation, but its
-- completion check made an active row impossible to terminalize after that
-- boundary.  A delayed reconciler must be able to mark such a row rejected or
-- expired and let the existing purge query remove it immediately.  Accepted
-- attempts still have to complete before their immutable purge deadline.
DO $$
DECLARE
    completion_constraint_names text[];
BEGIN
    SELECT array_agg(constraint_row.conname ORDER BY constraint_row.conname)
    INTO completion_constraint_names
    FROM (
        SELECT constraint_def.conname
        FROM pg_constraint constraint_def
        WHERE constraint_def.conrelid = 'runtime_otlp_ingress_attempt'::regclass
          AND constraint_def.contype = 'c'
          AND (
              SELECT array_agg(attribute.attname ORDER BY attribute.attname)
              FROM unnest(constraint_def.conkey) AS key(attnum)
              JOIN pg_attribute attribute
                ON attribute.attrelid = constraint_def.conrelid
               AND attribute.attnum = key.attnum
          ) = ARRAY['completed_at', 'purge_after']::name[]
          AND pg_get_constraintdef(constraint_def.oid)
              LIKE '%purge_after > completed_at%'
    ) AS constraint_row;
    IF cardinality(completion_constraint_names) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION
            'expected one OTLP completion-retention constraint, found %',
            COALESCE(cardinality(completion_constraint_names), 0);
    END IF;
    EXECUTE format(
        'ALTER TABLE runtime_otlp_ingress_attempt DROP CONSTRAINT %I',
        completion_constraint_names[1]
    );
END;
$$;
ALTER TABLE runtime_otlp_ingress_attempt
    ADD CONSTRAINT runtime_otlp_ingress_attempt_completion_retention_check CHECK (
        completed_at IS NULL
        OR state IN ('rejected', 'expired')
        OR purge_after > completed_at
    ) NOT VALID;
ALTER TABLE runtime_otlp_ingress_attempt
    VALIDATE CONSTRAINT runtime_otlp_ingress_attempt_completion_retention_check;

ALTER TABLE runtime_sensor_rate_window
    ALTER COLUMN otlp_request_count TYPE bigint;

CREATE INDEX runtime_sensor_rate_window_tenant_window_idx
    ON runtime_sensor_rate_window (tenant_id, window_started_at);

ALTER TABLE runtime_otlp_ingress_attempt
    ADD COLUMN generation integer NOT NULL DEFAULT 1 CHECK (
        generation BETWEEN 1 AND 5
    ),
    ADD COLUMN attempt_count integer NOT NULL DEFAULT 1 CHECK (
        attempt_count BETWEEN 1 AND 5
    ),
    ADD COLUMN max_attempts integer NOT NULL DEFAULT 5 CHECK (
        max_attempts BETWEEN 1 AND 5
    ),
    ADD COLUMN lease_expires_at timestamptz,
    ADD COLUMN last_retry_at timestamptz;

ALTER TABLE runtime_otlp_ingress_attempt
    ADD CONSTRAINT runtime_otlp_ingress_attempt_generation_state_check CHECK (
        generation = attempt_count AND attempt_count <= max_attempts
    ) NOT VALID,
    ADD CONSTRAINT runtime_otlp_ingress_attempt_lease_check CHECK (
        (state IN ('projecting', 'staged')
          AND lease_expires_at IS NOT NULL
          AND lease_expires_at <= expires_at
          AND completed_at IS NULL)
        OR
        (state IN ('accepted', 'rejected', 'expired')
          AND lease_expires_at IS NULL
          AND completed_at IS NOT NULL)
    ) NOT VALID,
    ADD CONSTRAINT runtime_otlp_ingress_attempt_retry_check CHECK (
        (generation = 1 AND last_retry_at IS NULL)
        OR (generation > 1 AND last_retry_at IS NOT NULL)
    ) NOT VALID;

-- Release A had no reachable writer.  This backfill still makes an unexpected
-- pre-release active row immediately reclaimable instead of trusting its owner.
UPDATE runtime_otlp_ingress_attempt
SET lease_expires_at = LEAST(expires_at, now())
WHERE state IN ('projecting', 'staged');

ALTER TABLE runtime_otlp_ingress_attempt
    VALIDATE CONSTRAINT runtime_otlp_ingress_attempt_generation_state_check;
ALTER TABLE runtime_otlp_ingress_attempt
    VALIDATE CONSTRAINT runtime_otlp_ingress_attempt_lease_check;
ALTER TABLE runtime_otlp_ingress_attempt
    VALIDATE CONSTRAINT runtime_otlp_ingress_attempt_retry_check;

-- Legacy senders define a batch by the archive digest and retain their exact
-- replay semantics.  OTLP defines replay by the signed raw request digest in
-- runtime_otlp_ingress_attempt instead: two different raw requests can produce
-- the same privacy projection after content attributes are discarded.
CREATE UNIQUE INDEX runtime_evidence_upload_legacy_active_digest_idx
    ON runtime_evidence_upload_intent
       (tenant_id, sensor_id, sensor_epoch, batch_digest)
    WHERE state = 'staging'
      AND source_contract IN ('openshell', 'runtime_sensor');

CREATE INDEX runtime_evidence_upload_otlp_active_sequence_idx
    ON runtime_evidence_upload_intent
       (tenant_id, sensor_id, sensor_epoch, sequence_start, sequence_end, id)
    WHERE state = 'staging' AND source_contract = 'otlp_genai';

DROP INDEX runtime_evidence_upload_active_digest_idx;

CREATE UNIQUE INDEX runtime_evidence_receipt_legacy_digest_idx
    ON runtime_evidence_receipt
       (tenant_id, sensor_id, sensor_epoch, batch_digest)
    WHERE receipt_kind = 'evidence'
      AND source_contract IN ('openshell', 'runtime_sensor');

CREATE INDEX runtime_evidence_receipt_otlp_sequence_idx
    ON runtime_evidence_receipt
       (tenant_id, sensor_id, sensor_epoch, sequence_start, sequence_end,
        server_received_at, id)
    WHERE receipt_kind = 'evidence' AND source_contract = 'otlp_genai';

DROP INDEX runtime_evidence_receipt_digest_idx;

CREATE UNIQUE INDEX runtime_otlp_ingress_upload_unique_idx
    ON runtime_otlp_ingress_attempt (tenant_id, upload_intent_id)
    WHERE upload_intent_id IS NOT NULL;

CREATE UNIQUE INDEX runtime_otlp_ingress_receipt_unique_idx
    ON runtime_otlp_ingress_attempt (tenant_id, receipt_id)
    WHERE receipt_id IS NOT NULL;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM runtime_otlp_ingress_attempt attempt
        JOIN runtime_evidence_upload_intent upload
          ON upload.tenant_id = attempt.tenant_id
         AND upload.id = attempt.upload_intent_id
        WHERE attempt.upload_intent_id IS NOT NULL
          AND (
              upload.sensor_id IS DISTINCT FROM attempt.sensor_id
              OR upload.key_id IS DISTINCT FROM attempt.key_id
              OR upload.sensor_epoch IS DISTINCT FROM attempt.sensor_epoch
              OR upload.source_contract IS DISTINCT FROM 'otlp_genai'
              OR upload.requested_schema_version
                   IS DISTINCT FROM attempt.requested_schema_version
              OR upload.resolved_schema_version
                   IS DISTINCT FROM attempt.resolved_schema_version
              OR upload.transport_kind IS DISTINCT FROM 'server_projection'
              OR upload.sequence_start IS DISTINCT FROM attempt.sequence_start
              OR upload.sequence_end IS DISTINCT FROM attempt.sequence_end
              OR upload.expires_at IS DISTINCT FROM attempt.expires_at
          )
    ) THEN
        RAISE EXCEPTION 'existing OTLP attempt/upload provenance is inconsistent';
    END IF;
END;
$$;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM runtime_otlp_ingress_attempt attempt
        WHERE attempt.state = 'accepted'
          AND (
              NOT EXISTS (
                  SELECT 1
                  FROM runtime_evidence_upload_intent upload
                  WHERE upload.tenant_id = attempt.tenant_id
                    AND upload.id = attempt.upload_intent_id
                    AND upload.state = 'accepted'
                    AND upload.accepted_receipt_id = attempt.receipt_id
              )
              OR NOT EXISTS (
                  SELECT 1
                  FROM runtime_evidence_normalization_job job
                  WHERE job.tenant_id = attempt.tenant_id
                    AND job.receipt_id = attempt.receipt_id
              )
              OR NOT EXISTS (
                  SELECT 1
                  FROM runtime_evidence_otlp_projection projection
                  WHERE projection.tenant_id = attempt.tenant_id
                    AND projection.receipt_id = attempt.receipt_id
              )
          )
    ) THEN
        RAISE EXCEPTION 'existing accepted OTLP attempt provenance is incomplete';
    END IF;
END;
$$;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM runtime_evidence_upload_intent upload
        WHERE upload.source_contract = 'otlp_genai'
          AND upload.state = 'accepted'
          AND EXISTS (
              SELECT 1
              FROM runtime_otlp_ingress_attempt any_attempt
              WHERE any_attempt.tenant_id = upload.tenant_id
                AND any_attempt.upload_intent_id = upload.id
          )
          AND NOT EXISTS (
              SELECT 1
              FROM runtime_otlp_ingress_attempt attempt
              WHERE attempt.tenant_id = upload.tenant_id
                AND attempt.sensor_id = upload.sensor_id
                AND attempt.key_id = upload.key_id
                AND attempt.sensor_epoch = upload.sensor_epoch
                AND attempt.upload_intent_id = upload.id
                AND attempt.receipt_id = upload.accepted_receipt_id
                AND attempt.state = 'accepted'
          )
    ) THEN
        RAISE EXCEPTION 'existing accepted OTLP upload provenance is incomplete';
    END IF;
END;
$$;

CREATE FUNCTION validate_runtime_otlp_upload_update()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.source_contract = 'otlp_genai' OR NEW.source_contract = 'otlp_genai' THEN
        IF ROW(
            NEW.id, NEW.tenant_id, NEW.sensor_id, NEW.key_id, NEW.sensor_epoch,
            NEW.source_contract, NEW.requested_schema_version,
            NEW.resolved_schema_version, NEW.transport_kind, NEW.content_type,
            NEW.expected_bytes, NEW.batch_digest, NEW.sequence_start,
            NEW.sequence_end, NEW.source_observed_started_at,
            NEW.source_observed_ended_at, NEW.created_at, NEW.expires_at
        ) IS DISTINCT FROM ROW(
            OLD.id, OLD.tenant_id, OLD.sensor_id, OLD.key_id, OLD.sensor_epoch,
            OLD.source_contract, OLD.requested_schema_version,
            OLD.resolved_schema_version, OLD.transport_kind, OLD.content_type,
            OLD.expected_bytes, OLD.batch_digest, OLD.sequence_start,
            OLD.sequence_end, OLD.source_observed_started_at,
            OLD.source_observed_ended_at, OLD.created_at, OLD.expires_at
        ) THEN
            RAISE EXCEPTION 'OTLP projection upload identity is immutable';
        END IF;
        IF (OLD.object_key IS NULL AND NEW.object_key IS NOT NULL)
           OR (OLD.object_key IS NOT NULL AND NEW.object_key IS NOT NULL
               AND OLD.object_key IS DISTINCT FROM NEW.object_key) THEN
            RAISE EXCEPTION 'OTLP projection object locator is immutable';
        END IF;
        IF OLD.object_key IS NOT NULL AND NEW.object_key IS NULL AND NOT EXISTS (
            SELECT 1
            FROM runtime_evidence_object_cleanup_job cleanup
            WHERE cleanup.tenant_id = OLD.tenant_id
              AND cleanup.upload_intent_id = OLD.id
              AND cleanup.state = 'succeeded'
        ) THEN
            RAISE EXCEPTION 'OTLP projection object locator cleanup is not complete';
        END IF;
        IF OLD.state IS DISTINCT FROM NEW.state AND NOT (
            OLD.state = 'staging'
            AND NEW.state IN ('accepted', 'rejected', 'expired')
        ) THEN
            RAISE EXCEPTION 'OTLP projection upload state transition is invalid';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER runtime_otlp_upload_update_guard
    BEFORE UPDATE ON runtime_evidence_upload_intent
    FOR EACH ROW EXECUTE FUNCTION validate_runtime_otlp_upload_update();

CREATE FUNCTION validate_runtime_otlp_upload_acceptance()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.source_contract = 'otlp_genai' AND NEW.state = 'accepted'
       AND (TG_OP = 'INSERT' OR OLD.state IS DISTINCT FROM 'accepted')
       AND NOT EXISTS (
            SELECT 1
            FROM runtime_otlp_ingress_attempt attempt
            WHERE attempt.tenant_id = NEW.tenant_id
              AND attempt.sensor_id = NEW.sensor_id
              AND attempt.key_id = NEW.key_id
              AND attempt.sensor_epoch = NEW.sensor_epoch
              AND attempt.upload_intent_id = NEW.id
              AND attempt.receipt_id = NEW.accepted_receipt_id
              AND attempt.state = 'accepted'
       ) THEN
        RAISE EXCEPTION 'accepted OTLP upload does not match an accepted ingress attempt';
    END IF;
    RETURN NEW;
END;
$$;

CREATE CONSTRAINT TRIGGER runtime_otlp_upload_acceptance_matches_attempt
    AFTER INSERT OR UPDATE ON runtime_evidence_upload_intent
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION validate_runtime_otlp_upload_acceptance();

CREATE OR REPLACE FUNCTION validate_runtime_otlp_ingress_attempt_update()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.state IN ('accepted', 'rejected', 'expired') THEN
        RAISE EXCEPTION 'terminal OTLP ingress attempts are immutable';
    END IF;
    IF ROW(
        NEW.id, NEW.tenant_id, NEW.sensor_id, NEW.key_id, NEW.sensor_epoch,
        NEW.signal, NEW.requested_schema_version, NEW.resolved_schema_version,
        NEW.profile_schema, NEW.request_digest, NEW.request_bytes,
        NEW.sequence_start, NEW.sequence_end, NEW.created_at, NEW.expires_at,
        NEW.max_attempts, NEW.purge_after
    ) IS DISTINCT FROM ROW(
        OLD.id, OLD.tenant_id, OLD.sensor_id, OLD.key_id, OLD.sensor_epoch,
        OLD.signal, OLD.requested_schema_version, OLD.resolved_schema_version,
        OLD.profile_schema, OLD.request_digest, OLD.request_bytes,
        OLD.sequence_start, OLD.sequence_end, OLD.created_at, OLD.expires_at,
        OLD.max_attempts, OLD.purge_after
    ) THEN
        RAISE EXCEPTION 'OTLP ingress attempt identity is immutable';
    END IF;
    IF NEW.generation NOT IN (OLD.generation, OLD.generation + 1)
       OR NEW.attempt_count NOT IN (OLD.attempt_count, OLD.attempt_count + 1)
       OR NEW.generation - OLD.generation
          <> NEW.attempt_count - OLD.attempt_count THEN
        RAISE EXCEPTION 'OTLP ingress attempt generation is invalid';
    END IF;
    IF NEW.generation = OLD.generation + 1 THEN
        IF OLD.lease_expires_at > now()
           OR NEW.lease_expires_at <= now()
           OR NEW.last_retry_at IS NULL
           OR NEW.last_retry_at < OLD.updated_at THEN
            RAISE EXCEPTION 'OTLP ingress attempt live lease cannot be reclaimed';
        END IF;
        IF OLD.state = 'staged' THEN
            IF NEW.state <> 'projecting'
               OR NEW.upload_intent_id IS NOT NULL
               OR NEW.receipt_id IS NOT NULL
               OR NOT EXISTS (
                    SELECT 1
                    FROM runtime_evidence_upload_intent upload
                    JOIN runtime_evidence_object_cleanup_job cleanup
                      ON cleanup.tenant_id = upload.tenant_id
                     AND cleanup.upload_intent_id = upload.id
                    WHERE upload.tenant_id = OLD.tenant_id
                      AND upload.id = OLD.upload_intent_id
                      AND upload.state = 'expired'
               ) THEN
                RAISE EXCEPTION 'staged OTLP reclaim did not retire its prior object';
            END IF;
        ELSIF NEW.state <> 'projecting'
              OR NEW.upload_intent_id IS NOT NULL
              OR NEW.receipt_id IS NOT NULL THEN
            RAISE EXCEPTION 'projecting OTLP reclaim is invalid';
        END IF;
    ELSE
        IF OLD.state = 'staged' AND NEW.state = 'projecting' THEN
            RAISE EXCEPTION 'OTLP ingress attempt state cannot regress';
        END IF;
        IF NEW.state IN ('projecting', 'staged')
           AND NEW.lease_expires_at IS DISTINCT FROM OLD.lease_expires_at THEN
            RAISE EXCEPTION 'OTLP ingress lease is generation-bound';
        END IF;
        IF OLD.upload_intent_id IS NOT NULL
           AND NEW.upload_intent_id IS DISTINCT FROM OLD.upload_intent_id THEN
            RAISE EXCEPTION 'OTLP ingress projected upload is immutable';
        END IF;
        IF NEW.last_retry_at IS DISTINCT FROM OLD.last_retry_at THEN
            RAISE EXCEPTION 'OTLP ingress retry timestamp is generation-bound';
        END IF;
    END IF;
    IF OLD.receipt_id IS NOT NULL
       AND NEW.receipt_id IS DISTINCT FROM OLD.receipt_id THEN
        RAISE EXCEPTION 'OTLP ingress receipt is immutable';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER runtime_otlp_ingress_attempt_update_guard
    BEFORE UPDATE ON runtime_otlp_ingress_attempt
    FOR EACH ROW EXECUTE FUNCTION validate_runtime_otlp_ingress_attempt_update();

CREATE OR REPLACE FUNCTION validate_runtime_otlp_ingress_attempt()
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
          AND upload.sequence_start = NEW.sequence_start
          AND upload.sequence_end = NEW.sequence_end
          AND upload.expires_at = NEW.expires_at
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
          AND receipt.sequence_start = NEW.sequence_start
          AND receipt.sequence_end = NEW.sequence_end
          AND upload.transport_kind = 'server_projection'
          AND upload.state = 'accepted'
          AND upload.accepted_receipt_id = NEW.receipt_id
          AND upload.sequence_start = NEW.sequence_start
          AND upload.sequence_end = NEW.sequence_end
          AND upload.expires_at = NEW.expires_at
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

CREATE INDEX runtime_otlp_ingress_lease_idx
    ON runtime_otlp_ingress_attempt (lease_expires_at, id)
    WHERE state IN ('projecting', 'staged');
