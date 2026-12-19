ALTER TABLE runtime_sensor
    ADD COLUMN auth_failure_count bigint NOT NULL DEFAULT 0
        CHECK (auth_failure_count >= 0),
    ADD COLUMN last_auth_failure_at timestamptz,
    ADD COLUMN last_auth_failure_code text CHECK (
        last_auth_failure_code IS NULL
        OR last_auth_failure_code IN (
            'invalid_signature',
            'body_digest_mismatch',
            'request_binding_mismatch',
            'timestamp_window',
            'nonce_replay_or_window'
        )
    ),
    ADD CONSTRAINT runtime_sensor_auth_failure_state_check CHECK (
        (auth_failure_count = 0)
        = (last_auth_failure_at IS NULL AND last_auth_failure_code IS NULL)
    );

CREATE INDEX runtime_sensor_enrollment_pending_expiry_idx
    ON runtime_sensor_enrollment (expires_at, id)
    WHERE state = 'pending';

CREATE TABLE runtime_sensor_key_rotation (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    sensor_id uuid NOT NULL,
    old_key_id uuid NOT NULL,
    new_key_id uuid NOT NULL,
    new_public_key_fingerprint text NOT NULL CHECK (
        new_public_key_fingerprint ~ '^[0-9a-f]{64}$'
    ),
    authority_kind text NOT NULL CHECK (authority_kind IN ('admin', 'sensor')),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT runtime_sensor_key_rotation_sensor_fk
        FOREIGN KEY (tenant_id, sensor_id)
        REFERENCES runtime_sensor (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_sensor_key_rotation_old_key_fk
        FOREIGN KEY (tenant_id, sensor_id, old_key_id)
        REFERENCES runtime_sensor_key (tenant_id, sensor_id, id) ON DELETE RESTRICT,
    CONSTRAINT runtime_sensor_key_rotation_new_key_fk
        FOREIGN KEY (tenant_id, sensor_id, new_key_id)
        REFERENCES runtime_sensor_key (tenant_id, sensor_id, id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, sensor_id, id),
    UNIQUE (tenant_id, sensor_id, old_key_id),
    UNIQUE (tenant_id, sensor_id, new_key_id),
    CHECK (old_key_id <> new_key_id)
);

CREATE INDEX runtime_sensor_key_rotation_sensor_created_idx
    ON runtime_sensor_key_rotation (tenant_id, sensor_id, created_at DESC, id);

CREATE FUNCTION deny_runtime_sensor_key_rotation_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'runtime sensor key rotation records are append-only';
END;
$$;

CREATE TRIGGER runtime_sensor_key_rotation_append_only
    BEFORE UPDATE OR DELETE ON runtime_sensor_key_rotation
    FOR EACH ROW EXECUTE FUNCTION deny_runtime_sensor_key_rotation_mutation();
