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
            'nonce_replay_or_window'
        )
    ),
    ADD CONSTRAINT runtime_sensor_auth_failure_state_check CHECK (
        (auth_failure_count = 0)
        = (last_auth_failure_at IS NULL AND last_auth_failure_code IS NULL)
    );
