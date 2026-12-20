"""PostgreSQL durability proofs added by the hosted runtime evidence receiver."""

from __future__ import annotations

import hashlib
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from denali.store.db import migrate
from denali.store.repository import PostgresInventoryRepository

DSN = os.environ.get("DENALI_TEST_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="DENALI_TEST_DSN is not set")


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _enroll_sensor(
    repository: PostgresInventoryRepository, tenant_id: str
) -> dict[str, str]:
    unique = uuid.uuid4().hex
    enrollment_id = str(uuid.uuid4())
    sensor_id = str(uuid.uuid4())
    key_id = str(uuid.uuid4())
    token_digest = _digest(f"enrollment:{unique}")
    repository.create_runtime_sensor_enrollment(
        tenant_id,
        enrollment_id=enrollment_id,
        token_digest=token_digest,
        display_name=f"Eiger receiver {unique[:8]}",
        environment="denali-dev",
        source_contract="runtime_sensor",
        expected_cadence_seconds=60,
        created_by="user_admin",
        expires_at=datetime.now(UTC) + timedelta(minutes=15),
    )
    consumed = repository.consume_runtime_sensor_enrollment(
        token_digest=token_digest,
        sensor_id=sensor_id,
        key_id=key_id,
        public_key=hashlib.sha256(f"public:{unique}".encode()).digest(),
    )
    assert consumed is not None
    return {"sensor_id": sensor_id, "key_id": key_id}


def _reserve(
    repository: PostgresInventoryRepository,
    identity: dict[str, str],
    *,
    intent_id: str,
    digest: str,
    expected_bytes: int,
    sequence_start: int,
    sequence_end: int,
    observed_at: datetime,
    expires_at: datetime,
) -> tuple[dict[str, object], bool]:
    return repository.create_runtime_evidence_upload_intent(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=intent_id,
        source_contract="runtime_sensor",
        requested_schema_version="1",
        content_type="application/zip",
        expected_bytes=expected_bytes,
        batch_digest=digest,
        sequence_start=sequence_start,
        sequence_end=sequence_end,
        source_observed_started_at=observed_at,
        source_observed_ended_at=observed_at + timedelta(seconds=2),
        expires_at=expires_at,
    )


def test_upload_initiation_recovers_after_response_loss_and_concurrency() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeRetry{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    digest = _digest("response-loss")
    original_id = str(uuid.uuid4())

    original, created = _reserve(
        repository,
        identity,
        intent_id=original_id,
        digest=digest,
        expected_bytes=4096,
        sequence_start=1,
        sequence_end=2,
        observed_at=observed_at,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    assert created is True
    recovered, recovered_created = _reserve(
        repository,
        identity,
        intent_id=str(uuid.uuid4()),
        digest=digest,
        expected_bytes=4096,
        sequence_start=1,
        sequence_end=2,
        observed_at=observed_at,
        expires_at=datetime.now(UTC) + timedelta(minutes=9),
    )
    assert recovered_created is False
    assert str(recovered["id"]) == original_id
    assert recovered["object_key"] == original["object_key"]
    assert recovered["expires_at"] == original["expires_at"]

    concurrent_digest = _digest("concurrent-response-loss")

    def reserve_concurrently() -> tuple[dict[str, object], bool]:
        return _reserve(
            repository,
            identity,
            intent_id=str(uuid.uuid4()),
            digest=concurrent_digest,
            expected_bytes=1024,
            sequence_start=3,
            sequence_end=3,
            observed_at=observed_at,
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        concurrent = list(executor.map(lambda _: reserve_concurrently(), range(2)))
    assert sorted(created for _, created in concurrent) == [False, True]
    assert len({str(row["id"]) for row, _ in concurrent}) == 1

    with pytest.raises(ValueError, match="another active upload"):
        _reserve(
            repository,
            identity,
            intent_id=str(uuid.uuid4()),
            digest=digest,
            expected_bytes=4097,
            sequence_start=1,
            sequence_end=2,
            observed_at=observed_at,
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
    with psycopg.connect(DSN) as connection:
        initiation_count = connection.execute(
            """
            SELECT sum(initiation_count)
            FROM runtime_sensor_rate_window
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchone()[0]
    assert initiation_count == 2


def test_sensor_key_rotation_is_recoverable_fenced_and_append_only() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeRotation{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    pending_id = str(uuid.uuid4())
    _reserve(
        repository,
        identity,
        intent_id=pending_id,
        digest=_digest("rotation-pending"),
        expected_bytes=1024,
        sequence_start=1,
        sequence_end=1,
        observed_at=observed_at,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    rotation_id = str(uuid.uuid4())
    new_key_id = str(uuid.uuid4())
    new_public_key = hashlib.sha256(b"rotated-public-key").digest()
    new_fingerprint = hashlib.sha256(new_public_key).hexdigest()

    initial_context = repository.runtime_sensor_rotation_auth_context(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        rotation_id=rotation_id,
        new_public_key_fingerprint=new_fingerprint,
    )
    assert initial_context is not None
    assert initial_context["rotation_replay"] is False
    rotated = repository.rotate_runtime_sensor_key(
        sensor_id=identity["sensor_id"],
        current_key_id=identity["key_id"],
        rotation_id=rotation_id,
        new_key_id=new_key_id,
        public_key=new_public_key,
    )
    assert rotated is not None
    assert rotated["replayed"] is False
    assert str(rotated["id"]) == new_key_id
    assert str(rotated["old_key_id"]) == identity["key_id"]
    assert len(rotated["cleanup_job_ids"]) == 1
    assert repository.runtime_sensor_auth_context(
        identity["sensor_id"], identity["key_id"]
    ) is None
    assert repository.runtime_sensor_auth_context(identity["sensor_id"], new_key_id)

    retry_context = repository.runtime_sensor_rotation_auth_context(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        rotation_id=rotation_id,
        new_public_key_fingerprint=new_fingerprint,
    )
    assert retry_context is not None
    assert retry_context["rotation_replay"] is True
    retry_at = datetime.now(UTC)
    rotation_nonce = _digest("rotation-retry-nonce")
    assert repository.consume_runtime_sensor_rotation_nonce(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        rotation_id=rotation_id,
        new_public_key_fingerprint=new_fingerprint,
        nonce_digest=rotation_nonce,
        signed_at=retry_at,
        expires_at=retry_at + timedelta(minutes=5),
    )
    assert repository.consume_runtime_sensor_rotation_nonce(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        rotation_id=rotation_id,
        new_public_key_fingerprint=new_fingerprint,
        nonce_digest=rotation_nonce,
        signed_at=retry_at,
        expires_at=retry_at + timedelta(minutes=5),
    ) is None

    replayed = repository.rotate_runtime_sensor_key(
        sensor_id=identity["sensor_id"],
        current_key_id=identity["key_id"],
        rotation_id=rotation_id,
        new_key_id=str(uuid.uuid4()),
        public_key=new_public_key,
    )
    assert replayed is not None
    assert replayed["replayed"] is True
    assert str(replayed["id"]) == new_key_id
    assert replayed["cleanup_job_ids"] == []

    with pytest.raises(ValueError, match="conflicts with prior request"):
        repository.rotate_runtime_sensor_key(
            sensor_id=identity["sensor_id"],
            current_key_id=identity["key_id"],
            rotation_id=rotation_id,
            new_key_id=str(uuid.uuid4()),
            public_key=hashlib.sha256(b"different-key").digest(),
        )
    assert repository.rotate_runtime_sensor_key(
        sensor_id=identity["sensor_id"],
        current_key_id=identity["key_id"],
        rotation_id=str(uuid.uuid4()),
        new_key_id=str(uuid.uuid4()),
        public_key=hashlib.sha256(b"unrelated-key").digest(),
    ) is None
    assert repository.runtime_sensor_rotation_auth_context(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        rotation_id=rotation_id,
        new_public_key_fingerprint=_digest("wrong-fingerprint"),
    ) is None

    with psycopg.connect(DSN) as connection:
        rotation = connection.execute(
            """
            SELECT old_key_id, new_key_id, authority_kind
            FROM runtime_sensor_key_rotation
            WHERE id = %s::uuid
            """,
            (rotation_id,),
        ).fetchone()
        assert tuple(map(str, rotation[:2])) == (identity["key_id"], new_key_id)
        assert rotation[2] == "sensor"
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            connection.execute(
                """
                UPDATE runtime_sensor_key_rotation SET authority_kind = 'admin'
                WHERE id = %s::uuid
                """,
                (rotation_id,),
            )


def test_sensor_auth_health_and_bounded_enrollment_expiry_are_durable() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeAuthHealth{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    assert not repository.record_runtime_sensor_auth_failure(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        error_code="invalid_signature",
    )
    assert repository.record_runtime_sensor_auth_failure(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        error_code="body_digest_mismatch",
    )
    assert not repository.record_runtime_sensor_auth_failure(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        error_code="timestamp_window",
    )
    assert not repository.record_runtime_sensor_auth_failure(
        sensor_id=str(uuid.uuid4()),
        key_id=str(uuid.uuid4()),
        error_code="invalid_signature",
    )
    with pytest.raises(ValueError, match="error code is unsupported"):
        repository.record_runtime_sensor_auth_failure(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            error_code="raw-attacker-controlled-value",
        )
    sensor = repository.list_runtime_sensors(tenant_id)[0]
    assert sensor["auth_failure_count"] == 1
    assert sensor["last_auth_failure_code"] == "body_digest_mismatch"
    assert sensor["last_auth_failure_at"] is not None

    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_sensor
            SET last_auth_failure_at = now() - interval '2 minutes'
            WHERE tenant_id = %s::uuid AND id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        )
    assert repository.record_runtime_sensor_auth_failure(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        error_code="timestamp_window",
    )
    sensor = repository.list_runtime_sensors(tenant_id)[0]
    assert sensor["auth_failure_count"] == 2
    assert sensor["last_auth_failure_code"] == "timestamp_window"

    expired_ids: list[str] = []
    for label in ("first", "second"):
        enrollment_id = str(uuid.uuid4())
        expired_ids.append(enrollment_id)
        repository.create_runtime_sensor_enrollment(
            tenant_id,
            enrollment_id=enrollment_id,
            token_digest=_digest(f"expire:{label}:{uuid.uuid4()}"),
            display_name=f"Expired {label}",
            environment="denali-dev",
            source_contract="runtime_sensor",
            expected_cadence_seconds=60,
            created_by="user_admin",
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_sensor_enrollment
            SET created_at = now() - interval '2 hours',
                expires_at = now() - interval '1 hour'
            WHERE id = ANY(%s::uuid[])
            """,
            (expired_ids,),
        )
    assert repository.expire_runtime_sensor_enrollments(limit=1) == 1
    assert repository.expire_runtime_sensor_enrollments(limit=1) == 1
    assert repository.expire_runtime_sensor_enrollments(limit=1) == 0
    with psycopg.connect(DSN) as connection:
        states = connection.execute(
            """
            SELECT state FROM runtime_sensor_enrollment
            WHERE id = ANY(%s::uuid[])
            """,
            (expired_ids,),
        ).fetchall()
    assert {row[0] for row in states} == {"expired"}


def test_signed_auth_failure_sampling_is_exact_under_concurrency() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeAuthRace{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)

    def record(error_code: str) -> bool:
        return repository.record_runtime_sensor_auth_failure(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            error_code=error_code,
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        signed_results = list(
            executor.map(lambda _index: record("body_digest_mismatch"), range(8))
        )
        unsigned_results = list(
            executor.map(lambda _index: record("invalid_signature"), range(8))
        )

    assert signed_results.count(True) == 1
    assert unsigned_results == [False] * 8
    sensor = repository.list_runtime_sensors(tenant_id)[0]
    assert sensor["auth_failure_count"] == 1
    assert sensor["last_auth_failure_code"] == "body_digest_mismatch"


def test_admin_key_rotation_is_idempotent_and_tenant_scoped() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeAdminRotation{uuid.uuid4().hex}")
    other_tenant = repository.resolve_tenant(
        f"org_RuntimeAdminRotationOther{uuid.uuid4().hex}"
    )
    identity = _enroll_sensor(repository, tenant_id)
    rotation_id = str(uuid.uuid4())
    new_key_id = str(uuid.uuid4())
    public_key = hashlib.sha256(b"admin-rotated-key").digest()
    rotated = repository.rotate_runtime_sensor_key(
        sensor_id=identity["sensor_id"],
        tenant_id=tenant_id,
        rotation_id=rotation_id,
        new_key_id=new_key_id,
        public_key=public_key,
    )
    assert rotated is not None and rotated["authority_kind"] == "admin"
    replayed = repository.rotate_runtime_sensor_key(
        sensor_id=identity["sensor_id"],
        tenant_id=tenant_id,
        rotation_id=rotation_id,
        new_key_id=str(uuid.uuid4()),
        public_key=public_key,
    )
    assert replayed is not None and replayed["replayed"] is True
    assert str(replayed["id"]) == new_key_id
    assert repository.rotate_runtime_sensor_key(
        sensor_id=identity["sensor_id"],
        tenant_id=other_tenant,
        rotation_id=rotation_id,
        new_key_id=str(uuid.uuid4()),
        public_key=public_key,
    ) is None
