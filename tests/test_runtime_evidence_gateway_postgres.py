"""PostgreSQL proof for tenant-bound, durable runtime evidence gateway state."""

from __future__ import annotations

import hashlib
import os
import uuid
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
    repository: PostgresInventoryRepository,
    tenant_id: str,
    *,
    source_contract: str = "runtime_sensor",
    suffix: str | None = None,
) -> dict[str, str]:
    unique = suffix or uuid.uuid4().hex
    enrollment_id = str(uuid.uuid4())
    sensor_id = str(uuid.uuid4())
    key_id = str(uuid.uuid4())
    token_digest = _digest(f"enrollment:{unique}")
    enrollment = repository.create_runtime_sensor_enrollment(
        tenant_id,
        enrollment_id=enrollment_id,
        token_digest=token_digest,
        display_name=f"Eiger sensor {unique[:8]}",
        environment="denali-dev",
        source_contract=source_contract,
        expected_cadence_seconds=60,
        created_by="user_admin",
        expires_at=datetime.now(UTC) + timedelta(minutes=15),
    )
    assert "tenant_id" not in enrollment
    assert "token_digest" not in enrollment
    consumed = repository.consume_runtime_sensor_enrollment(
        token_digest=token_digest,
        sensor_id=sensor_id,
        key_id=key_id,
        public_key=hashlib.sha256(f"public:{unique}".encode()).digest(),
    )
    assert consumed is not None
    assert str(consumed["tenant_id"]) == tenant_id
    return {
        "enrollment_id": enrollment_id,
        "sensor_id": sensor_id,
        "key_id": key_id,
        "token_digest": token_digest,
    }


def _reserve_and_accept(
    repository: PostgresInventoryRepository,
    identity: dict[str, str],
    *,
    label: str,
    sequence_start: int,
    sequence_end: int,
    observed_at: datetime,
) -> tuple[dict[str, object], str, str, str]:
    intent_id = str(uuid.uuid4())
    receipt_id = str(uuid.uuid4())
    job_id = str(uuid.uuid4())
    batch_digest = _digest(f"batch:{label}")
    intent, created = repository.create_runtime_evidence_upload_intent(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=intent_id,
        source_contract="runtime_sensor",
        schema_version="runtime-sensor.ocsf.v1",
        content_type="application/zip",
        expected_bytes=2048,
        batch_digest=batch_digest,
        sequence_start=sequence_start,
        sequence_end=sequence_end,
        source_observed_started_at=observed_at,
        source_observed_ended_at=observed_at + timedelta(seconds=5),
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    assert created is True
    assert str(intent["id"]) == intent_id
    assert intent["object_key"].endswith(f"/{identity['sensor_id']}/1/{intent_id}.zip")
    assert intent["object_key"].startswith("runtime-evidence/v1/")
    accepted, accepted_created = repository.accept_runtime_evidence_upload(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=intent_id,
        receipt_id=receipt_id,
        job_id=job_id,
        storage_observed_bytes=2048,
        storage_observed_digest=batch_digest,
    )
    assert accepted_created is True
    assert str(accepted["receipt_id"]) == receipt_id
    assert str(accepted["job_id"]) == job_id
    return accepted, intent_id, receipt_id, job_id


def test_enrollment_is_single_use_server_resolved_and_replay_safe() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeGateway{uuid.uuid4().hex}")
    other_tenant = repository.resolve_tenant(f"org_RuntimeGatewayOther{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)

    assert (
        repository.consume_runtime_sensor_enrollment(
            token_digest=identity["token_digest"],
            sensor_id=str(uuid.uuid4()),
            key_id=str(uuid.uuid4()),
            public_key=b"x" * 32,
        )
        is None
    )
    context = repository.runtime_sensor_auth_context(
        identity["sensor_id"], identity["key_id"]
    )
    assert context is not None
    assert str(context["tenant_id"]) == tenant_id
    assert context["environment"] == "denali-dev"
    assert context["source_contract"] == "runtime_sensor"
    assert repository.list_runtime_sensors(other_tenant) == []
    assert "tenant_id" not in repository.list_runtime_sensors(tenant_id)[0]

    signed_at = datetime.now(UTC)
    nonce_digest = _digest("nonce:one")
    nonce_context = repository.consume_runtime_sensor_nonce(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        nonce_digest=nonce_digest,
        signed_at=signed_at,
        expires_at=signed_at + timedelta(minutes=5),
    )
    assert nonce_context is not None
    assert str(nonce_context["tenant_id"]) == tenant_id
    assert (
        repository.consume_runtime_sensor_nonce(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            nonce_digest=nonce_digest,
            signed_at=signed_at,
            expires_at=signed_at + timedelta(minutes=5),
        )
        is None
    )
    for label, stale_signed_at, stale_expires_at in (
        (
            "expired",
            signed_at - timedelta(minutes=20),
            signed_at - timedelta(minutes=19),
        ),
        (
            "future",
            signed_at + timedelta(minutes=20),
            signed_at + timedelta(minutes=21),
        ),
        (
            "overlong",
            signed_at,
            signed_at + timedelta(minutes=20),
        ),
    ):
        assert (
            repository.consume_runtime_sensor_nonce(
                sensor_id=identity["sensor_id"],
                key_id=identity["key_id"],
                nonce_digest=_digest(f"nonce:{label}"),
                signed_at=stale_signed_at,
                expires_at=stale_expires_at,
            )
            is None
        )
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_sensor_nonce
            SET signed_at = now() - interval '30 minutes',
                expires_at = now() - interval '20 minutes'
            WHERE nonce_digest = %s
            """,
            (nonce_digest,),
        )
    fresh_at = datetime.now(UTC)
    assert repository.consume_runtime_sensor_nonce(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        nonce_digest=_digest("nonce:purge-trigger"),
        signed_at=fresh_at,
        expires_at=fresh_at + timedelta(minutes=5),
    )
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            "SELECT count(*) FROM runtime_sensor_nonce WHERE nonce_digest = %s",
            (nonce_digest,),
        ).fetchone()[0] == 0
        connection.execute(
            """
            UPDATE runtime_sensor_nonce
            SET signed_at = now() - interval '2 seconds',
                expires_at = now() - interval '1 second'
            WHERE nonce_digest = %s
            """,
            (_digest("nonce:purge-trigger"),),
        )
    assert repository.purge_runtime_sensor_nonces(limit=10) >= 1
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            "SELECT count(*) FROM runtime_sensor_nonce WHERE nonce_digest = %s",
            (_digest("nonce:purge-trigger"),),
        ).fetchone()[0] == 0

    expired_digest = _digest(f"expired:{uuid.uuid4()}")
    expired_id = str(uuid.uuid4())
    repository.create_runtime_sensor_enrollment(
        tenant_id,
        enrollment_id=expired_id,
        token_digest=expired_digest,
        display_name="Expired Eiger sensor",
        environment="denali-dev",
        source_contract="openshell",
        expected_cadence_seconds=60,
        created_by="user_admin",
        expires_at=datetime.now(UTC) + timedelta(minutes=15),
    )
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_sensor_enrollment
            SET created_at = now() - interval '2 hours',
                expires_at = now() - interval '1 hour'
            WHERE id = %s::uuid
            """,
            (expired_id,),
        )
    assert (
        repository.consume_runtime_sensor_enrollment(
            token_digest=expired_digest,
            sensor_id=str(uuid.uuid4()),
            key_id=str(uuid.uuid4()),
            public_key=b"y" * 32,
        )
        is None
    )
    with psycopg.connect(DSN) as connection:
        state = connection.execute(
            "SELECT state FROM runtime_sensor_enrollment WHERE id = %s::uuid",
            (expired_id,),
        ).fetchone()[0]
    assert state == "expired"

    other_identity = _enroll_sensor(repository, other_tenant)
    with psycopg.connect(DSN) as connection, pytest.raises(psycopg.Error):
        connection.execute(
            """
            INSERT INTO runtime_sensor_nonce
              (tenant_id, sensor_id, key_id, nonce_digest, signed_at, expires_at)
            VALUES (%s::uuid, %s::uuid, %s::uuid, %s, now(), now())
            """,
            (
                tenant_id,
                identity["sensor_id"],
                other_identity["key_id"],
                _digest("cross-tenant-nonce"),
            ),
        )


def test_receipts_preserve_gap_late_loss_and_contradiction_truth() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeOrdering{uuid.uuid4().hex}")
    other_tenant = repository.resolve_tenant(f"org_RuntimeOrderingOther{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=5)

    third, third_intent, third_receipt, third_job = _reserve_and_accept(
        repository,
        identity,
        label="sequence-three",
        sequence_start=3,
        sequence_end=3,
        observed_at=observed_at,
    )
    assert third["highest_contiguous_sequence"] == 0
    repeated_acceptance, repeated_acceptance_created = (
        repository.accept_runtime_evidence_upload(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            intent_id=third_intent,
            receipt_id=str(uuid.uuid4()),
            job_id=str(uuid.uuid4()),
            storage_observed_bytes=2048,
            storage_observed_digest=_digest("batch:sequence-three"),
        )
    )
    assert repeated_acceptance_created is False
    assert str(repeated_acceptance["receipt_id"]) == third_receipt
    assert str(repeated_acceptance["job_id"]) == third_job
    first, _, _, first_job = _reserve_and_accept(
        repository,
        identity,
        label="sequence-one-two",
        sequence_start=1,
        sequence_end=2,
        observed_at=observed_at - timedelta(seconds=20),
    )
    assert first["highest_contiguous_sequence"] == 3
    divergent, _, divergent_receipt, divergent_job = _reserve_and_accept(
        repository,
        identity,
        label="sequence-three-divergent",
        sequence_start=3,
        sequence_end=3,
        observed_at=observed_at,
    )
    assert divergent["contradiction"] is True

    loss, loss_created = repository.record_runtime_evidence_loss(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        receipt_id=str(uuid.uuid4()),
        schema_version="runtime-sensor.ocsf.v1",
        sequence_start=4,
        sequence_end=5,
        loss_reason="buffer_overflow",
    )
    assert loss_created is True
    repeated_loss, repeated_loss_created = repository.record_runtime_evidence_loss(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        receipt_id=str(uuid.uuid4()),
        schema_version="runtime-sensor.ocsf.v1",
        sequence_start=4,
        sequence_end=5,
        loss_reason="buffer_overflow",
    )
    assert repeated_loss_created is False
    assert repeated_loss["id"] == loss["id"]

    sensors = repository.list_runtime_sensors(tenant_id)
    assert sensors[0]["highest_contiguous_sequence"] == 3
    assert sensors[0]["highest_accepted_sequence"] == 5
    assert sensors[0]["accepted_count"] == 3
    assert sensors[0]["contradiction_count"] == 1
    assert sensors[0]["loss_count"] == 1
    events = repository.list_runtime_evidence_order_events(
        tenant_id, identity["sensor_id"]
    )
    event_types = {event["event_type"] for event in events}
    assert {
        "gap_detected",
        "gap_resolved",
        "late_delivery",
        "contradiction",
        "loss",
    } <= event_types
    receipts = repository.list_runtime_evidence_receipts(tenant_id, identity["sensor_id"])
    assert len(receipts) == 4
    assert repository.list_runtime_evidence_receipts(
        other_tenant, identity["sensor_id"]
    ) == []
    assert repository.runtime_evidence_job_status(other_tenant, third_job) is None

    exact_repeat, exact_repeat_created = repository.create_runtime_evidence_upload_intent(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=str(uuid.uuid4()),
        source_contract="runtime_sensor",
        schema_version="runtime-sensor.ocsf.v1",
        content_type="application/zip",
        expected_bytes=2048,
        batch_digest=_digest("batch:sequence-three"),
        sequence_start=3,
        sequence_end=3,
        source_observed_started_at=observed_at,
        source_observed_ended_at=observed_at + timedelta(seconds=5),
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    assert exact_repeat_created is False
    assert str(exact_repeat["receipt_id"]) == third_receipt

    cross_epoch_intent, cross_epoch_intent_created = (
        repository.create_runtime_evidence_upload_intent(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            intent_id=str(uuid.uuid4()),
            source_contract="runtime_sensor",
            schema_version="runtime-sensor.ocsf.v1",
            content_type="application/zip",
            expected_bytes=2048,
            batch_digest=_digest("batch:cross-epoch"),
            sequence_start=8,
            sequence_end=8,
            source_observed_started_at=observed_at,
            source_observed_ended_at=observed_at + timedelta(seconds=5),
            expires_at=datetime.now(UTC) + timedelta(minutes=10),
        )
    )
    assert cross_epoch_intent_created is True

    with psycopg.connect(DSN) as connection:
        with pytest.raises(psycopg.errors.CheckViolation):
            connection.execute(
                """
                UPDATE runtime_evidence_upload_intent
                SET storage_observed_bytes = NULL,
                    storage_observed_digest = NULL,
                    storage_checked_at = NULL
                WHERE id = %s::uuid
                """,
                (third_intent,),
            )
        connection.rollback()
        with pytest.raises(psycopg.errors.RaiseException, match="does not match"):
            connection.execute(
                """
                UPDATE runtime_evidence_upload_intent
                SET state = 'accepted', accepted_at = now(),
                    accepted_receipt_id = %s::uuid,
                    storage_observed_bytes = expected_bytes,
                    storage_observed_digest = batch_digest,
                    storage_checked_at = now()
                WHERE id = %s::uuid
                """,
                (third_receipt, cross_epoch_intent["id"]),
            )
        connection.rollback()
        with pytest.raises(psycopg.errors.CheckViolation):
            connection.execute(
                """
                UPDATE runtime_evidence_upload_intent
                SET object_key = 'runtime-evidence/v1/caller-controlled.zip'
                WHERE id = %s::uuid
                """,
                (cross_epoch_intent["id"],),
            )
        connection.rollback()
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            connection.execute(
                "UPDATE runtime_evidence_receipt SET sequence_end = 9 WHERE id = %s::uuid",
                (divergent_receipt,),
            )
        connection.rollback()
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            connection.execute(
                """
                INSERT INTO runtime_evidence_order_event
                  (tenant_id, sensor_id, sensor_epoch, event_type,
                   sequence_start, sequence_end, receipt_id)
                VALUES (%s::uuid, %s::uuid, 2, 'late_delivery', 3, 3, %s::uuid)
                """,
                (tenant_id, identity["sensor_id"], third_receipt),
            )
        connection.rollback()
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            connection.execute(
                """
                INSERT INTO runtime_evidence_receipt
                  (id, tenant_id, sensor_id, key_id, upload_intent_id,
                   sensor_epoch, receipt_kind, source_contract, schema_version,
                   batch_digest, byte_count, sequence_start, sequence_end,
                   source_observed_started_at, source_observed_ended_at)
                VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid,
                        2, 'evidence', 'runtime_sensor', 'runtime-sensor.ocsf.v1',
                        %s, 2048, 8, 8, now(), now())
                """,
                (
                    str(uuid.uuid4()),
                    tenant_id,
                    identity["sensor_id"],
                    identity["key_id"],
                    cross_epoch_intent["id"],
                    _digest("wrong-epoch-receipt"),
                ),
            )
        connection.rollback()

    assert {third_job, first_job, divergent_job} == {
        str(row["id"])
        for row in (
            repository.runtime_evidence_job_status(tenant_id, third_job),
            repository.runtime_evidence_job_status(tenant_id, first_job),
            repository.runtime_evidence_job_status(tenant_id, divergent_job),
        )
        if row is not None
    }


def test_storage_proof_cleanup_and_sensor_teardown_are_durable() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeCleanup{uuid.uuid4().hex}")
    other_tenant = repository.resolve_tenant(f"org_RuntimeCleanupOther{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    intent_id = str(uuid.uuid4())
    expected_digest = _digest("cleanup-expected")
    repository.create_runtime_evidence_upload_intent(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=intent_id,
        source_contract="runtime_sensor",
        schema_version="runtime-sensor.ocsf.v1",
        content_type="application/zip",
        expected_bytes=2048,
        batch_digest=expected_digest,
        sequence_start=1,
        sequence_end=1,
        source_observed_started_at=observed_at,
        source_observed_ended_at=observed_at + timedelta(seconds=1),
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    rejected, created = repository.accept_runtime_evidence_upload(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=intent_id,
        receipt_id=str(uuid.uuid4()),
        job_id=str(uuid.uuid4()),
        storage_observed_bytes=2048,
        storage_observed_digest=_digest("cleanup-tampered"),
    )
    assert created is False
    assert rejected["rejection_code"] == "storage_checksum_mismatch"
    cleanup_job_id = str(rejected["cleanup_job_id"])
    assert repository.runtime_evidence_cleanup_job_status(
        other_tenant, cleanup_job_id
    ) is None
    cleanup = repository.claim_runtime_evidence_cleanup_job(cleanup_job_id, lease_seconds=60)
    assert cleanup is not None and cleanup["object_key"].endswith(f"/{intent_id}.zip")
    assert repository.record_runtime_evidence_cleanup_failure(
        cleanup_job_id,
        generation=int(cleanup["generation"]),
        attempt_count=int(cleanup["attempt_count"]),
        error_code="object_delete_failed",
    )
    retried_cleanup = repository.claim_runtime_evidence_cleanup_job(
        cleanup_job_id, lease_seconds=60
    )
    assert retried_cleanup is not None and retried_cleanup["attempt_count"] == 2
    assert repository.complete_runtime_evidence_cleanup_job(
        cleanup_job_id,
        generation=int(retried_cleanup["generation"]),
        attempt_count=int(retried_cleanup["attempt_count"]),
    )

    _, _, retained_receipt, _ = _reserve_and_accept(
        repository,
        identity,
        label="teardown-retained",
        sequence_start=1,
        sequence_end=1,
        observed_at=observed_at,
    )
    pending_intent = str(uuid.uuid4())
    repository.create_runtime_evidence_upload_intent(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=pending_intent,
        source_contract="runtime_sensor",
        schema_version="runtime-sensor.ocsf.v1",
        content_type="application/zip",
        expected_bytes=1024,
        batch_digest=_digest("teardown-pending"),
        sequence_start=2,
        sequence_end=2,
        source_observed_started_at=observed_at,
        source_observed_ended_at=observed_at + timedelta(seconds=1),
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    teardown_nonce_at = datetime.now(UTC)
    assert repository.consume_runtime_sensor_nonce(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        nonce_digest=_digest("nonce:teardown"),
        signed_at=teardown_nonce_at,
        expires_at=teardown_nonce_at + timedelta(minutes=5),
    )
    teardown = repository.teardown_runtime_sensor(tenant_id, identity["sensor_id"])
    assert teardown is not None
    assert teardown["state"] == "deleted"
    assert teardown["retained_receipt_count"] == 1
    assert len(teardown["cleanup_job_ids"]) == 1
    assert repository.runtime_sensor_auth_context(
        identity["sensor_id"], identity["key_id"]
    ) is None
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            """
            SELECT count(*) FROM runtime_sensor_nonce
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchone()[0] == 0
    teardown_cleanup_id = str(teardown["cleanup_job_ids"][0])
    teardown_cleanup_first = repository.claim_runtime_evidence_cleanup_job(
        teardown_cleanup_id, lease_seconds=60
    )
    assert teardown_cleanup_first is not None
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_evidence_object_cleanup_job
            SET max_attempts = 2, lease_expires_at = now() - interval '1 second'
            WHERE id = %s::uuid
            """,
            (teardown_cleanup_id,),
        )
    cleanup_reconciled = repository.reconcile_runtime_evidence_cleanup_jobs()
    assert {str(item["id"]): item["state"] for item in cleanup_reconciled}[
        teardown_cleanup_id
    ] == "queued"
    teardown_cleanup_second = repository.claim_runtime_evidence_cleanup_job(
        teardown_cleanup_id, lease_seconds=60
    )
    assert teardown_cleanup_second is not None
    assert teardown_cleanup_second["attempt_count"] == 2
    assert not repository.complete_runtime_evidence_cleanup_job(
        teardown_cleanup_id,
        generation=int(teardown_cleanup_first["generation"]),
        attempt_count=int(teardown_cleanup_first["attempt_count"]),
    )
    assert repository.complete_runtime_evidence_cleanup_job(
        teardown_cleanup_id,
        generation=int(teardown_cleanup_second["generation"]),
        attempt_count=int(teardown_cleanup_second["attempt_count"]),
    )
    assert repository.teardown_runtime_sensor(other_tenant, identity["sensor_id"]) is None
    assert str(
        repository.list_runtime_evidence_receipts(tenant_id, identity["sensor_id"])[0]["id"]
    ) == retained_receipt
    with pytest.raises(ValueError, match="identity or contract"):
        repository.create_runtime_evidence_upload_intent(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            intent_id=str(uuid.uuid4()),
            source_contract="runtime_sensor",
            schema_version="runtime-sensor.ocsf.v1",
            content_type="application/zip",
            expected_bytes=1,
            batch_digest=_digest("revoked"),
            sequence_start=3,
            sequence_end=3,
            source_observed_started_at=observed_at,
            source_observed_ended_at=observed_at,
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )


def test_gaps_are_canonical_and_loss_overlap_is_a_contradiction() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeCanonicalGap{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=2)
    _reserve_and_accept(
        repository,
        identity,
        label="canonical-1-10",
        sequence_start=1,
        sequence_end=10,
        observed_at=observed_at,
    )
    _reserve_and_accept(
        repository,
        identity,
        label="canonical-20",
        sequence_start=20,
        sequence_end=20,
        observed_at=observed_at + timedelta(seconds=20),
    )
    _reserve_and_accept(
        repository,
        identity,
        label="canonical-30",
        sequence_start=30,
        sequence_end=30,
        observed_at=observed_at + timedelta(seconds=30),
    )
    gaps = {
        (int(event["sequence_start"]), int(event["sequence_end"]))
        for event in repository.list_runtime_evidence_order_events(
            tenant_id, identity["sensor_id"]
        )
        if event["event_type"] == "gap_detected"
    }
    assert gaps == {(11, 19), (21, 29)}

    partial_loss_id = str(uuid.uuid4())
    repository.record_runtime_evidence_loss(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        receipt_id=partial_loss_id,
        schema_version="runtime-sensor.ocsf.v1",
        sequence_start=25,
        sequence_end=35,
        loss_reason="partial_buffer_report",
    )
    gaps_after_partial_loss = {
        (int(event["sequence_start"]), int(event["sequence_end"]))
        for event in repository.list_runtime_evidence_order_events(
            tenant_id, identity["sensor_id"]
        )
        if event["event_type"] == "gap_detected"
    }
    assert gaps_after_partial_loss == {(11, 19), (21, 29), (31, 35)}
    partial_loss_events = [
        event
        for event in repository.list_runtime_evidence_order_events(
            tenant_id, identity["sensor_id"]
        )
        if str(event["receipt_id"]) == partial_loss_id
    ]
    assert {event["event_type"] for event in partial_loss_events} == {
        "loss",
        "contradiction",
        "gap_detected",
    }

    loss_id = str(uuid.uuid4())
    repository.record_runtime_evidence_loss(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        receipt_id=loss_id,
        schema_version="runtime-sensor.ocsf.v1",
        sequence_start=2,
        sequence_end=3,
        loss_reason="late_buffer_report",
    )
    loss_events = [
        event
        for event in repository.list_runtime_evidence_order_events(
            tenant_id, identity["sensor_id"]
        )
        if str(event["receipt_id"]) == loss_id
    ]
    assert {event["event_type"] for event in loss_events} == {"loss", "contradiction"}
    sensor = repository.list_runtime_sensors(tenant_id)[0]
    assert sensor["highest_contiguous_sequence"] == 10
    assert sensor["contradiction_count"] == 2


def test_exhausted_leases_and_cleanup_requeue_preserve_locator() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeExhausted{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    _, intent_id, _, job_id = _reserve_and_accept(
        repository,
        identity,
        label="exhausted-job",
        sequence_start=1,
        sequence_end=1,
        observed_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_evidence_normalization_job SET max_attempts = 1
            WHERE id = %s::uuid
            """,
            (job_id,),
        )
    claimed = repository.claim_runtime_evidence_job(job_id, lease_seconds=60)
    assert claimed is not None and claimed["attempt_count"] == 1
    with pytest.raises(ValueError, match="unsupported metadata"):
        repository.complete_runtime_evidence_job(
            job_id,
            {"raw_payload": "must never persist"},
            attempt_count=1,
        )
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_evidence_normalization_job
            SET lease_expires_at = now() - interval '1 second'
            WHERE id = %s::uuid
            """,
            (job_id,),
        )
    reconciled = repository.reconcile_runtime_evidence_jobs()
    assert {str(item["id"]): item["state"] for item in reconciled}[job_id] == "failed"
    assert repository.claim_runtime_evidence_job(job_id, lease_seconds=60) is None
    with psycopg.connect(DSN) as connection:
        object_key, cleanup_job_id = connection.execute(
            """
            SELECT intent.object_key, cleanup.id
            FROM runtime_evidence_upload_intent intent
            JOIN runtime_evidence_object_cleanup_job cleanup
              ON cleanup.tenant_id = intent.tenant_id
             AND cleanup.upload_intent_id = intent.id
            WHERE intent.id = %s::uuid
            """,
            (intent_id,),
        ).fetchone()
    assert object_key.endswith(f"/{intent_id}.zip")
    cleanup = repository.claim_runtime_evidence_cleanup_job(
        str(cleanup_job_id), lease_seconds=60
    )
    assert cleanup is not None
    assert cleanup["generation"] == 1
    assert cleanup["total_attempt_count"] == 1
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_evidence_object_cleanup_job
            SET max_attempts = 1, lease_expires_at = now() - interval '1 second'
            WHERE id = %s::uuid
            """,
            (cleanup_job_id,),
        )
    assert (
        repository.claim_runtime_evidence_cleanup_job(
            str(cleanup_job_id), lease_seconds=60
        )
        is None
    )
    failed_cleanup = repository.runtime_evidence_cleanup_job_status(
        tenant_id, str(cleanup_job_id)
    )
    assert failed_cleanup is not None
    assert failed_cleanup["state"] == "failed"
    assert failed_cleanup["error_code"] == "lease_exhausted"
    other_tenant = repository.resolve_tenant(
        f"org_RuntimeExhaustedOther{uuid.uuid4().hex}"
    )
    assert (
        repository.requeue_runtime_evidence_cleanup_job(
            other_tenant, str(cleanup_job_id)
        )
        is None
    )
    requeued = repository.requeue_runtime_evidence_cleanup_job(
        tenant_id, str(cleanup_job_id)
    )
    assert requeued is not None
    assert requeued["state"] == "queued"
    assert requeued["generation"] == 2
    second_generation = repository.claim_runtime_evidence_cleanup_job(
        str(cleanup_job_id), lease_seconds=60
    )
    assert second_generation is not None
    assert second_generation["generation"] == 2
    assert second_generation["attempt_count"] == 1
    assert second_generation["total_attempt_count"] == 2
    assert not repository.complete_runtime_evidence_cleanup_job(
        str(cleanup_job_id),
        generation=int(cleanup["generation"]),
        attempt_count=int(cleanup["attempt_count"]),
    )
    assert repository.complete_runtime_evidence_cleanup_job(
        str(cleanup_job_id),
        generation=int(second_generation["generation"]),
        attempt_count=int(second_generation["attempt_count"]),
    )
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            "SELECT object_key FROM runtime_evidence_upload_intent WHERE id = %s::uuid",
            (intent_id,),
        ).fetchone()[0] is None


def test_normalization_jobs_are_fenced_reclaimable_and_tenant_scoped() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeJobs{uuid.uuid4().hex}")
    other_tenant = repository.resolve_tenant(f"org_RuntimeJobsOther{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=2)
    _, intent_id, _, job_id = _reserve_and_accept(
        repository,
        identity,
        label="job-reclaim",
        sequence_start=1,
        sequence_end=1,
        observed_at=observed_at,
    )
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_evidence_normalization_job
            SET max_attempts = 2
            WHERE id = %s::uuid
            """,
            (job_id,),
        )

    first = repository.claim_runtime_evidence_job(job_id, lease_seconds=60)
    assert first is not None and first["attempt_count"] == 1
    assert str(first["tenant_id"]) == tenant_id
    assert first["object_key"].endswith(f"/{intent_id}.zip")
    assert repository.claim_runtime_evidence_job(job_id, lease_seconds=60) is None
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_evidence_normalization_job
            SET lease_expires_at = now() - interval '1 second'
            WHERE id = %s::uuid
            """,
            (job_id,),
        )
    assert not repository.set_runtime_evidence_job_call_id(
        job_id, "fc-expired-runtime-evidence", attempt_count=int(first["attempt_count"])
    )
    with pytest.raises(RuntimeError, match="no longer claimable"):
        repository.complete_runtime_evidence_job(
            job_id,
            {"normalized_activities": 1},
            attempt_count=int(first["attempt_count"]),
        )
    assert (
        repository.record_runtime_evidence_job_failure(
            job_id,
            attempt_count=int(first["attempt_count"]),
            error_code="worker_timeout",
        )
        is None
    )
    reclaimed = repository.claim_runtime_evidence_job(job_id, lease_seconds=60)
    assert reclaimed is not None and reclaimed["attempt_count"] == 2
    with pytest.raises(RuntimeError, match="no longer claimable"):
        repository.complete_runtime_evidence_job(
            job_id,
            {"normalized_activities": 1},
            attempt_count=int(first["attempt_count"]),
        )
    assert (
        repository.record_runtime_evidence_job_failure(
            job_id,
            attempt_count=int(first["attempt_count"]),
            error_code="stale_worker",
        )
        is None
    )
    assert (
        repository.record_runtime_evidence_job_failure(
            job_id,
            attempt_count=int(reclaimed["attempt_count"]),
            error_code="normalization_failed",
        )
        is False
    )
    failed = repository.runtime_evidence_job_status(tenant_id, job_id)
    assert failed is not None and failed["state"] == "failed"
    assert repository.runtime_evidence_job_status(other_tenant, job_id) is None
    with psycopg.connect(DSN) as connection:
        object_key, cleanup_job_id = connection.execute(
            """
            SELECT intent.object_key, cleanup.id
            FROM runtime_evidence_upload_intent intent
            JOIN runtime_evidence_object_cleanup_job cleanup
              ON cleanup.tenant_id = intent.tenant_id
             AND cleanup.upload_intent_id = intent.id
            WHERE intent.id = %s::uuid
            """,
            (intent_id,),
        ).fetchone()
    assert object_key.endswith(f"/{intent_id}.zip")
    cleanup = repository.claim_runtime_evidence_cleanup_job(
        str(cleanup_job_id), lease_seconds=60
    )
    assert cleanup is not None and cleanup["object_key"] == object_key
    assert repository.complete_runtime_evidence_cleanup_job(
        str(cleanup_job_id),
        generation=int(cleanup["generation"]),
        attempt_count=int(cleanup["attempt_count"]),
    )
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            "SELECT object_key FROM runtime_evidence_upload_intent WHERE id = %s::uuid",
            (intent_id,),
        ).fetchone()[0] is None

    _, completed_intent, _, completed_job = _reserve_and_accept(
        repository,
        identity,
        label="job-complete",
        sequence_start=2,
        sequence_end=2,
        observed_at=observed_at + timedelta(seconds=10),
    )
    claimed = repository.claim_runtime_evidence_job(completed_job, lease_seconds=60)
    assert claimed is not None
    assert repository.set_runtime_evidence_job_call_id(
        completed_job, "fc-test-runtime-evidence", attempt_count=int(claimed["attempt_count"])
    )
    result = repository.complete_runtime_evidence_job(
        completed_job,
        {"normalized_activities": 2, "evaluation_state": "complete"},
        attempt_count=int(claimed["attempt_count"]),
    )
    assert result["state"] == "succeeded"
    completed = repository.runtime_evidence_job_status(tenant_id, completed_job)
    assert completed is not None
    assert completed["result"]["normalized_activities"] == 2
    with psycopg.connect(DSN) as connection:
        row = connection.execute(
            """
            SELECT intent.object_key, checkpoint.last_normalized_at, cleanup.id
            FROM runtime_evidence_upload_intent intent
            JOIN runtime_sensor_checkpoint checkpoint
              ON checkpoint.tenant_id = intent.tenant_id
             AND checkpoint.sensor_id = intent.sensor_id
             AND checkpoint.sensor_epoch = intent.sensor_epoch
            JOIN runtime_evidence_object_cleanup_job cleanup
              ON cleanup.tenant_id = intent.tenant_id
             AND cleanup.upload_intent_id = intent.id
            WHERE intent.id = %s::uuid
            """,
            (completed_intent,),
        ).fetchone()
    assert row[0].endswith(f"/{completed_intent}.zip")
    assert row[1] is not None
    completed_cleanup = repository.claim_runtime_evidence_cleanup_job(
        str(row[2]), lease_seconds=60
    )
    assert completed_cleanup is not None
    assert repository.complete_runtime_evidence_cleanup_job(
        str(row[2]),
        generation=int(completed_cleanup["generation"]),
        attempt_count=int(completed_cleanup["attempt_count"]),
    )
