"""PostgreSQL proof for tenant-bound, durable runtime evidence gateway state."""

from __future__ import annotations

import hashlib
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from denali.domain import (
    ActivityBatch,
    ActivityCategory,
    ActivityOutcome,
    ActivityRecord,
    AssertionType,
    AssetAssertion,
    AssetKind,
    AssetRef,
    Coverage,
    CoverageState,
    EvaluationResult,
    Evidence,
    FindingAssertion,
    FindingBatch,
    FindingSeverity,
    FindingState,
    InventoryBatch,
)
from denali.store.db import migrate
from denali.store.repository import (
    PostgresInventoryRepository,
    RuntimeEvidenceClaimLost,
    RuntimeEvidenceObservationConflict,
    RuntimeEvidenceProvenanceMismatch,
)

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
    source_contract: str = "runtime_sensor",
) -> tuple[dict[str, object], str, str, str]:
    intent_id = str(uuid.uuid4())
    receipt_id = str(uuid.uuid4())
    job_id = str(uuid.uuid4())
    batch_digest = _digest(f"batch:{label}")
    intent, created = repository.create_runtime_evidence_upload_intent(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=intent_id,
        source_contract=source_contract,
        requested_schema_version="1",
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
    assert intent["requested_schema_version"] == "1"
    assert intent["resolved_schema_version"] == "1"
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
    assert accepted["requested_schema_version"] == "1"
    assert accepted["resolved_schema_version"] == "1"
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


def test_schema_versions_are_exact_server_resolved_and_rejections_are_bounded() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeSchema{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    openshell_identity = _enroll_sensor(
        repository, tenant_id, source_contract="openshell"
    )
    observed_at = datetime.now(UTC) - timedelta(minutes=1)

    runtime_intent, runtime_created = repository.create_runtime_evidence_upload_intent(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=str(uuid.uuid4()),
        source_contract="runtime_sensor",
        requested_schema_version="1",
        content_type="application/zip",
        expected_bytes=1024,
        batch_digest=_digest("schema-runtime-v1"),
        sequence_start=1,
        sequence_end=1,
        source_observed_started_at=observed_at,
        source_observed_ended_at=observed_at,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    assert runtime_created is True
    assert runtime_intent["requested_schema_version"] == "1"
    assert runtime_intent["resolved_schema_version"] == "1"

    openshell_intent, openshell_created = (
        repository.create_runtime_evidence_upload_intent(
            sensor_id=openshell_identity["sensor_id"],
            key_id=openshell_identity["key_id"],
            intent_id=str(uuid.uuid4()),
            source_contract="openshell",
            requested_schema_version="1",
            content_type="application/zip",
            expected_bytes=1024,
            batch_digest=_digest("schema-openshell-v1"),
            sequence_start=1,
            sequence_end=1,
            source_observed_started_at=observed_at,
            source_observed_ended_at=observed_at,
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
    )
    assert openshell_created is True
    assert openshell_intent["requested_schema_version"] == "1"
    assert openshell_intent["resolved_schema_version"] == "1"

    with pytest.raises(ValueError, match="identity or contract"):
        repository.create_runtime_evidence_upload_intent(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            intent_id=str(uuid.uuid4()),
            source_contract="openshell",
            requested_schema_version="1",
            content_type="application/zip",
            expected_bytes=1024,
            batch_digest=_digest("schema-wrong-contract"),
            sequence_start=2,
            sequence_end=2,
            source_observed_started_at=observed_at,
            source_observed_ended_at=observed_at,
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )

    rejected_versions = ("2", " 1", "01", "v1", "1.0", "runtime-sensor.ocsf.v1")
    for offset, requested in enumerate(rejected_versions, start=2):
        with pytest.raises(ValueError, match="schema version is unsupported"):
            repository.create_runtime_evidence_upload_intent(
                sensor_id=identity["sensor_id"],
                key_id=identity["key_id"],
                intent_id=str(uuid.uuid4()),
                source_contract="runtime_sensor",
                requested_schema_version=requested,
                content_type="application/zip",
                expected_bytes=1024,
                batch_digest=_digest(f"schema-rejected-{requested}"),
                sequence_start=offset,
                sequence_end=offset,
                source_observed_started_at=observed_at,
                source_observed_ended_at=observed_at,
                expires_at=datetime.now(UTC) + timedelta(minutes=5),
            )

    with psycopg.connect(DSN) as connection:
        intent_count = connection.execute(
            """
            SELECT count(*) FROM runtime_evidence_upload_intent
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchone()[0]
        initiation_count = connection.execute(
            """
            SELECT sum(initiation_count) FROM runtime_sensor_rate_window
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchone()[0]
        schema_health = connection.execute(
            """
            SELECT schema_rejection_count, last_unsupported_schema_version,
                   last_schema_rejection_at
            FROM runtime_sensor
            WHERE tenant_id = %s::uuid AND id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchone()
    assert intent_count == 1
    assert initiation_count == 1
    assert schema_health[0] == len(rejected_versions)
    assert schema_health[1] == "runtime-sensor.ocsf.v1"
    assert schema_health[2] is not None

    with pytest.raises(ValueError, match="schema version is unsupported"):
        repository.record_runtime_evidence_loss(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            receipt_id=str(uuid.uuid4()),
            requested_schema_version="2",
            sequence_start=20,
            sequence_end=21,
            loss_reason="unsupported_sender",
        )
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            """
            SELECT count(*) FROM runtime_evidence_receipt
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchone()[0] == 0
        assert connection.execute(
            """
            SELECT count(*) FROM runtime_evidence_order_event
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchone()[0] == 0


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
    initial_events = repository.list_runtime_evidence_order_events(
        tenant_id, identity["sensor_id"]
    )
    assert {
        (int(event["sequence_start"]), int(event["sequence_end"]))
        for event in initial_events
        if event["event_type"] == "gap_detected"
    } == {(1, 2)}
    assert not any(event["event_type"] == "gap_resolved" for event in initial_events)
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
    first, _, first_receipt, first_job = _reserve_and_accept(
        repository,
        identity,
        label="sequence-one-two",
        sequence_start=1,
        sequence_end=2,
        observed_at=observed_at - timedelta(seconds=20),
    )
    assert first["highest_contiguous_sequence"] == 3
    resolved_events = [
        event
        for event in repository.list_runtime_evidence_order_events(
            tenant_id, identity["sensor_id"]
        )
        if event["event_type"] == "gap_resolved"
    ]
    assert [
        (int(event["sequence_start"]), int(event["sequence_end"]))
        for event in resolved_events
    ] == [(1, 2)]
    assert str(resolved_events[0]["receipt_id"]) == first_receipt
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
        requested_schema_version="1",
        sequence_start=4,
        sequence_end=5,
        loss_reason="buffer_overflow",
    )
    assert loss_created is True
    repeated_loss, repeated_loss_created = repository.record_runtime_evidence_loss(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        receipt_id=str(uuid.uuid4()),
        requested_schema_version="1",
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
    assert {receipt["requested_schema_version"] for receipt in receipts} == {"1"}
    assert {receipt["resolved_schema_version"] for receipt in receipts} == {"1"}
    assert repository.list_runtime_evidence_receipts(
        other_tenant, identity["sensor_id"]
    ) == []
    assert repository.runtime_evidence_job_status(other_tenant, third_job) is None

    exact_repeat, exact_repeat_created = repository.create_runtime_evidence_upload_intent(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=str(uuid.uuid4()),
        source_contract="runtime_sensor",
        requested_schema_version="1",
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
            requested_schema_version="1",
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
        with pytest.raises(psycopg.errors.CheckViolation):
            connection.execute(
                """
                UPDATE runtime_evidence_upload_intent
                SET resolved_schema_version = '2'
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
                   sensor_epoch, receipt_kind, source_contract,
                   requested_schema_version, resolved_schema_version,
                   batch_digest, byte_count, sequence_start, sequence_end,
                   source_observed_started_at, source_observed_ended_at)
                VALUES (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid,
                        2, 'evidence', 'runtime_sensor', '1', '1',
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
        requested_schema_version="1",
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
    assert repository.claim_runtime_evidence_cleanup_job(
        cleanup_job_id, lease_seconds=60
    ) is None
    with psycopg.connect(DSN) as connection:
        available_at = connection.execute(
            """
            SELECT available_at FROM runtime_evidence_object_cleanup_job
            WHERE id = %s::uuid
            """,
            (cleanup_job_id,),
        ).fetchone()[0]
        assert available_at > datetime.now(UTC)
        connection.execute(
            """
            UPDATE runtime_evidence_object_cleanup_job
            SET available_at = now() - interval '1 second'
            WHERE id = %s::uuid
            """,
            (cleanup_job_id,),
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
        requested_schema_version="1",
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
    assert repository.claim_runtime_evidence_cleanup_job(
        teardown_cleanup_id, lease_seconds=60
    ) is None
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_evidence_object_cleanup_job
            SET available_at = now() - interval '1 second'
            WHERE id = %s::uuid
            """,
            (teardown_cleanup_id,),
        )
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
            requested_schema_version="1",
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
        requested_schema_version="1",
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
        requested_schema_version="1",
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


def test_gap_resolutions_are_exact_for_partial_fills_and_loss_overlap() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeGapResolution{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=2)

    _reserve_and_accept(
        repository,
        identity,
        label="resolution-sequence-5",
        sequence_start=5,
        sequence_end=5,
        observed_at=observed_at,
    )
    partial, _, partial_receipt, _ = _reserve_and_accept(
        repository,
        identity,
        label="resolution-sequence-2-3",
        sequence_start=2,
        sequence_end=3,
        observed_at=observed_at + timedelta(seconds=10),
    )
    assert partial["highest_contiguous_sequence"] == 0
    partial_resolutions = {
        (int(event["sequence_start"]), int(event["sequence_end"]))
        for event in repository.list_runtime_evidence_order_events(
            tenant_id, identity["sensor_id"]
        )
        if event["event_type"] == "gap_resolved"
        and str(event["receipt_id"]) == partial_receipt
    }
    assert partial_resolutions == {(2, 3)}

    first, _, _, _ = _reserve_and_accept(
        repository,
        identity,
        label="resolution-sequence-1",
        sequence_start=1,
        sequence_end=1,
        observed_at=observed_at + timedelta(seconds=20),
    )
    assert first["highest_contiguous_sequence"] == 3
    fourth, _, _, _ = _reserve_and_accept(
        repository,
        identity,
        label="resolution-sequence-4",
        sequence_start=4,
        sequence_end=4,
        observed_at=observed_at + timedelta(seconds=30),
    )
    assert fourth["highest_contiguous_sequence"] == 5
    all_resolutions = {
        (int(event["sequence_start"]), int(event["sequence_end"]))
        for event in repository.list_runtime_evidence_order_events(
            tenant_id, identity["sensor_id"]
        )
        if event["event_type"] == "gap_resolved"
    }
    assert all_resolutions == {(1, 1), (2, 3), (4, 4)}
    assert not any(start <= 5 <= end for start, end in all_resolutions)

    island_identity = _enroll_sensor(repository, tenant_id)
    _reserve_and_accept(
        repository,
        island_identity,
        label="island-1",
        sequence_start=1,
        sequence_end=1,
        observed_at=observed_at,
    )
    _reserve_and_accept(
        repository,
        island_identity,
        label="island-3",
        sequence_start=3,
        sequence_end=3,
        observed_at=observed_at + timedelta(seconds=10),
    )
    _reserve_and_accept(
        repository,
        island_identity,
        label="island-5",
        sequence_start=5,
        sequence_end=5,
        observed_at=observed_at + timedelta(seconds=20),
    )
    bridge, _, bridge_receipt, _ = _reserve_and_accept(
        repository,
        island_identity,
        label="island-bridge-2-4",
        sequence_start=2,
        sequence_end=4,
        observed_at=observed_at + timedelta(seconds=30),
    )
    assert bridge["highest_contiguous_sequence"] == 5
    assert bridge["contradiction"] is True
    bridge_resolutions = {
        (int(event["sequence_start"]), int(event["sequence_end"]))
        for event in repository.list_runtime_evidence_order_events(
            tenant_id, island_identity["sensor_id"]
        )
        if event["event_type"] == "gap_resolved"
        and str(event["receipt_id"]) == bridge_receipt
    }
    assert bridge_resolutions == {(2, 2), (4, 4)}

    loss, loss_created = repository.record_runtime_evidence_loss(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        receipt_id=str(uuid.uuid4()),
        requested_schema_version="1",
        sequence_start=6,
        sequence_end=7,
        loss_reason="buffer_overflow",
    )
    assert loss_created is True
    evidence_after_loss, _, evidence_after_loss_receipt, _ = _reserve_and_accept(
        repository,
        identity,
        label="evidence-after-loss-6-7",
        sequence_start=6,
        sequence_end=7,
        observed_at=observed_at + timedelta(seconds=40),
    )
    assert evidence_after_loss["contradiction"] is True
    assert evidence_after_loss["highest_contiguous_sequence"] == 7
    overlap_events = [
        event
        for event in repository.list_runtime_evidence_order_events(
            tenant_id, identity["sensor_id"]
        )
        if str(event["receipt_id"]) == evidence_after_loss_receipt
    ]
    assert {event["event_type"] for event in overlap_events} == {
        "contradiction",
        "gap_resolved",
        "late_delivery",
    }
    assert any(
        str(event["receipt_id"]) == str(loss["id"])
        and event["event_type"] == "loss"
        for event in repository.list_runtime_evidence_order_events(
            tenant_id, identity["sensor_id"]
        )
    )


def test_concurrent_gap_fillers_are_serialized_without_duplicate_resolution() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeGapConcurrent{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=2)
    _reserve_and_accept(
        repository,
        identity,
        label="concurrent-anchor-4",
        sequence_start=4,
        sequence_end=4,
        observed_at=observed_at,
    )

    pending: list[tuple[str, str, str, str, int]] = []
    for sequence in (2, 3):
        intent_id = str(uuid.uuid4())
        receipt_id = str(uuid.uuid4())
        job_id = str(uuid.uuid4())
        digest = _digest(f"concurrent-gap-{sequence}")
        repository.create_runtime_evidence_upload_intent(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            intent_id=intent_id,
            source_contract="runtime_sensor",
            requested_schema_version="1",
            content_type="application/zip",
            expected_bytes=2048,
            batch_digest=digest,
            sequence_start=sequence,
            sequence_end=sequence,
            source_observed_started_at=observed_at + timedelta(seconds=sequence),
            source_observed_ended_at=observed_at + timedelta(seconds=sequence),
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
        pending.append((intent_id, receipt_id, job_id, digest, sequence))

    def accept_pending(item: tuple[str, str, str, str, int]) -> dict[str, object]:
        intent_id, receipt_id, job_id, digest, _ = item
        accepted, created = repository.accept_runtime_evidence_upload(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            intent_id=intent_id,
            receipt_id=receipt_id,
            job_id=job_id,
            storage_observed_bytes=2048,
            storage_observed_digest=digest,
        )
        assert created is True
        return accepted

    with ThreadPoolExecutor(max_workers=2) as executor:
        accepted = list(executor.map(accept_pending, pending))
    assert {int(item["highest_contiguous_sequence"]) for item in accepted} == {0}
    resolution_events = [
        event
        for event in repository.list_runtime_evidence_order_events(
            tenant_id, identity["sensor_id"]
        )
        if event["event_type"] == "gap_resolved"
    ]
    assert {
        (int(event["sequence_start"]), int(event["sequence_end"]))
        for event in resolution_events
    } == {(2, 2), (3, 3)}
    assert len(resolution_events) == 2
    sensor = repository.list_runtime_sensors(tenant_id)[0]
    assert sensor["highest_contiguous_sequence"] == 0


def test_sensor_health_snapshot_retains_clock_skew_open_gaps_and_tenant_scope() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeHealth{uuid.uuid4().hex}")
    other_tenant = repository.resolve_tenant(
        f"org_RuntimeHealthOther{uuid.uuid4().hex}"
    )
    identity = _enroll_sensor(repository, tenant_id)

    accepted, _, receipt_id, job_id = _reserve_and_accept(
        repository,
        identity,
        label="future-observation-with-gap",
        sequence_start=3,
        sequence_end=3,
        observed_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    assert accepted["highest_contiguous_sequence"] == 0

    snapshot = repository.runtime_sensor_health_snapshot(tenant_id)
    assert len(snapshot["sensors"]) == 1
    row = snapshot["sensors"][0]
    assert str(row["latest_receipt_id"]) == receipt_id
    assert str(row["normalization_job_id"]) == job_id
    assert row["normalization_state"] == "queued"
    assert row["unresolved_gap_count"] == 1
    assert row["unresolved_sequence_count"] == 2
    assert row["clock_skew_count"] == 1
    assert row["last_clock_skew_at"] is not None
    assert repository.runtime_sensor_health_snapshot(other_tenant) == {
        "sensors": [],
        "enrollments": [],
        "sensors_truncated": False,
        "enrollments_truncated": False,
    }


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


def test_rate_limits_retention_and_abandoned_upload_expiry_are_bounded() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeRate{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    intent_id = str(uuid.uuid4())
    batch_digest = _digest("rate-accepted")
    repository.create_runtime_evidence_upload_intent(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=intent_id,
        source_contract="runtime_sensor",
        requested_schema_version="1",
        content_type="application/zip",
        expected_bytes=2048,
        batch_digest=batch_digest,
        sequence_start=1,
        sequence_end=1,
        source_observed_started_at=observed_at,
        source_observed_ended_at=observed_at,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )

    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_sensor_rate_window
            SET initiation_count = 100000
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        )
    rejected_digest = _digest("rate-rejected-initiation")
    with pytest.raises(ValueError, match="initiation rate is exceeded"):
        repository.create_runtime_evidence_upload_intent(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            intent_id=str(uuid.uuid4()),
            source_contract="runtime_sensor",
            requested_schema_version="1",
            content_type="application/zip",
            expected_bytes=1024,
            batch_digest=rejected_digest,
            sequence_start=2,
            sequence_end=2,
            source_observed_started_at=observed_at,
            source_observed_ended_at=observed_at,
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            "SELECT count(*) FROM runtime_evidence_upload_intent WHERE batch_digest = %s",
            (rejected_digest,),
        ).fetchone()[0] == 0
        connection.execute(
            """
            UPDATE runtime_sensor_rate_window
            SET initiation_count = 1, accepted_batch_count = 100000,
                accepted_bytes = 0
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        )

    with pytest.raises(ValueError, match="acceptance rate is exceeded"):
        repository.accept_runtime_evidence_upload(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            intent_id=intent_id,
            receipt_id=str(uuid.uuid4()),
            job_id=str(uuid.uuid4()),
            storage_observed_bytes=2048,
            storage_observed_digest=batch_digest,
        )
    with psycopg.connect(DSN) as connection:
        state = connection.execute(
            "SELECT state FROM runtime_evidence_upload_intent WHERE id = %s::uuid",
            (intent_id,),
        ).fetchone()[0]
        receipt_count = connection.execute(
            "SELECT count(*) FROM runtime_evidence_receipt WHERE upload_intent_id = %s::uuid",
            (intent_id,),
        ).fetchone()[0]
        checkpoint = connection.execute(
            """
            SELECT accepted_count FROM runtime_sensor_checkpoint
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid AND sensor_epoch = 1
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchone()[0]
        assert state == "staging"
        assert receipt_count == 0
        assert checkpoint == 0
        connection.execute(
            """
            UPDATE runtime_sensor_rate_window
            SET accepted_batch_count = 0, accepted_bytes = 0
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        )

    receipt_id = str(uuid.uuid4())
    job_id = str(uuid.uuid4())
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
    with psycopg.connect(DSN) as connection:
        accepted_count = connection.execute(
            """
            SELECT accepted_batch_count FROM runtime_sensor_rate_window
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchone()[0]
    replayed, replayed_created = repository.accept_runtime_evidence_upload(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=intent_id,
        receipt_id=str(uuid.uuid4()),
        job_id=str(uuid.uuid4()),
        storage_observed_bytes=2048,
        storage_observed_digest=batch_digest,
    )
    assert replayed_created is False
    assert str(replayed["receipt_id"]) == receipt_id
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            """
            SELECT accepted_batch_count FROM runtime_sensor_rate_window
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchone()[0] == accepted_count

    abandoned_id = str(uuid.uuid4())
    repository.create_runtime_evidence_upload_intent(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=abandoned_id,
        source_contract="runtime_sensor",
        requested_schema_version="1",
        content_type="application/zip",
        expected_bytes=1024,
        batch_digest=_digest("rate-abandoned"),
        sequence_start=2,
        sequence_end=2,
        source_observed_started_at=observed_at,
        source_observed_ended_at=observed_at,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_evidence_upload_intent
            SET created_at = now() - interval '2 hours',
                expires_at = now() - interval '1 hour'
            WHERE id = %s::uuid
            """,
            (abandoned_id,),
        )
    cleanup_jobs = repository.expire_runtime_evidence_uploads(limit=10)
    assert len(cleanup_jobs) == 1
    assert repository.expire_runtime_evidence_uploads(limit=10) == []
    with psycopg.connect(DSN) as connection:
        abandoned = connection.execute(
            """
            SELECT intent.state, count(cleanup.id)
            FROM runtime_evidence_upload_intent intent
            LEFT JOIN runtime_evidence_object_cleanup_job cleanup
              ON cleanup.tenant_id = intent.tenant_id
             AND cleanup.upload_intent_id = intent.id
            WHERE intent.id = %s::uuid
            GROUP BY intent.state
            """,
            (abandoned_id,),
        ).fetchone()
        assert abandoned == ("expired", 1)
        connection.execute(
            """
            INSERT INTO runtime_sensor_rate_window
              (tenant_id, sensor_id, window_started_at)
            VALUES
              (%s::uuid, %s::uuid,
               date_bin('1 minute', now(), timestamptz '2000-01-01 00:00:00+00')
                 - interval '49 hours'),
              (%s::uuid, %s::uuid,
               date_bin('1 minute', now(), timestamptz '2000-01-01 00:00:00+00')
                 - interval '48 hours')
            """,
            (
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
            ),
        )

    assert repository.purge_runtime_sensor_rate_windows(
        retention_hours=24, limit=1
    ) == 1
    with psycopg.connect(DSN) as connection:
        old_count, live_count = connection.execute(
            """
            SELECT
              count(*) FILTER (WHERE window_started_at < now() - interval '24 hours'),
              count(*) FILTER (WHERE window_started_at >= now() - interval '1 hour')
            FROM runtime_sensor_rate_window
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchone()
        assert old_count == 1
        assert live_count == 1
        expiry_index = connection.execute(
            """
            SELECT indexdef FROM pg_indexes
            WHERE schemaname = current_schema()
              AND indexname = 'runtime_evidence_upload_expiry_idx'
            """
        ).fetchone()[0]
    assert "expires_at" in expiry_index
    assert "WHERE" in expiry_index and "staging" in expiry_index
    assert repository.purge_runtime_sensor_rate_windows(
        retention_hours=24, limit=10
    ) == 1
    with pytest.raises(ValueError, match="retention"):
        repository.purge_runtime_sensor_rate_windows(retention_hours=0)
    with pytest.raises(ValueError, match="limit"):
        repository.purge_runtime_sensor_rate_windows(limit=0)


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

    assert job_id in repository.list_due_runtime_evidence_jobs()
    assert repository.set_runtime_evidence_job_call_id(
        job_id, "fc-queued-runtime-evidence", attempt_count=0
    )

    first = repository.claim_runtime_evidence_job(job_id, lease_seconds=60)
    assert first is not None and first["attempt_count"] == 1
    assert str(first["tenant_id"]) == tenant_id
    assert first["object_key"].endswith(f"/{intent_id}.zip")
    assert first["key_version"] == 1
    connection_id = f"runtime-evidence:{identity['sensor_id']}:epoch:1"
    first_writer = repository.for_runtime_evidence_claim(
        job_id, int(first["attempt_count"])
    )
    first_writer.ingest(
        tenant_id,
        InventoryBatch(
            connector_id="test.runtime-evidence-fence",
            connection_id=connection_id,
            run_id="first-live-write",
            scope_key="runtime-evidence-fence",
            collected_at=datetime.now(UTC),
            coverage=(
                Coverage(
                    "runtime_evidence_fence",
                    CoverageState.UNKNOWN,
                    "runtime-evidence-fence",
                ),
            ),
        ),
    )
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
    reconciled = repository.reconcile_runtime_evidence_jobs(limit=10)
    assert reconciled == [
        {"id": uuid.UUID(job_id), "state": "queued", "cleanup_job_id": None}
    ]
    assert repository.claim_runtime_evidence_job(job_id, lease_seconds=60) is None
    with psycopg.connect(DSN) as connection:
        available_at = connection.execute(
            """
            SELECT available_at FROM runtime_evidence_normalization_job
            WHERE id = %s::uuid
            """,
            (job_id,),
        ).fetchone()[0]
        assert available_at > datetime.now(UTC)
        connection.execute(
            """
            UPDATE runtime_evidence_normalization_job
            SET available_at = now() - interval '1 second'
            WHERE id = %s::uuid
            """,
            (job_id,),
        )
    reclaimed = repository.claim_runtime_evidence_job(job_id, lease_seconds=60)
    assert reclaimed is not None and reclaimed["attempt_count"] == 2
    with pytest.raises(RuntimeEvidenceClaimLost, match="no longer current"):
        first_writer.ingest(
            tenant_id,
            InventoryBatch(
                connector_id="test.runtime-evidence-fence",
                connection_id=connection_id,
                run_id="stale-write",
                scope_key="runtime-evidence-fence",
                collected_at=datetime.now(UTC),
                coverage=(
                    Coverage(
                        "runtime_evidence_fence",
                        CoverageState.UNKNOWN,
                        "runtime-evidence-fence",
                    ),
                ),
            ),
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


def _runtime_receipt_provenance(claim: dict[str, object]) -> dict[str, object]:
    return {
        "receipt_id": str(claim["receipt_id"]),
        "sensor_id": str(claim["sensor_id"]),
        "sensor_epoch": int(claim["sensor_epoch"]),
        "key_id": str(claim["key_id"]),
        "key_version": int(claim["key_version"]),
        "source_contract": str(claim["source_contract"]),
        "requested_schema_version": str(claim["requested_schema_version"]),
        "resolved_schema_version": str(claim["resolved_schema_version"]),
        "batch_digest": str(claim["batch_digest"]),
        "sequence_start": int(claim["sequence_start"]),
        "sequence_end": int(claim["sequence_end"]),
        "source_observed_started_at": claim["source_observed_started_at"].isoformat(),
        "source_observed_ended_at": claim["source_observed_ended_at"].isoformat(),
        "server_received_at": claim["server_received_at"].isoformat(),
    }


def _runtime_publish_batches(
    connection_id: str,
    run_id: str,
    record_digest: str,
    *,
    claim: dict[str, object],
) -> tuple[InventoryBatch, ActivityBatch]:
    now = claim["server_received_at"]
    assert isinstance(now, datetime)
    inventory = InventoryBatch(
        connector_id="test.runtime-evidence.atomic.inventory",
        connection_id=connection_id,
        run_id=run_id,
        scope_key="runtime-evidence-atomic",
        collected_at=now,
        coverage=(
            Coverage(
                "runtime_evidence_atomic_inventory",
                CoverageState.UNKNOWN,
                "runtime-evidence-atomic",
            ),
        ),
    )
    activity = ActivityBatch(
        connector_id="test.runtime-evidence.atomic.activity",
        connection_id=connection_id,
        run_id=run_id,
        scope_key="runtime-evidence-atomic",
        collected_at=now,
        coverage=(
            Coverage(
                "runtime_evidence_atomic_activity",
                CoverageState.COMPLETE,
                "runtime-evidence-atomic",
            ),
        ),
        activities=(
            ActivityRecord(
                source_uid="runtime-event:stable-source",
                category=ActivityCategory.DATA_ACCESS,
                activity_name="runtime_sensor.ocsf.network",
                title="Runtime sensor OCSF activity 4001",
                occurred_at=now,
                observed_at=now,
                outcome=ActivityOutcome.SUCCESS,
                provider="runtime_sensor",
                evidence=Evidence(
                    source_type="runtime_sensor_ocsf_jsonl",
                    locator=(
                        f"runtime-evidence://receipts/{claim['receipt_id']}"
                        "/events.jsonl#line=1"
                    ),
                    observed_at=now,
                    payload={
                        "class_uid": 4001,
                        "record_sha256": record_digest,
                        "runtime_receipt": _runtime_receipt_provenance(claim),
                    },
                ),
            ),
        ),
    )
    return inventory, activity


def _runtime_finding_publish_batches(
    connection_id: str,
    run_id: str,
    *,
    claim: dict[str, object],
    record_digest: str,
    state: FindingState,
    collected_at: datetime | None = None,
) -> tuple[InventoryBatch, ActivityBatch, FindingBatch]:
    now = collected_at or claim["server_received_at"]
    assert isinstance(now, datetime)
    coverage = (
        Coverage(
            "runtime_evidence_finding_lifecycle",
            CoverageState.COMPLETE,
            "runtime-evidence-finding-lifecycle",
        ),
    )
    inventory = InventoryBatch(
        connector_id="test.runtime-evidence.finding.inventory",
        connection_id=connection_id,
        run_id=run_id,
        scope_key="runtime-evidence-finding-lifecycle",
        collected_at=now,
        coverage=coverage,
    )
    activity = ActivityBatch(
        connector_id="test.runtime-evidence.finding.activity",
        connection_id=connection_id,
        run_id=run_id,
        scope_key="runtime-evidence-finding-lifecycle",
        collected_at=now,
        coverage=coverage,
    )
    finding = FindingAssertion(
        source_uid="runtime-finding:stable-source",
        rule_uid="runtime-rule:stable-rule",
        title="OpenShell OCSF finding 2004",
        description=None,
        risk=None,
        remediation=None,
        remediation_references=(),
        severity=(
            FindingSeverity.HIGH
            if state is FindingState.OPEN
            else FindingSeverity.INFORMATIONAL
        ),
        state=state,
        evaluation_result=EvaluationResult.UNKNOWN,
        class_uid=2004,
        class_name="OCSF Finding 2004",
        observed_at=now,
        evidence=Evidence(
            source_type="openshell_ocsf_jsonl",
            locator=(
                f"runtime-evidence://receipts/{claim['receipt_id']}"
                "/events.jsonl#item=2"
            ),
            observed_at=now,
            payload={
                "class_uid": 2004,
                "record_sha256": record_digest,
                "runtime_receipt": _runtime_receipt_provenance(claim),
            },
        ),
    )
    findings = FindingBatch(
        connector_id="test.runtime-evidence.finding.findings",
        connection_id=connection_id,
        run_id=run_id,
        scope_key="runtime-evidence-finding-lifecycle",
        collected_at=now,
        coverage=coverage,
        findings=(finding,),
    )
    return inventory, activity, findings


def _runtime_inventory_publish_batches(
    connection_id: str,
    run_id: str,
    *,
    claim: dict[str, object],
    collected_at: datetime,
    prover_result: str,
    include_boundary: bool,
    include_legacy: bool,
) -> tuple[InventoryBatch, ActivityBatch]:
    coverage = (
        Coverage(
            "openshell_policy",
            CoverageState.COMPLETE,
            "openshell:stable-sandbox",
        ),
    )

    def assertion(natural_key: str, role: str) -> AssetAssertion:
        return AssetAssertion(
            asset=AssetRef(AssetKind.AI_GUARDRAIL, natural_key),
            coverage_plane="openshell_policy",
            display_name=f"OpenShell {role}",
            assertion_type=AssertionType.OBSERVED,
            confidence=1.0,
            evidence=Evidence(
                source_type="openshell_policy",
                locator=(
                    f"runtime-evidence://receipts/{claim['receipt_id']}"
                    f"/{role}.yaml"
                ),
                observed_at=collected_at,
                payload={
                    "record_sha256": _digest(f"{natural_key}:{prover_result}"),
                    "runtime_receipt": _runtime_receipt_provenance(claim),
                },
            ),
            attributes={"policy_role": role, "prover_result": prover_result},
        )

    assets = [assertion("openshell:stable:effective", "effective_policy")]
    if include_boundary:
        assets.append(assertion("openshell:stable:boundary", "boundary_policy"))
    if include_legacy:
        assets.append(assertion("openshell:stable:legacy", "declared_policy"))
    inventory = InventoryBatch(
        connector_id="test.runtime-evidence.openshell.inventory",
        connection_id=connection_id,
        run_id=run_id,
        scope_key="openshell:stable-sandbox",
        collected_at=collected_at,
        coverage=coverage,
        assets=tuple(assets),
    )
    activity = ActivityBatch(
        connector_id="test.runtime-evidence.openshell.activity",
        connection_id=connection_id,
        run_id=run_id,
        scope_key="openshell:stable-sandbox",
        collected_at=collected_at,
        coverage=coverage,
    )
    return inventory, activity


def test_runtime_evidence_publication_is_atomic_and_links_exact_duplicates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeAtomic{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    _, _, receipt_id, job_id = _reserve_and_accept(
        repository,
        identity,
        label="atomic-first",
        sequence_start=1,
        sequence_end=1,
        observed_at=observed_at,
    )
    claim = repository.claim_runtime_evidence_job(job_id, lease_seconds=60)
    assert claim is not None
    connection_id = f"runtime-evidence:{identity['sensor_id']}:epoch:1"
    digest = _digest("immutable-runtime-record")
    inventory, activity = _runtime_publish_batches(
        connection_id,
        f"runtime-evidence:{receipt_id}",
        digest,
        claim=claim,
    )
    result = {
        "normalized_activities": 1,
        "normalized_assets": 0,
        "normalized_findings": 0,
        "normalized_issues": 0,
        "normalized_detections": 0,
        "evaluation_state": "not_requested",
        "coverage_state": "complete",
    }
    wrong_inventory, wrong_activity = _runtime_publish_batches(
        connection_id,
        "runtime-evidence:00000000-0000-4000-8000-000000000000",
        digest,
        claim=claim,
    )
    with pytest.raises(RuntimeEvidenceProvenanceMismatch):
        repository.publish_runtime_evidence_job(
            job_id,
            tenant_id,
            attempt_count=int(claim["attempt_count"]),
            inventory=wrong_inventory,
            activity=wrong_activity,
            findings=None,
            result=result,
        )

    with pytest.raises(RuntimeEvidenceProvenanceMismatch):
        repository.publish_runtime_evidence_job(
            job_id,
            tenant_id,
            attempt_count=int(claim["attempt_count"]),
            inventory=replace(
                inventory,
                collected_at=inventory.collected_at + timedelta(seconds=1),
            ),
            activity=activity,
            findings=None,
            result=result,
        )

    [record] = activity.activities
    tampered_observed_at = record.evidence.observed_at + timedelta(seconds=1)
    with pytest.raises(RuntimeEvidenceProvenanceMismatch):
        repository.publish_runtime_evidence_job(
            job_id,
            tenant_id,
            attempt_count=int(claim["attempt_count"]),
            inventory=inventory,
            activity=replace(
                activity,
                activities=(
                    replace(
                        record,
                        observed_at=tampered_observed_at,
                        evidence=replace(
                            record.evidence,
                            observed_at=tampered_observed_at,
                        ),
                    ),
                ),
            ),
            findings=None,
            result=result,
        )

    tampered_receipt = dict(record.evidence.payload["runtime_receipt"])
    tampered_receipt["sensor_id"] = "77777777-7777-4777-8777-777777777777"
    tampered_record = replace(
        record,
        evidence=replace(
            record.evidence,
            payload={
                **dict(record.evidence.payload),
                "runtime_receipt": tampered_receipt,
            },
        ),
    )
    with pytest.raises(RuntimeEvidenceProvenanceMismatch):
        repository.publish_runtime_evidence_job(
            job_id,
            tenant_id,
            attempt_count=int(claim["attempt_count"]),
            inventory=inventory,
            activity=replace(activity, activities=(tampered_record,)),
            findings=None,
            result=result,
        )

    original = PostgresInventoryRepository._ingest_activity_with_connection

    def fail_after_inventory(*_args, **_kwargs):
        raise RuntimeError("injected activity persistence failure")

    monkeypatch.setattr(
        PostgresInventoryRepository,
        "_ingest_activity_with_connection",
        fail_after_inventory,
    )
    with pytest.raises(RuntimeError, match="injected activity"):
        repository.publish_runtime_evidence_job(
            job_id,
            tenant_id,
            attempt_count=int(claim["attempt_count"]),
            inventory=inventory,
            activity=activity,
            findings=None,
            result=result,
        )
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            "SELECT count(*) FROM collection_run WHERE tenant_id = %s::uuid AND run_id = %s",
            (tenant_id, inventory.run_id),
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT count(*) FROM activity_event WHERE tenant_id = %s::uuid",
            (tenant_id,),
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT state FROM runtime_evidence_normalization_job WHERE id = %s::uuid",
            (job_id,),
        ).fetchone()[0] == "running"
        assert connection.execute(
            "SELECT count(*) FROM runtime_evidence_evaluation_job "
            "WHERE normalization_job_id = %s::uuid",
            (job_id,),
        ).fetchone()[0] == 0

    monkeypatch.setattr(
        PostgresInventoryRepository,
        "_ingest_activity_with_connection",
        original,
    )
    published = repository.publish_runtime_evidence_job(
        job_id,
        tenant_id,
        attempt_count=int(claim["attempt_count"]),
        inventory=inventory,
        activity=activity,
        findings=None,
        result=result,
    )
    assert published["result"]["normalized_activities"] == 1
    assert published["result"]["evaluation_state"] == "queued"
    evaluation_job_id = published["result"]["evaluation_job_id"]
    evaluation_status = repository.runtime_evidence_evaluation_job_status(
        tenant_id, evaluation_job_id
    )
    assert evaluation_status is not None
    assert evaluation_status["state"] == "queued"
    assert str(evaluation_status["receipt_id"]) == receipt_id

    _, _, duplicate_receipt, duplicate_job = _reserve_and_accept(
        repository,
        identity,
        label="atomic-duplicate",
        sequence_start=2,
        sequence_end=2,
        observed_at=observed_at + timedelta(seconds=2),
    )
    duplicate_claim = repository.claim_runtime_evidence_job(
        duplicate_job, lease_seconds=60
    )
    assert duplicate_claim is not None
    duplicate_inventory, duplicate_activity = _runtime_publish_batches(
        connection_id,
        f"runtime-evidence:{duplicate_receipt}",
        digest,
        claim=duplicate_claim,
    )
    duplicate_result = repository.publish_runtime_evidence_job(
        duplicate_job,
        tenant_id,
        attempt_count=int(duplicate_claim["attempt_count"]),
        inventory=duplicate_inventory,
        activity=duplicate_activity,
        findings=None,
        result=result,
    )
    assert duplicate_result["result"]["normalized_activities"] == 0
    assert duplicate_result["result"]["evaluation_state"] == "queued"
    assert duplicate_result["result"]["evaluation_job_id"] != evaluation_job_id
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            """
            SELECT count(*) FROM runtime_evidence_activity_link
            WHERE tenant_id = %s::uuid AND record_sha256 = %s
            """,
            (tenant_id, digest),
        ).fetchone()[0] == 2
        assert connection.execute(
            "SELECT count(*) FROM runtime_evidence_evaluation_job "
            "WHERE tenant_id = %s::uuid",
            (tenant_id,),
        ).fetchone()[0] == 2

    _, _, conflict_receipt, conflict_job = _reserve_and_accept(
        repository,
        identity,
        label="atomic-conflict",
        sequence_start=3,
        sequence_end=3,
        observed_at=observed_at + timedelta(seconds=4),
    )
    conflict_claim = repository.claim_runtime_evidence_job(conflict_job, lease_seconds=60)
    assert conflict_claim is not None
    conflict_inventory, conflict_activity = _runtime_publish_batches(
        connection_id,
        f"runtime-evidence:{conflict_receipt}",
        _digest("divergent-runtime-record"),
        claim=conflict_claim,
    )
    with pytest.raises(RuntimeEvidenceObservationConflict):
        repository.publish_runtime_evidence_job(
            conflict_job,
            tenant_id,
            attempt_count=int(conflict_claim["attempt_count"]),
            inventory=conflict_inventory,
            activity=conflict_activity,
            findings=None,
            result=result,
        )
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            "SELECT count(*) FROM runtime_evidence_activity_link WHERE tenant_id = %s::uuid",
            (tenant_id,),
        ).fetchone()[0] == 2


def test_runtime_evidence_evaluation_is_atomic_retryable_and_tenant_scoped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeEvaluation{uuid.uuid4().hex}")
    other_tenant = repository.resolve_tenant(
        f"org_RuntimeEvaluationOther{uuid.uuid4().hex}"
    )
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    _, _, receipt_id, normalization_job_id = _reserve_and_accept(
        repository,
        identity,
        label="evaluation-atomic",
        sequence_start=1,
        sequence_end=1,
        observed_at=observed_at,
    )
    normalization_claim = repository.claim_runtime_evidence_job(
        normalization_job_id, lease_seconds=60
    )
    assert normalization_claim is not None
    connection_id = f"runtime-evidence:{identity['sensor_id']}:epoch:1"
    inventory, activity = _runtime_publish_batches(
        connection_id,
        f"runtime-evidence:{receipt_id}",
        _digest("evaluation-atomic-record"),
        claim=normalization_claim,
    )
    published = repository.publish_runtime_evidence_job(
        normalization_job_id,
        tenant_id,
        attempt_count=int(normalization_claim["attempt_count"]),
        inventory=inventory,
        activity=activity,
        findings=None,
        result={
            "normalized_activities": 1,
            "normalized_assets": 0,
            "normalized_findings": 0,
            "normalized_issues": 0,
            "normalized_detections": 0,
            "evaluation_state": "not_requested",
            "coverage_state": "complete",
        },
    )
    evaluation_job_id = published["result"]["evaluation_job_id"]
    assert repository.runtime_evidence_evaluation_job_status(
        other_tenant, evaluation_job_id
    ) is None
    first = repository.claim_runtime_evidence_evaluation_job(
        evaluation_job_id, lease_seconds=60
    )
    assert first is not None and int(first["attempt_count"]) == 1

    original_evaluate_issues = repository.evaluate_issues

    def fail_after_detections(_tenant_id: str, *, _connection=None):
        raise RuntimeError("injected issue evaluation failure")

    monkeypatch.setattr(repository, "evaluate_issues", fail_after_detections)
    with pytest.raises(RuntimeError, match="injected issue"):
        repository.publish_runtime_evidence_evaluation_job(
            evaluation_job_id,
            attempt_count=int(first["attempt_count"]),
            behavior_reasoner_configured=False,
        )
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            "SELECT count(*) FROM runtime_detection_rule_evaluation "
            "WHERE tenant_id = %s::uuid",
            (tenant_id,),
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT count(*) FROM issue_rule_evaluation WHERE tenant_id = %s::uuid",
            (tenant_id,),
        ).fetchone()[0] == 0
    assert repository.record_runtime_evidence_evaluation_failure(
        evaluation_job_id,
        attempt_count=int(first["attempt_count"]),
        error_code="worker_unavailable",
    ) is True
    with psycopg.connect(DSN) as connection:
        connection.execute(
            "UPDATE runtime_evidence_evaluation_job "
            "SET available_at = now() - interval '1 second' WHERE id = %s::uuid",
            (evaluation_job_id,),
        )
    second = repository.claim_runtime_evidence_evaluation_job(
        evaluation_job_id, lease_seconds=60
    )
    assert second is not None and int(second["attempt_count"]) == 2
    with pytest.raises(RuntimeEvidenceClaimLost, match="no longer claimable"):
        repository.publish_runtime_evidence_evaluation_job(
            evaluation_job_id,
            attempt_count=int(first["attempt_count"]),
            behavior_reasoner_configured=False,
        )

    monkeypatch.setattr(repository, "evaluate_issues", original_evaluate_issues)
    completed = repository.publish_runtime_evidence_evaluation_job(
        evaluation_job_id,
        attempt_count=int(second["attempt_count"]),
        behavior_reasoner_configured=False,
    )
    assert completed["state"] == "succeeded"
    assert completed["behavior_state"] == "unsupported"
    assert completed["behavior_job_id"] is None
    status = repository.runtime_evidence_evaluation_job_status(
        tenant_id, evaluation_job_id
    )
    assert status is not None and status["state"] == "succeeded"
    assert status["result"]["detection_rules_evaluated"] == 12
    assert status["result"]["issue_rules_evaluated"] == 3
    normalization_status = repository.runtime_evidence_job_status(
        tenant_id, normalization_job_id
    )
    assert normalization_status is not None
    assert normalization_status["result"]["evaluation_state"] == "partial"
    assert normalization_status["result"]["evaluation_job_id"] == evaluation_job_id
    assert repository.claim_runtime_evidence_evaluation_job(
        evaluation_job_id, lease_seconds=60
    ) is None
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            "SELECT count(*) FROM runtime_detection_rule_evaluation "
            "WHERE tenant_id = %s::uuid",
            (tenant_id,),
        ).fetchone()[0] == 13
        assert connection.execute(
            "SELECT state FROM runtime_detection_rule_evaluation "
            "WHERE tenant_id = %s::uuid AND rule_uid = %s",
            (tenant_id, "DENALI-RUNTIME-BEHAVIORAL-001"),
        ).fetchone()[0] == "not_supported"
        assert connection.execute(
            "SELECT count(*) FROM issue_rule_evaluation WHERE tenant_id = %s::uuid",
            (tenant_id,),
        ).fetchone()[0] == 3


def test_runtime_evidence_evaluation_rejects_mismatched_normalization_receipt() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeEvalFk{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    _, _, first_receipt, first_job = _reserve_and_accept(
        repository,
        identity,
        label="evaluation-fk-first",
        sequence_start=1,
        sequence_end=1,
        observed_at=observed_at,
    )
    _, _, second_receipt, _second_job = _reserve_and_accept(
        repository,
        identity,
        label="evaluation-fk-second",
        sequence_start=2,
        sequence_end=2,
        observed_at=observed_at + timedelta(seconds=10),
    )
    assert first_receipt != second_receipt
    with psycopg.connect(DSN) as connection, pytest.raises(psycopg.Error):
        connection.execute(
            """
            INSERT INTO runtime_evidence_evaluation_job
              (tenant_id, normalization_job_id, receipt_id)
            VALUES (%s::uuid, %s::uuid, %s::uuid)
            """,
            (tenant_id, first_job, second_receipt),
        )


def test_runtime_evidence_evaluation_reconciles_timeout_and_exhausted_lease() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeEvalLease{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    _, _, _, normalization_job_id = _reserve_and_accept(
        repository,
        identity,
        label="evaluation-lease",
        sequence_start=1,
        sequence_end=1,
        observed_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    normalization = repository.claim_runtime_evidence_job(
        normalization_job_id, lease_seconds=60
    )
    assert normalization is not None
    completed = repository.complete_runtime_evidence_job(
        normalization_job_id,
        {"normalized_activities": 0, "coverage_state": "partial"},
        attempt_count=int(normalization["attempt_count"]),
    )
    evaluation_job_id = str(completed["evaluation_job_id"])
    with psycopg.connect(DSN) as connection:
        connection.execute(
            "UPDATE runtime_evidence_evaluation_job SET max_attempts = 2 "
            "WHERE id = %s::uuid",
            (evaluation_job_id,),
        )

    first = repository.claim_runtime_evidence_evaluation_job(
        evaluation_job_id, lease_seconds=60
    )
    assert first is not None and int(first["attempt_count"]) == 1
    with psycopg.connect(DSN) as connection:
        connection.execute(
            "UPDATE runtime_evidence_evaluation_job "
            "SET lease_expires_at = now() - interval '1 second' WHERE id = %s::uuid",
            (evaluation_job_id,),
        )
    assert repository.reconcile_runtime_evidence_evaluation_jobs(limit=10) == [
        {"id": uuid.UUID(evaluation_job_id), "state": "queued"}
    ]
    status = repository.runtime_evidence_evaluation_job_status(
        tenant_id, evaluation_job_id
    )
    assert status is not None
    assert status["state"] == "queued"
    assert status["error_code"] == "worker_timeout"
    assert repository.claim_runtime_evidence_evaluation_job(
        evaluation_job_id, lease_seconds=60
    ) is None
    with psycopg.connect(DSN) as connection:
        connection.execute(
            "UPDATE runtime_evidence_evaluation_job "
            "SET available_at = now() - interval '1 second' WHERE id = %s::uuid",
            (evaluation_job_id,),
        )
    second = repository.claim_runtime_evidence_evaluation_job(
        evaluation_job_id, lease_seconds=60
    )
    assert second is not None and int(second["attempt_count"]) == 2
    with psycopg.connect(DSN) as connection:
        connection.execute(
            "UPDATE runtime_evidence_evaluation_job "
            "SET lease_expires_at = now() - interval '1 second' WHERE id = %s::uuid",
            (evaluation_job_id,),
        )
    assert repository.reconcile_runtime_evidence_evaluation_jobs(limit=10) == [
        {"id": uuid.UUID(evaluation_job_id), "state": "failed"}
    ]
    failed = repository.runtime_evidence_evaluation_job_status(
        tenant_id, evaluation_job_id
    )
    assert failed is not None
    assert failed["state"] == "failed"
    assert failed["coverage_state"] == "failed"
    assert failed["error_code"] == "lease_exhausted"
    normalization_status = repository.runtime_evidence_job_status(
        tenant_id, normalization_job_id
    )
    assert normalization_status is not None
    assert normalization_status["result"]["evaluation_state"] == "failed"


def test_behavior_jobs_preserve_each_evaluation_trigger_and_pending_successor() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeEvalBehavior{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    connection_id = f"runtime-evidence:{identity['sensor_id']}:epoch:1"

    def publish_and_evaluate(label: str, sequence: int) -> tuple[str, dict[str, object]]:
        _, _, receipt_id, normalization_job_id = _reserve_and_accept(
            repository,
            identity,
            label=label,
            sequence_start=sequence,
            sequence_end=sequence,
            observed_at=observed_at + timedelta(seconds=sequence),
        )
        normalization = repository.claim_runtime_evidence_job(
            normalization_job_id, lease_seconds=60
        )
        assert normalization is not None
        inventory, activity = _runtime_publish_batches(
            connection_id,
            f"runtime-evidence:{receipt_id}",
            _digest("behavior-record:stable"),
            claim=normalization,
        )
        published = repository.publish_runtime_evidence_job(
            normalization_job_id,
            tenant_id,
            attempt_count=int(normalization["attempt_count"]),
            inventory=inventory,
            activity=activity,
            findings=None,
            result={
                "normalized_activities": 1,
                "normalized_assets": 0,
                "normalized_findings": 0,
                "normalized_issues": 0,
                "normalized_detections": 0,
                "evaluation_state": "not_requested",
                "coverage_state": "complete",
            },
        )
        evaluation_job_id = str(published["result"]["evaluation_job_id"])
        evaluation = repository.claim_runtime_evidence_evaluation_job(
            evaluation_job_id, lease_seconds=60
        )
        assert evaluation is not None
        completed = repository.publish_runtime_evidence_evaluation_job(
            evaluation_job_id,
            attempt_count=int(evaluation["attempt_count"]),
            behavior_reasoner_configured=True,
        )
        return evaluation_job_id, completed

    first_evaluation_id, first = publish_and_evaluate("behavior-first", 1)
    assert first["behavior_state"] == "queued"
    first_behavior_job_id = str(first["behavior_job_id"])
    second_evaluation_id, second = publish_and_evaluate("behavior-second", 2)
    assert second["behavior_state"] == "pending"
    assert second["behavior_job_id"] is None
    assert repository.materialize_pending_runtime_behavior_jobs(limit=10) == []

    with psycopg.connect(DSN) as connection:
        connection.execute(
            "UPDATE runtime_behavior_job SET max_attempts = 1 WHERE id = %s::uuid",
            (first_behavior_job_id,),
        )
    behavior_claim = repository.claim_runtime_behavior_job(
        first_behavior_job_id, lease_seconds=60
    )
    assert behavior_claim is not None
    assert repository.record_runtime_behavior_job_failure(
        first_behavior_job_id,
        attempt_count=int(behavior_claim["attempt_count"]),
        error_code="worker_unavailable",
    ) is False
    first_status = repository.runtime_evidence_evaluation_job_status(
        tenant_id, first_evaluation_id
    )
    assert first_status is not None and first_status["behavior_state"] == "failed"

    materialized = repository.materialize_pending_runtime_behavior_jobs(limit=10)
    assert len(materialized) == 1
    second_status = repository.runtime_evidence_evaluation_job_status(
        tenant_id, second_evaluation_id
    )
    assert second_status is not None and second_status["behavior_state"] == "queued"
    with psycopg.connect(DSN) as connection:
        source_evaluation_id = connection.execute(
            "SELECT source_evaluation_job_id FROM runtime_behavior_job WHERE id = %s::uuid",
            (materialized[0],),
        ).fetchone()[0]
        behavioral_coverage = connection.execute(
            "SELECT state FROM runtime_detection_rule_evaluation "
            "WHERE tenant_id = %s::uuid AND rule_uid = %s",
            (tenant_id, "DENALI-RUNTIME-BEHAVIORAL-001"),
        ).fetchone()[0]
    assert str(source_evaluation_id) == second_evaluation_id
    assert behavioral_coverage == "failed"


def test_runtime_evidence_finding_identity_preserves_lifecycle_observations() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeFinding{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id)
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    connection_id = f"runtime-evidence:{identity['sensor_id']}:epoch:1"
    result = {
        "normalized_activities": 0,
        "normalized_assets": 0,
        "normalized_findings": 1,
        "normalized_issues": 0,
        "normalized_detections": 0,
        "evaluation_state": "not_requested",
        "coverage_state": "complete",
    }

    publications = []
    for sequence, state in enumerate((FindingState.OPEN, FindingState.RESOLVED), start=1):
        _, _, receipt_id, job_id = _reserve_and_accept(
            repository,
            identity,
            label=f"finding-{state.value}",
            sequence_start=sequence,
            sequence_end=sequence,
            observed_at=observed_at + timedelta(seconds=sequence * 10),
        )
        claim = repository.claim_runtime_evidence_job(job_id, lease_seconds=60)
        assert claim is not None
        publications.append((state, receipt_id, job_id, claim))

    assert publications[0][3]["server_received_at"] < publications[1][3][
        "server_received_at"
    ]
    for state, receipt_id, job_id, claim in reversed(publications):
        inventory, activity, findings = _runtime_finding_publish_batches(
            connection_id,
            f"runtime-evidence:{receipt_id}",
            claim=claim,
            record_digest=_digest(f"finding-observation-{state.value}"),
            state=state,
            collected_at=claim["server_received_at"],
        )
        published = repository.publish_runtime_evidence_job(
            job_id,
            tenant_id,
            attempt_count=int(claim["attempt_count"]),
            inventory=inventory,
            activity=activity,
            findings=findings,
            result=result,
        )
        assert published["result"]["normalized_findings"] == 1

    with psycopg.connect(DSN) as connection:
        row = connection.execute(
            """
            SELECT finding.state, finding.severity, count(observation.*)
            FROM finding
            JOIN finding_observation observation
              ON observation.tenant_id = finding.tenant_id
             AND observation.finding_id = finding.id
            WHERE finding.tenant_id = %s::uuid
              AND finding.connector_id = 'test.runtime-evidence.finding.findings'
              AND finding.source_uid = 'runtime-finding:stable-source'
            GROUP BY finding.id
            """,
            (tenant_id,),
        ).fetchone()
    assert row == ("resolved", "informational", 2)


def test_out_of_order_runtime_inventory_does_not_regress_or_withdraw_newer_state() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_RuntimeInventory{uuid.uuid4().hex}")
    identity = _enroll_sensor(repository, tenant_id, source_contract="openshell")
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    connection_id = f"runtime-evidence:{identity['sensor_id']}:epoch:1"
    publications = []
    for sequence, label in enumerate(("older", "newer"), start=1):
        _, _, receipt_id, job_id = _reserve_and_accept(
            repository,
            identity,
            label=f"inventory-{label}",
            sequence_start=sequence,
            sequence_end=sequence,
            observed_at=observed_at + timedelta(seconds=sequence * 10),
            source_contract="openshell",
        )
        claim = repository.claim_runtime_evidence_job(job_id, lease_seconds=60)
        assert claim is not None
        publications.append((label, receipt_id, job_id, claim))

    result = {
        "normalized_activities": 0,
        "normalized_assets": 0,
        "normalized_findings": 0,
        "normalized_issues": 0,
        "normalized_detections": 0,
        "evaluation_state": "not_requested",
        "coverage_state": "complete",
    }
    for label, receipt_id, job_id, claim in reversed(publications):
        inventory, activity = _runtime_inventory_publish_batches(
            connection_id,
            f"runtime-evidence:{receipt_id}",
            claim=claim,
            collected_at=claim["server_received_at"],
            prover_result=(
                "within_boundary" if label == "newer" else "inconclusive"
            ),
            include_boundary=label == "newer",
            include_legacy=label == "older",
        )
        repository.publish_runtime_evidence_job(
            job_id,
            tenant_id,
            attempt_count=int(claim["attempt_count"]),
            inventory=inventory,
            activity=activity,
            findings=None,
            result=result,
        )

    with psycopg.connect(DSN) as connection:
        rows = connection.execute(
            """
            SELECT asset.natural_key,
                   assertion.attributes->>'prover_result',
                   assertion.withdrawn_at,
                   assertion.last_observed_run_id
            FROM asset_assertion assertion
            JOIN asset
              ON asset.tenant_id = assertion.tenant_id
             AND asset.id = assertion.asset_id
            WHERE assertion.tenant_id = %s::uuid
              AND assertion.connector_id = 'test.runtime-evidence.openshell.inventory'
            ORDER BY asset.natural_key
            """,
            (tenant_id,),
        ).fetchall()
    newer_run_id = f"runtime-evidence:{publications[1][1]}"
    assert rows == [
        (
            "openshell:stable:boundary",
            "within_boundary",
            None,
            newer_run_id,
        ),
        (
            "openshell:stable:effective",
            "within_boundary",
            None,
            newer_run_id,
        ),
    ]
