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
        object_key=f"denali/runtime-evidence/{identity['sensor_id']}/{intent_id}.zip",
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
    accepted, accepted_created = repository.accept_runtime_evidence_upload(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=intent_id,
        receipt_id=receipt_id,
        job_id=job_id,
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
        object_key="denali/runtime-evidence/unused.zip",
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

    with psycopg.connect(DSN) as connection:
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            connection.execute(
                "UPDATE runtime_evidence_receipt SET sequence_end = 9 WHERE id = %s::uuid",
                (divergent_receipt,),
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
    reclaimed = repository.claim_runtime_evidence_job(job_id, lease_seconds=60)
    assert reclaimed is not None and reclaimed["attempt_count"] == 2
    with pytest.raises(RuntimeError, match="no longer claimable"):
        repository.complete_runtime_evidence_job(
            job_id, {"normalized": 1}, attempt_count=int(first["attempt_count"])
        )
    assert (
        repository.record_runtime_evidence_job_failure(
            job_id,
            attempt_count=int(first["attempt_count"]),
            error_code="stale_worker",
            error_summary="stale worker may not change the active attempt",
            max_attempts=2,
        )
        is None
    )
    assert (
        repository.record_runtime_evidence_job_failure(
            job_id,
            attempt_count=int(reclaimed["attempt_count"]),
            error_code="normalization_failed",
            error_summary="bounded terminal failure",
            max_attempts=2,
        )
        is False
    )
    failed = repository.runtime_evidence_job_status(tenant_id, job_id)
    assert failed is not None and failed["state"] == "failed"
    assert repository.runtime_evidence_job_status(other_tenant, job_id) is None
    with psycopg.connect(DSN) as connection:
        object_key = connection.execute(
            "SELECT object_key FROM runtime_evidence_upload_intent WHERE id = %s::uuid",
            (intent_id,),
        ).fetchone()[0]
    assert object_key == ""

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
            SELECT intent.object_key, checkpoint.last_normalized_at
            FROM runtime_evidence_upload_intent intent
            JOIN runtime_sensor_checkpoint checkpoint
              ON checkpoint.tenant_id = intent.tenant_id
             AND checkpoint.sensor_id = intent.sensor_id
             AND checkpoint.sensor_epoch = intent.sensor_epoch
            WHERE intent.id = %s::uuid
            """,
            (completed_intent,),
        ).fetchone()
    assert row[0] == ""
    assert row[1] is not None
