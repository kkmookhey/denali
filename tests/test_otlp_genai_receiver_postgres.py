"""PostgreSQL proofs for the dark OTLP GenAI compatibility release."""

from __future__ import annotations

import hashlib
import os
import time
import uuid
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from importlib.resources import files

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row

from denali.api.runtime_evidence_worker import run_durable_runtime_evidence_cleanup_job
from denali.runtime_evidence_protocol import RuntimeEvidenceCapacityError
from denali.runtime_sensor_health import build_runtime_sensor_health
from denali.store.db import migrate
from denali.store.repository import PostgresInventoryRepository

DSN = os.environ.get("DENALI_TEST_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="DENALI_TEST_DSN is not set")


@pytest.fixture
def pre_otlp_database() -> Generator[str, None, None]:
    if not DSN:
        pytest.skip("DENALI_TEST_DSN is not set")
    database_name = "denali_otlp_upgrade_" + uuid.uuid4().hex
    with psycopg.connect(DSN, autocommit=True) as connection:
        connection.execute(
            sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database_name))
        )
    dsn = make_conninfo(DSN, dbname=database_name)
    migration_dir = files("denali.store").joinpath("migrations")
    try:
        with psycopg.connect(dsn) as connection:
            connection.execute(
                """
                CREATE TABLE schema_migration (
                    version text PRIMARY KEY,
                    applied_at timestamptz NOT NULL DEFAULT now()
                )
                """
            )
            for item in sorted(migration_dir.iterdir(), key=lambda path: path.name):
                if not item.name.endswith(".sql") or item.name >= (
                    "038_otlp_genai_receiver_compatibility.sql"
                ):
                    continue
                connection.execute(item.read_text())
                connection.execute(
                    "INSERT INTO schema_migration (version) VALUES (%s)",
                    (item.name,),
                )
        yield dsn
    finally:
        with psycopg.connect(DSN, autocommit=True) as connection:
            connection.execute(
                sql.SQL("DROP DATABASE {} WITH (FORCE)").format(
                    sql.Identifier(database_name)
                )
            )


@pytest.fixture
def pre_otlp_intake_database() -> Generator[str, None, None]:
    if not DSN:
        pytest.skip("DENALI_TEST_DSN is not set")
    database_name = "denali_otlp_intake_upgrade_" + uuid.uuid4().hex
    with psycopg.connect(DSN, autocommit=True) as connection:
        connection.execute(
            sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database_name))
        )
    dsn = make_conninfo(DSN, dbname=database_name)
    migration_dir = files("denali.store").joinpath("migrations")
    try:
        with psycopg.connect(dsn) as connection:
            connection.execute(
                """
                CREATE TABLE schema_migration (
                    version text PRIMARY KEY,
                    applied_at timestamptz NOT NULL DEFAULT now()
                )
                """
            )
            for item in sorted(migration_dir.iterdir(), key=lambda path: path.name):
                if not item.name.endswith(".sql") or item.name >= (
                    "039_otlp_genai_receiver_intake.sql"
                ):
                    continue
                connection.execute(item.read_text())
                connection.execute(
                    "INSERT INTO schema_migration (version) VALUES (%s)",
                    (item.name,),
                )
        yield dsn
    finally:
        with psycopg.connect(DSN, autocommit=True) as connection:
            connection.execute(
                sql.SQL("DROP DATABASE {} WITH (FORCE)").format(
                    sql.Identifier(database_name)
                )
            )


@pytest.fixture
def isolated_otlp_database() -> Generator[str, None, None]:
    if not DSN:
        pytest.skip("DENALI_TEST_DSN is not set")
    database_name = "denali_otlp_isolated_" + uuid.uuid4().hex
    with psycopg.connect(DSN, autocommit=True) as connection:
        connection.execute(
            sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database_name))
        )
    dsn = make_conninfo(DSN, dbname=database_name)
    try:
        migrate(dsn)
        yield dsn
    finally:
        with psycopg.connect(DSN, autocommit=True) as connection:
            connection.execute(
                sql.SQL("DROP DATABASE {} WITH (FORCE)").format(
                    sql.Identifier(database_name)
                )
            )


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _enroll(
    repository: PostgresInventoryRepository,
    tenant_id: str,
    *,
    source_contract: str,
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
        display_name=f"Eiger {source_contract} {unique[:8]}",
        environment="denali-dev",
        source_contract=source_contract,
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


def _admit_wire(
    repository: PostgresInventoryRepository,
    identity: dict[str, str],
    *,
    label: str,
    request_bytes: int = 512,
) -> dict[str, object]:
    now = datetime.now(UTC)
    return _admit_wire_at(
        repository,
        identity,
        label=label,
        request_bytes=request_bytes,
        signed_at=now,
        nonce_expires_at=now + timedelta(minutes=10),
    )


def _admit_wire_at(
    repository: PostgresInventoryRepository,
    identity: dict[str, str],
    *,
    label: str,
    signed_at: datetime,
    nonce_expires_at: datetime,
    request_bytes: int = 512,
) -> dict[str, object]:
    context = repository.runtime_sensor_auth_context(
        identity["sensor_id"], identity["key_id"]
    )
    assert context is not None
    return repository.admit_runtime_otlp_request(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        verified_public_key_fingerprint=str(context["public_key_fingerprint"]),
        verified_environment=str(context["environment"]),
        verified_sensor_epoch=int(context["epoch"]),
        nonce_digest=_digest(f"nonce:{label}"),
        signed_at=signed_at,
        nonce_expires_at=nonce_expires_at,
        request_bytes=request_bytes,
    )


def _reserve_and_accept(
    repository: PostgresInventoryRepository,
    identity: dict[str, str],
    *,
    label: str,
    sequence: int,
    bundle_label: str | None = None,
    source_contract: str = "otlp_genai",
    transport_kind: str = "server_projection",
) -> tuple[str, str, dict[str, object]]:
    intent_id = str(uuid.uuid4())
    receipt_id = str(uuid.uuid4())
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    digest = _digest(f"bundle:{bundle_label or label}")
    expires_at = datetime.now(UTC) + timedelta(minutes=10)
    attempt: dict[str, object] | None = None
    if source_contract == "otlp_genai":
        if transport_kind != "server_projection":
            repository.create_runtime_evidence_upload_intent(
                sensor_id=identity["sensor_id"],
                key_id=identity["key_id"],
                intent_id=intent_id,
                source_contract=source_contract,
                requested_schema_version="1",
                transport_kind=transport_kind,
                content_type="application/zip",
                expected_bytes=2048,
                batch_digest=digest,
                sequence_start=sequence,
                sequence_end=sequence,
                source_observed_started_at=observed_at,
                source_observed_ended_at=observed_at + timedelta(seconds=2),
                expires_at=expires_at,
            )
            raise AssertionError("invalid OTLP transport was accepted")
        assert _admit_wire(
            repository,
            identity,
            label=f"reserve:{label}:{uuid.uuid4()}",
        )["state"] == "admitted"
        attempt, admitted = repository.begin_runtime_otlp_ingress_attempt(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            attempt_id=str(uuid.uuid4()),
            signal="traces",
            request_digest=_digest(f"request:{label}"),
            request_bytes=512,
            sequence_start=sequence,
            sequence_end=sequence,
            lease_expires_at=datetime.now(UTC) + timedelta(minutes=2),
            expires_at=expires_at,
        )
        assert admitted is True
        intent, created = repository.stage_runtime_otlp_projection(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            attempt_id=str(attempt["id"]),
            generation=int(attempt["generation"]),
            intent_id=intent_id,
            expected_bytes=2048,
            batch_digest=digest,
            source_observed_started_at=observed_at,
            source_observed_ended_at=observed_at + timedelta(seconds=2),
            expires_at=expires_at,
        )
    else:
        intent, created = repository.create_runtime_evidence_upload_intent(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            intent_id=intent_id,
            source_contract=source_contract,
            requested_schema_version="1",
            transport_kind=transport_kind,
            content_type="application/zip",
            expected_bytes=2048,
            batch_digest=digest,
            sequence_start=sequence,
            sequence_end=sequence,
            source_observed_started_at=observed_at,
            source_observed_ended_at=observed_at + timedelta(seconds=2),
            expires_at=expires_at,
        )
    assert created is True
    accepted, accepted_created = repository.accept_runtime_evidence_upload(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=intent_id,
        receipt_id=receipt_id,
        job_id=str(uuid.uuid4()),
        storage_observed_bytes=2048,
        storage_observed_digest=digest,
        otlp_attempt_id=(str(attempt["id"]) if attempt is not None else None),
        otlp_generation=(int(attempt["generation"]) if attempt is not None else None),
        otlp_projection=(
            {
                "profile_schema": "denali.otlp_genai.metadata.v1",
                "signal": "traces",
                "record_count": 2,
                "resource_group_count": 1,
                "scope_group_count": 1,
                "otel_genai_record_count": 2,
                "openinference_record_count": 0,
                "redacted_attribute_count": 3,
                "redacted_families": ["model_input", "span_name"],
                "unmapped_attribute_count": 1,
                "upstream_dropped_attributes_count": 0,
                "upstream_dropped_events_count": 0,
                "upstream_dropped_links_count": 0,
            }
            if attempt is not None
            else None
        ),
    )
    assert accepted_created is True
    return intent_id, receipt_id, intent


def _stage_attempt(
    repository: PostgresInventoryRepository,
    identity: dict[str, str],
    *,
    label: str,
    sequence: int,
    lease_milliseconds: int = 120_000,
) -> tuple[dict[str, object], dict[str, object]]:
    now = datetime.now(UTC)
    expires_at = now + timedelta(minutes=10)
    assert _admit_wire(
        repository,
        identity,
        label=f"stage:{label}:{uuid.uuid4()}",
    )["state"] == "admitted"
    attempt, admitted = repository.begin_runtime_otlp_ingress_attempt(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(uuid.uuid4()),
        signal="traces",
        request_digest=_digest(f"request:{label}"),
        request_bytes=512,
        sequence_start=sequence,
        sequence_end=sequence,
        lease_expires_at=now + timedelta(milliseconds=lease_milliseconds),
        expires_at=expires_at,
    )
    assert admitted is True
    observed_at = now - timedelta(seconds=2)
    intent, staged = repository.stage_runtime_otlp_projection(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(attempt["id"]),
        generation=int(attempt["generation"]),
        intent_id=str(uuid.uuid4()),
        expected_bytes=2048,
        batch_digest=_digest(f"bundle:{label}"),
        source_observed_started_at=observed_at,
        source_observed_ended_at=observed_at + timedelta(seconds=1),
        expires_at=attempt["expires_at"],
    )
    assert staged is True
    return attempt, intent


def _projection_summary() -> dict[str, object]:
    return {
        "profile_schema": "denali.otlp_genai.metadata.v1",
        "signal": "traces",
        "record_count": 2,
        "resource_group_count": 1,
        "scope_group_count": 1,
        "otel_genai_record_count": 2,
        "openinference_record_count": 0,
        "redacted_attribute_count": 3,
        "redacted_families": ["model_input", "span_name"],
        "unmapped_attribute_count": 1,
        "upstream_dropped_attributes_count": 0,
        "upstream_dropped_events_count": 0,
        "upstream_dropped_links_count": 0,
    }


def _insert_projection(
    tenant_id: str,
    identity: dict[str, str],
    receipt_id: str,
) -> None:
    assert DSN
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            INSERT INTO runtime_evidence_otlp_projection
              (tenant_id, receipt_id, sensor_id, sensor_epoch, profile_schema,
               signal, record_count, resource_group_count, scope_group_count,
               otel_genai_record_count, openinference_record_count,
               redacted_attribute_count, redacted_families,
               unmapped_attribute_count, upstream_dropped_attributes_count,
               upstream_dropped_events_count, upstream_dropped_links_count)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, 1,
               'denali.otlp_genai.metadata.v1', 'traces', 2, 1, 1, 2, 0,
               3, ARRAY['model_input', 'span_name']::text[], 1, 0, 0, 0)
            """,
            (tenant_id, receipt_id, identity["sensor_id"]),
        )


def _seed_pre_039_accepted_chain(
    dsn: str,
    tenant_id: str,
    identity: dict[str, str],
    *,
    include_job: bool = True,
    include_projection: bool = True,
    attempt_state: str = "accepted",
    upload_state: str = "accepted",
) -> dict[str, str]:
    intent_id = str(uuid.uuid4())
    receipt_id = str(uuid.uuid4())
    attempt_id = str(uuid.uuid4())
    job_id = str(uuid.uuid4())
    digest = _digest(f"pre-039:{intent_id}")
    observed_at = datetime.now(UTC) - timedelta(seconds=2)
    expires_at = datetime.now(UTC) + timedelta(minutes=10)
    object_key = (
        f"runtime-evidence/v1/{tenant_id}/{identity['sensor_id']}/1/"
        f"{intent_id}.zip"
    )
    with psycopg.connect(dsn) as connection:
        connection.execute(
            """
            INSERT INTO runtime_evidence_upload_intent
              (id, tenant_id, sensor_id, key_id, sensor_epoch, source_contract,
               requested_schema_version, resolved_schema_version, transport_kind,
               content_type, object_key, expected_bytes, batch_digest,
               sequence_start, sequence_end, source_observed_started_at,
               source_observed_ended_at, expires_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'otlp_genai',
               '1', '1', 'server_projection', 'application/zip', %s, 512, %s,
               1, 1, %s, %s, %s)
            """,
            (
                intent_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                object_key,
                digest,
                observed_at,
                observed_at,
                expires_at,
            ),
        )
        connection.execute(
            """
            INSERT INTO runtime_evidence_receipt
              (id, tenant_id, sensor_id, key_id, upload_intent_id, sensor_epoch,
               receipt_kind, source_contract, requested_schema_version,
               resolved_schema_version, batch_digest, byte_count,
               sequence_start, sequence_end, source_observed_started_at,
               source_observed_ended_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, 1,
               'evidence', 'otlp_genai', '1', '1', %s, 512,
               1, 1, %s, %s)
            """,
            (
                receipt_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                intent_id,
                digest,
                observed_at,
                observed_at,
            ),
        )
        if upload_state == "accepted":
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
                (receipt_id, intent_id),
            )
        if attempt_state == "accepted":
            connection.execute(
                """
                INSERT INTO runtime_otlp_ingress_attempt
                  (id, tenant_id, sensor_id, key_id, sensor_epoch, signal,
                   requested_schema_version, resolved_schema_version,
                   profile_schema, request_digest, request_bytes,
                   sequence_start, sequence_end, state, upload_intent_id,
                   receipt_id, expires_at, completed_at)
                VALUES
                  (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'traces',
                   '1', '1', 'denali.otlp_genai.metadata.v1', %s, 512,
                   1, 1, 'accepted', %s::uuid, %s::uuid, %s, now())
                """,
                (
                    attempt_id,
                    tenant_id,
                    identity["sensor_id"],
                    identity["key_id"],
                    _digest(f"pre-039-attempt:{attempt_id}"),
                    intent_id,
                    receipt_id,
                    expires_at,
                ),
            )
        elif attempt_state == "staged":
            connection.execute(
                """
                INSERT INTO runtime_otlp_ingress_attempt
                  (id, tenant_id, sensor_id, key_id, sensor_epoch, signal,
                   requested_schema_version, resolved_schema_version,
                   profile_schema, request_digest, request_bytes,
                   sequence_start, sequence_end, state, upload_intent_id,
                   expires_at)
                VALUES
                  (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'traces',
                   '1', '1', 'denali.otlp_genai.metadata.v1', %s, 512,
                   1, 1, 'staged', %s::uuid, %s)
                """,
                (
                    attempt_id,
                    tenant_id,
                    identity["sensor_id"],
                    identity["key_id"],
                    _digest(f"pre-039-attempt:{attempt_id}"),
                    intent_id,
                    expires_at,
                ),
            )
        else:
            raise AssertionError("unsupported pre-039 attempt state")
        if include_job:
            connection.execute(
                """
                INSERT INTO runtime_evidence_normalization_job
                  (id, tenant_id, receipt_id)
                VALUES (%s::uuid, %s::uuid, %s::uuid)
                """,
                (job_id, tenant_id, receipt_id),
            )
        if include_projection:
            connection.execute(
                """
                INSERT INTO runtime_evidence_otlp_projection
                  (tenant_id, receipt_id, sensor_id, sensor_epoch,
                   profile_schema, signal, record_count, resource_group_count,
                   scope_group_count, otel_genai_record_count,
                   openinference_record_count, redacted_attribute_count,
                   redacted_families, unmapped_attribute_count,
                   upstream_dropped_attributes_count,
                   upstream_dropped_events_count, upstream_dropped_links_count)
                VALUES
                  (%s::uuid, %s::uuid, %s::uuid, 1,
                   'denali.otlp_genai.metadata.v1', 'traces', 1, 1, 1, 1, 0,
                   0, '{}'::text[], 0, 0, 0, 0)
                """,
                (tenant_id, receipt_id, identity["sensor_id"]),
            )
    return {
        "intent_id": intent_id,
        "receipt_id": receipt_id,
        "attempt_id": attempt_id,
        "job_id": job_id,
    }


def _insert_attempt(
    tenant_id: str,
    identity: dict[str, str],
    *,
    digest: str,
    sequence: int,
    state: str,
    upload_intent_id: str | None = None,
    receipt_id: str | None = None,
    rejection_code: str | None = None,
    terminal: bool = False,
    purge_ready: bool = False,
    epoch: int = 1,
    retention_days: int = 7,
) -> str:
    assert DSN
    attempt_id = str(uuid.uuid4())
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            INSERT INTO runtime_otlp_ingress_attempt
              (id, tenant_id, sensor_id, key_id, sensor_epoch, signal,
               requested_schema_version, resolved_schema_version, profile_schema,
               request_digest, request_bytes, sequence_start, sequence_end, state,
               rejection_code, upload_intent_id, receipt_id, created_at, expires_at,
               completed_at, purge_after, lease_expires_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, 'traces',
               '1', '1', 'denali.otlp_genai.metadata.v1', %s, 512, %s, %s, %s,
               %s, %s::uuid, %s::uuid,
               CASE WHEN %s THEN now() - interval '3 days' ELSE now() END,
               CASE WHEN %s THEN now() - interval '2 days'
                    ELSE now() + interval '5 minutes' END,
               CASE WHEN NOT %s THEN NULL
                    WHEN %s THEN now() - interval '2 days' ELSE now() END,
               CASE WHEN %s THEN now() - interval '1 day'
                    ELSE now() + (%s * interval '1 day') END,
               CASE WHEN %s THEN NULL ELSE now() + interval '5 minutes' END)
            """,
            (
                attempt_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                epoch,
                digest,
                sequence,
                sequence,
                state,
                rejection_code,
                upload_intent_id,
                receipt_id,
                purge_ready,
                purge_ready,
                terminal,
                purge_ready,
                purge_ready,
                retention_days,
                terminal,
            ),
        )
    return attempt_id


def test_otlp_projection_is_exact_append_only_and_health_is_evidence_led() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpProjection{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")

    with pytest.raises(ValueError, match="transport kind conflicts"):
        _reserve_and_accept(
            repository,
            identity,
            label="wrong-transport",
            sequence=1,
            transport_kind="client_presigned",
        )

    _, receipt_id, intent = _reserve_and_accept(
        repository,
        identity,
        label="accepted",
        sequence=1,
    )
    assert intent["transport_kind"] == "server_projection"

    snapshot = repository.runtime_sensor_health_snapshot(tenant_id)
    health = build_runtime_sensor_health(snapshot, as_of=datetime.now(UTC))
    assert len(health["items"]) == 1
    item = health["items"][0]
    assert item["source_contract"] == "otlp_genai"
    assert item["otlp"] == {
        "applicable": True,
        "projection_present": True,
        "rejection_count": 0,
        "last_rejection_at": None,
        "last_rejection_code": None,
        "profile_schema": "denali.otlp_genai.metadata.v1",
        "signal": "traces",
        "record_count": 2,
        "redacted_attribute_count": 3,
        "redacted_families": ["model_input", "span_name"],
        "unmapped_attribute_count": 1,
        "upstream_dropped_attributes_count": 0,
        "upstream_dropped_events_count": 0,
        "upstream_dropped_links_count": 0,
    }
    assert item["pipeline"]["state"] == "normalization_queued"
    assert item["coverage_state"] == "unknown"

    with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
        with psycopg.connect(DSN) as connection:
            connection.execute(
                """
                UPDATE runtime_evidence_otlp_projection SET record_count = 1
                WHERE tenant_id = %s::uuid AND receipt_id = %s::uuid
                """,
                (tenant_id, receipt_id),
            )


def test_otlp_raw_digest_is_replay_authority_not_sanitized_bundle_digest() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpIdentity{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")

    _, first_receipt, _ = _reserve_and_accept(
        repository,
        identity,
        label="raw-one",
        bundle_label="same-safe-projection",
        sequence=1,
    )
    _, second_receipt, _ = _reserve_and_accept(
        repository,
        identity,
        label="raw-two",
        bundle_label="same-safe-projection",
        sequence=2,
    )
    assert first_receipt != second_receipt
    with psycopg.connect(DSN) as connection:
        rows = connection.execute(
            """
            SELECT count(*), count(DISTINCT batch_digest)
            FROM runtime_evidence_receipt
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
              AND source_contract = 'otlp_genai'
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchone()
    assert rows == (2, 1)

    digest = _digest("one-raw-payload-cannot-change-signal")
    now = datetime.now(UTC)
    repository.begin_runtime_otlp_ingress_attempt(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(uuid.uuid4()),
        signal="traces",
        request_digest=digest,
        request_bytes=512,
        sequence_start=3,
        sequence_end=3,
        lease_expires_at=now + timedelta(minutes=2),
        expires_at=now + timedelta(minutes=10),
    )
    conflict, created = repository.begin_runtime_otlp_ingress_attempt(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(uuid.uuid4()),
        signal="logs",
        request_digest=digest,
        request_bytes=512,
        sequence_start=3,
        sequence_end=3,
        lease_expires_at=now + timedelta(minutes=2),
        expires_at=now + timedelta(minutes=10),
    )
    assert created is False
    assert conflict["state"] == "conflict"


def test_otlp_exact_replay_charges_each_fresh_nonce_but_commits_one_effect() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpReplay{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    _, receipt_id, _ = _reserve_and_accept(
        repository,
        identity,
        label="exact-replay",
        sequence=1,
    )

    now = datetime.now(UTC)
    assert _admit_wire(
        repository,
        identity,
        label="exact-replay:fresh-nonce",
    )["state"] == "admitted"
    replay, created = repository.begin_runtime_otlp_ingress_attempt(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(uuid.uuid4()),
        signal="traces",
        request_digest=_digest("request:exact-replay"),
        request_bytes=512,
        sequence_start=1,
        sequence_end=1,
        lease_expires_at=now + timedelta(minutes=2),
        expires_at=now + timedelta(minutes=10),
    )
    assert created is False
    assert replay["state"] == "accepted"
    assert str(replay["receipt_id"]) == receipt_id

    with psycopg.connect(DSN) as connection:
        counts = connection.execute(
            """
            SELECT
              (SELECT otlp_request_count
               FROM runtime_sensor_rate_window
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
               ORDER BY window_started_at DESC LIMIT 1),
              (SELECT count(*) FROM runtime_otlp_ingress_attempt
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid),
              (SELECT count(*) FROM runtime_evidence_receipt
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
                 AND source_contract = 'otlp_genai'),
              (SELECT count(*) FROM runtime_evidence_otlp_projection
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid),
              (SELECT count(*) FROM runtime_evidence_normalization_job job
               JOIN runtime_evidence_receipt receipt
                 ON receipt.tenant_id = job.tenant_id
                AND receipt.id = job.receipt_id
               WHERE receipt.tenant_id = %s::uuid
                 AND receipt.sensor_id = %s::uuid
                 AND receipt.source_contract = 'otlp_genai')
            """,
            (
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
            ),
        ).fetchone()
    assert counts == (2, 1, 1, 1, 1)


def test_otlp_stale_staged_lease_reclaims_with_fresh_object_and_fences_old_writer() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpLease{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    first_attempt, first_intent = _stage_attempt(
        repository,
        identity,
        label="stale-stage",
        sequence=1,
        lease_milliseconds=2_000,
    )

    now = datetime.now(UTC)
    live, created = repository.begin_runtime_otlp_ingress_attempt(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(uuid.uuid4()),
        signal="traces",
        request_digest=_digest("request:stale-stage"),
        request_bytes=512,
        sequence_start=1,
        sequence_end=1,
        lease_expires_at=now + timedelta(minutes=2),
        expires_at=now + timedelta(minutes=10),
    )
    assert created is False
    assert int(live["generation"]) == 1
    assert "reclaimed" not in live

    with psycopg.connect(DSN) as connection:
        connection.execute("SELECT pg_sleep(2.1)")
    now = datetime.now(UTC)
    reclaimed, created = repository.begin_runtime_otlp_ingress_attempt(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(uuid.uuid4()),
        signal="traces",
        request_digest=_digest("request:stale-stage"),
        request_bytes=512,
        sequence_start=1,
        sequence_end=1,
        lease_expires_at=now + timedelta(minutes=2),
        expires_at=now + timedelta(minutes=10),
    )
    assert created is False
    assert reclaimed["reclaimed"] is True
    assert int(reclaimed["generation"]) == 2
    assert len(reclaimed["cleanup_job_ids"]) == 1
    assert repository.claim_runtime_evidence_cleanup_job(
        str(reclaimed["cleanup_job_ids"][0]),
        lease_seconds=60,
    ) is None

    with pytest.raises(ValueError, match="unavailable"):
        repository.stage_runtime_otlp_projection(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            attempt_id=str(first_attempt["id"]),
            generation=1,
            intent_id=str(uuid.uuid4()),
            expected_bytes=2048,
            batch_digest=_digest("bundle:stale-stage"),
            source_observed_started_at=now - timedelta(seconds=2),
            source_observed_ended_at=now - timedelta(seconds=1),
            expires_at=reclaimed["expires_at"],
        )

    second_intent, staged = repository.stage_runtime_otlp_projection(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(reclaimed["id"]),
        generation=2,
        intent_id=str(uuid.uuid4()),
        expected_bytes=2048,
        batch_digest=_digest("bundle:stale-stage"),
        source_observed_started_at=now - timedelta(seconds=2),
        source_observed_ended_at=now - timedelta(seconds=1),
        expires_at=reclaimed["expires_at"],
    )
    assert staged is True
    assert second_intent["object_key"] != first_intent["object_key"]

    with pytest.raises(ValueError, match="unavailable"):
        repository.accept_runtime_evidence_upload(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            intent_id=str(first_intent["id"]),
            receipt_id=str(uuid.uuid4()),
            job_id=str(uuid.uuid4()),
            storage_observed_bytes=2048,
            storage_observed_digest=_digest("bundle:stale-stage"),
            otlp_attempt_id=str(first_attempt["id"]),
            otlp_generation=1,
            otlp_projection=_projection_summary(),
        )

    with psycopg.connect(DSN) as connection:
        retired = connection.execute(
            """
            SELECT upload.state, count(cleanup.id), bool_and(cleanup.available_at > now())
            FROM runtime_evidence_upload_intent upload
            LEFT JOIN runtime_evidence_object_cleanup_job cleanup
              ON cleanup.tenant_id = upload.tenant_id
             AND cleanup.upload_intent_id = upload.id
            WHERE upload.id = %s::uuid
            GROUP BY upload.state
            """,
            (first_intent["id"],),
        ).fetchone()
    assert retired == ("expired", 1, True)


def test_otlp_replay_waiting_on_tenant_lock_terminalizes_after_wall_clock_expiry(
    isolated_otlp_database: str,
) -> None:
    repository = PostgresInventoryRepository(isolated_otlp_database)
    tenant_id = repository.resolve_tenant(f"org_OtlpExpiryLock{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    request_digest = _digest(f"expiry-lock:{uuid.uuid4()}")
    now = datetime.now(UTC)
    original, created = repository.begin_runtime_otlp_ingress_attempt(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(uuid.uuid4()),
        signal="traces",
        request_digest=request_digest,
        request_bytes=512,
        sequence_start=1,
        sequence_end=1,
        lease_expires_at=now + timedelta(milliseconds=300),
        expires_at=now + timedelta(milliseconds=1_200),
    )
    assert created

    with psycopg.connect(isolated_otlp_database) as blocker:
        blocker.execute(
            "SELECT id FROM denali_tenant WHERE id = %s::uuid FOR UPDATE",
            (tenant_id,),
        )
        retry_now = datetime.now(UTC)
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(
                repository.begin_runtime_otlp_ingress_attempt,
                sensor_id=identity["sensor_id"],
                key_id=identity["key_id"],
                attempt_id=str(uuid.uuid4()),
                signal="traces",
                request_digest=request_digest,
                request_bytes=512,
                sequence_start=1,
                sequence_end=1,
                lease_expires_at=retry_now + timedelta(minutes=2),
                expires_at=retry_now + timedelta(minutes=10),
            )
            try:
                while datetime.now(UTC) <= original["expires_at"]:
                    time.sleep(0.01)
            finally:
                blocker.commit()
            terminal, replay_created = future.result(timeout=2)

    assert not replay_created
    assert terminal["state"] == "expired"
    assert terminal["rejection_code"] == "attempt_expired"
    assert terminal["lease_expires_at"] is None
    assert terminal["completed_at"] >= terminal["expires_at"]
    with psycopg.connect(isolated_otlp_database) as connection:
        rejection_count, upload_count, receipt_count = connection.execute(
            """
            SELECT
              (SELECT otlp_rejection_count FROM runtime_sensor
               WHERE tenant_id = %s::uuid AND id = %s::uuid),
              (SELECT count(*) FROM runtime_evidence_upload_intent
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid),
              (SELECT count(*) FROM runtime_evidence_receipt
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid)
            """,
            (
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
            ),
        ).fetchone()
    assert (rejection_count, upload_count, receipt_count) == (1, 0, 0)


def test_otlp_atomic_acceptance_rolls_back_every_effect_on_projection_failure() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpAtomic{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    attempt, intent = _stage_attempt(
        repository,
        identity,
        label="atomic",
        sequence=1,
    )
    receipt_id = str(uuid.uuid4())
    job_id = str(uuid.uuid4())
    invalid_projection = _projection_summary()
    invalid_projection["otel_genai_record_count"] = 1

    with pytest.raises(psycopg.errors.CheckViolation):
        repository.accept_runtime_evidence_upload(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            intent_id=str(intent["id"]),
            receipt_id=receipt_id,
            job_id=job_id,
            storage_observed_bytes=2048,
            storage_observed_digest=_digest("bundle:atomic"),
            otlp_attempt_id=str(attempt["id"]),
            otlp_generation=int(attempt["generation"]),
            otlp_projection=invalid_projection,
        )

    with psycopg.connect(DSN) as connection:
        state = connection.execute(
            """
            SELECT
              (SELECT state FROM runtime_otlp_ingress_attempt
               WHERE id = %s::uuid),
              (SELECT state FROM runtime_evidence_upload_intent
               WHERE id = %s::uuid),
              (SELECT count(*) FROM runtime_evidence_receipt
               WHERE id = %s::uuid),
              (SELECT count(*) FROM runtime_evidence_normalization_job
               WHERE id = %s::uuid),
              (SELECT count(*) FROM runtime_evidence_otlp_projection
               WHERE receipt_id = %s::uuid)
            """,
            (attempt["id"], intent["id"], receipt_id, job_id, receipt_id),
        ).fetchone()
    assert state == ("staged", "staging", 0, 0, 0)

    accepted, created = repository.accept_runtime_evidence_upload(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        intent_id=str(intent["id"]),
        receipt_id=receipt_id,
        job_id=job_id,
        storage_observed_bytes=2048,
        storage_observed_digest=_digest("bundle:atomic"),
        otlp_attempt_id=str(attempt["id"]),
        otlp_generation=int(attempt["generation"]),
        otlp_projection=_projection_summary(),
    )
    assert created is True
    assert str(accepted["receipt_id"]) == receipt_id


def test_otlp_capacity_and_rate_are_serialized_for_concurrent_writers() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpLimits{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")

    def admit(index: int) -> tuple[dict[str, object], bool]:
        admission = _admit_wire(
            repository,
            identity,
            label=f"capacity:{index}",
        )
        if admission["state"] != "admitted":
            return {
                "state": "rejected",
                "rejection_code": admission["state"],
            }, False
        now = datetime.now(UTC)
        return repository.begin_runtime_otlp_ingress_attempt(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            attempt_id=str(uuid.uuid4()),
            signal="traces",
            request_digest=_digest(f"capacity:{index}"),
            request_bytes=512,
            sequence_start=index,
            sequence_end=index,
            lease_expires_at=now + timedelta(minutes=2),
            expires_at=now + timedelta(minutes=10),
        )

    for index in range(1, 8):
        _, created = admit(index)
        assert created is True
    with ThreadPoolExecutor(max_workers=2) as executor:
        concurrent = list(executor.map(admit, (8, 9)))
    assert sorted((row[0]["state"], row[1]) for row in concurrent) == [
        ("projecting", True),
        ("rejected", False),
    ]
    assert any(row[0].get("rejection_code") == "capacity_exceeded" for row in concurrent)

    # The capacity-rejected request was still authenticated and charged. Check
    # the total across windows so this assertion remains valid if the database
    # clock crosses a minute boundary during the concurrent admission above.
    with psycopg.connect(DSN) as connection:
        accounting = connection.execute(
            """
            SELECT
              (SELECT count(*) FROM runtime_otlp_ingress_attempt
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
                 AND state IN ('projecting', 'staged')),
              (SELECT COALESCE(sum(otlp_request_count), 0)
               FROM runtime_sensor_rate_window
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid),
              (SELECT count(*) FROM runtime_sensor_nonce
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid)
            """,
            (
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
            ),
        ).fetchone()
    assert accounting == (8, 9, 9)

    # Establish the rate-limit precondition directly instead of issuing 111
    # writes and assuming they all finish in one wall-clock minute. Saturating
    # both the database's current and next window also makes this deterministic
    # if the following admission happens exactly at a minute boundary.
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            WITH target_windows AS (
              SELECT date_bin(
                       '1 minute', clock_timestamp(),
                       timestamptz '2000-01-01 00:00:00+00'
                     ) + window_offset * interval '1 minute' AS window_started_at
              FROM generate_series(0, 1) AS offsets(window_offset)
            )
            INSERT INTO runtime_sensor_rate_window
              (tenant_id, sensor_id, window_started_at,
               otlp_request_count, otlp_request_bytes)
            SELECT %s::uuid, %s::uuid, window_started_at, 120, 120 * 512
            FROM target_windows
            ON CONFLICT (tenant_id, sensor_id, window_started_at)
            DO UPDATE SET
              otlp_request_count = GREATEST(
                runtime_sensor_rate_window.otlp_request_count,
                EXCLUDED.otlp_request_count
              ),
              otlp_request_bytes = GREATEST(
                runtime_sensor_rate_window.otlp_request_bytes,
                EXCLUDED.otlp_request_bytes
              ),
              updated_at = clock_timestamp()
            """,
            (tenant_id, identity["sensor_id"]),
        )
        connection.commit()

    limited, created = admit(121)
    assert created is False
    assert limited["rejection_code"] == "rate_limited"

    with psycopg.connect(DSN) as connection:
        limits = connection.execute(
            """
            SELECT
              (SELECT count(*) FROM runtime_otlp_ingress_attempt
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
                 AND state IN ('projecting', 'staged')),
              (SELECT count(*) FROM runtime_sensor_rate_window
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
                 AND otlp_request_count = 120),
              (SELECT count(*) FROM runtime_sensor_nonce
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid),
              (SELECT otlp_rejection_count FROM runtime_sensor
               WHERE tenant_id = %s::uuid AND id = %s::uuid)
            """,
            (
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
            ),
        ).fetchone()
    assert limits == (8, 2, 9, 1)


def test_otlp_wire_admission_is_atomic_for_nonce_rate_and_tenant_context() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpAtomic{uuid.uuid4().hex}")
    other_tenant = repository.resolve_tenant(f"org_OtlpAtomicOther{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    other_identity = _enroll(repository, other_tenant, source_contract="otlp_genai")

    with ThreadPoolExecutor(max_workers=2) as executor:
        duplicate_nonce = list(
            executor.map(
                lambda _index: _admit_wire(
                    repository,
                    identity,
                    label="concurrent-same-nonce",
                ),
                range(2),
            )
        )
    assert sorted(result["state"] for result in duplicate_nonce) == [
        "admitted",
        "authentication_failed",
    ]

    other_context = repository.runtime_sensor_auth_context(
        other_identity["sensor_id"], other_identity["key_id"]
    )
    assert other_context is not None
    now = datetime.now(UTC)
    mismatched = repository.admit_runtime_otlp_request(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        verified_public_key_fingerprint=str(other_context["public_key_fingerprint"]),
        verified_environment=str(other_context["environment"]),
        verified_sensor_epoch=int(other_context["epoch"]),
        nonce_digest=_digest("nonce:cross-tenant-context"),
        signed_at=now,
        nonce_expires_at=now + timedelta(minutes=10),
        request_bytes=512,
    )
    assert mismatched["state"] == "authentication_failed"

    admitted = _admit_wire(
        repository,
        identity,
        label="attempt-failure-remains-charged",
    )
    assert admitted["state"] == "admitted"
    with pytest.raises(ValueError, match="signal"):
        repository.begin_runtime_otlp_ingress_attempt(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            attempt_id=str(uuid.uuid4()),
            signal="metrics",
            request_digest=_digest("attempt-failure-remains-charged"),
            request_bytes=512,
            sequence_start=1,
            sequence_end=1,
            lease_expires_at=now + timedelta(minutes=2),
            expires_at=now + timedelta(minutes=10),
        )

    with psycopg.connect(DSN) as connection:
        counts = connection.execute(
            """
            SELECT
              (SELECT count(*) FROM runtime_sensor_nonce
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid),
              (SELECT otlp_request_count FROM runtime_sensor_rate_window
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
               ORDER BY window_started_at DESC LIMIT 1),
              (SELECT count(*) FROM runtime_sensor_rate_window
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid)
            """,
            (
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
                other_tenant,
                other_identity["sensor_id"],
            ),
        ).fetchone()
    assert counts == (2, 2, 0)


def test_otlp_wire_rate_saturation_does_not_insert_nonce_or_increment_counter() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpRollback{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            INSERT INTO runtime_sensor_rate_window
              (tenant_id, sensor_id, window_started_at, otlp_request_count)
            VALUES (
              %s::uuid, %s::uuid,
              date_bin('1 minute', now(), timestamptz '2000-01-01 00:00:00+00'),
              120
            )
            """,
            (tenant_id, identity["sensor_id"]),
        )

    limited = _admit_wire(repository, identity, label="rate-saturated")
    assert limited["state"] == "rate_limited"

    with psycopg.connect(DSN) as connection:
        nonce_count, rate_count = connection.execute(
            """
            SELECT
              (SELECT count(*) FROM runtime_sensor_nonce
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid),
              (SELECT otlp_request_count FROM runtime_sensor_rate_window
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid)
            """,
            (
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
            ),
        ).fetchone()
    assert nonce_count == 0
    assert rate_count == 120


def test_otlp_rate_accounting_uses_the_authoritative_decision_window(
    isolated_otlp_database: str,
) -> None:
    repository = PostgresInventoryRepository(isolated_otlp_database)
    tenant_id = repository.resolve_tenant(f"org_OtlpDecision{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")

    with psycopg.connect(isolated_otlp_database, row_factory=dict_row) as connection:
        transaction_now = connection.execute(
            "SELECT now() AS transaction_now"
        ).fetchone()["transaction_now"]
        decision_now = transaction_now + timedelta(minutes=1)
        connection.execute(
            """
            INSERT INTO runtime_sensor_rate_window
              (tenant_id, sensor_id, window_started_at, otlp_request_count)
            VALUES (
              %s::uuid, %s::uuid,
              date_bin('1 minute', now(), timestamptz '2000-01-01 00:00:00+00'),
              120
            )
            """,
            (tenant_id, identity["sensor_id"]),
        )
        assert not repository._runtime_otlp_tenant_rate_is_saturated(
            connection,
            tenant_id,
            identity["sensor_id"],
            request_bytes=512,
            decision_now=decision_now,
        )
        assert repository._consume_runtime_otlp_rate(
            connection,
            tenant_id,
            identity["sensor_id"],
            request_bytes=512,
            decision_now=decision_now,
        )
        rows = connection.execute(
            """
            SELECT window_started_at, otlp_request_count
            FROM runtime_sensor_rate_window
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            ORDER BY window_started_at
            """,
            (tenant_id, identity["sensor_id"]),
        ).fetchall()

    assert [int(row["otlp_request_count"]) for row in rows] == [120, 1]
    assert rows[1]["window_started_at"] == decision_now.replace(second=0, microsecond=0)


def test_otlp_wire_authentication_is_rechecked_after_the_deployment_lock(
    isolated_otlp_database: str,
) -> None:
    repository = PostgresInventoryRepository(isolated_otlp_database)
    tenant_id = repository.resolve_tenant(f"org_OtlpPostLock{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    signed_at = datetime.now(UTC)
    nonce_expires_at = signed_at + timedelta(milliseconds=750)

    with psycopg.connect(isolated_otlp_database) as blocker:
        blocker.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
            ("denali-runtime-otlp-deployment-admission",),
        )
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(
                _admit_wire_at,
                repository,
                identity,
                label="expires-while-waiting",
                signed_at=signed_at,
                nonce_expires_at=nonce_expires_at,
            )
            observed_wait = False
            deadline = time.monotonic() + 2
            try:
                while time.monotonic() < deadline:
                    with psycopg.connect(isolated_otlp_database) as observer:
                        observed_wait = bool(
                            observer.execute(
                                """
                                SELECT EXISTS (
                                  SELECT 1 FROM pg_stat_activity
                                  WHERE datname = current_database()
                                    AND wait_event_type = 'Lock'
                                    AND wait_event = 'advisory'
                                )
                                """
                            ).fetchone()[0]
                        )
                    if observed_wait:
                        break
                    time.sleep(0.01)
                while datetime.now(UTC) <= nonce_expires_at:
                    time.sleep(0.01)
            finally:
                blocker.commit()
            result = future.result(timeout=2)

    assert observed_wait
    assert result["state"] == "authentication_failed"
    with psycopg.connect(isolated_otlp_database) as connection:
        nonce_count, rate_count = connection.execute(
            """
            SELECT
              (SELECT count(*) FROM runtime_sensor_nonce
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid),
              (SELECT count(*) FROM runtime_sensor_rate_window
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid)
            """,
            (
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
            ),
        ).fetchone()
    assert (nonce_count, rate_count) == (0, 0)


def test_otlp_tenant_rate_boundary_is_exact_across_sensors(
    isolated_otlp_database: str,
) -> None:
    repository = PostgresInventoryRepository(isolated_otlp_database)
    tenant_id = repository.resolve_tenant(f"org_OtlpTenantRate{uuid.uuid4().hex}")
    seed_identities = [
        _enroll(repository, tenant_id, source_contract="otlp_genai")
        for _index in range(9)
    ]
    targets = [
        _enroll(repository, tenant_id, source_contract="otlp_genai")
        for _index in range(2)
    ]
    with psycopg.connect(isolated_otlp_database) as connection:
        connection.cursor().executemany(
            """
            INSERT INTO runtime_sensor_rate_window
              (tenant_id, sensor_id, window_started_at, otlp_request_count)
            VALUES (
              %s::uuid, %s::uuid,
              date_bin(
                '1 minute', clock_timestamp(),
                timestamptz '2000-01-01 00:00:00+00'
              ),
              %s
            )
            """,
            [
                (tenant_id, identity["sensor_id"], count)
                for identity, count in zip(
                    seed_identities,
                    [120, 120, 120, 120, 120, 120, 120, 120, 39],
                    strict=True,
                )
            ],
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(
            executor.map(
                lambda item: _admit_wire(
                    repository,
                    item[1],
                    label=f"tenant-boundary:{item[0]}",
                ),
                enumerate(targets),
            )
        )
    assert sorted(outcome["state"] for outcome in outcomes) == [
        "admitted",
        "rate_limited",
    ]
    with psycopg.connect(isolated_otlp_database) as connection:
        request_count, nonce_count = connection.execute(
            """
            SELECT
              (SELECT sum(otlp_request_count) FROM runtime_sensor_rate_window
               WHERE tenant_id = %s::uuid),
              (SELECT count(*) FROM runtime_sensor_nonce
               WHERE tenant_id = %s::uuid)
            """,
            (tenant_id, tenant_id),
        ).fetchone()
    assert (request_count, nonce_count) == (1000, 1)


def test_otlp_deployment_rate_boundary_is_exact_across_tenants(
    isolated_otlp_database: str,
) -> None:
    repository = PostgresInventoryRepository(isolated_otlp_database)
    seed_tenant = repository.resolve_tenant(f"org_OtlpDeploySeed{uuid.uuid4().hex}")
    seed_identity = _enroll(repository, seed_tenant, source_contract="otlp_genai")
    target_pairs: list[tuple[str, dict[str, str]]] = []
    for label in ("first", "second"):
        tenant_id = repository.resolve_tenant(f"org_OtlpDeploy{label}{uuid.uuid4().hex}")
        target_pairs.append(
            (tenant_id, _enroll(repository, tenant_id, source_contract="otlp_genai"))
        )
    with psycopg.connect(isolated_otlp_database) as connection:
        connection.execute(
            """
            INSERT INTO runtime_sensor_rate_window
              (tenant_id, sensor_id, window_started_at, otlp_request_count)
            VALUES (
              %s::uuid, %s::uuid,
              date_bin(
                '1 minute', clock_timestamp(),
                timestamptz '2000-01-01 00:00:00+00'
              ),
              7999
            )
            """,
            (seed_tenant, seed_identity["sensor_id"]),
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(
            executor.map(
                lambda item: _admit_wire(
                    repository,
                    item[1][1],
                    label=f"deployment-boundary:{item[0]}",
                ),
                enumerate(target_pairs),
            )
        )
    assert sorted(outcome["state"] for outcome in outcomes) == [
        "admitted",
        "rate_limited",
    ]
    with psycopg.connect(isolated_otlp_database) as connection:
        request_count, nonce_count = connection.execute(
            """
            SELECT
              (SELECT sum(otlp_request_count) FROM runtime_sensor_rate_window),
              (SELECT count(*) FROM runtime_sensor_nonce)
            """
        ).fetchone()
    assert (request_count, nonce_count) == (8000, 1)


def test_saturated_tenant_and_replay_do_not_wait_for_the_deployment_lock(
    isolated_otlp_database: str,
) -> None:
    repository = PostgresInventoryRepository(isolated_otlp_database)
    tenant_a = repository.resolve_tenant(f"org_OtlpIsolatedA{uuid.uuid4().hex}")
    tenant_b = repository.resolve_tenant(f"org_OtlpIsolatedB{uuid.uuid4().hex}")
    identity_a = _enroll(repository, tenant_a, source_contract="otlp_genai")
    identity_b = _enroll(repository, tenant_b, source_contract="otlp_genai")
    assert _admit_wire(repository, identity_a, label="replay-before-rate")["state"] == (
        "admitted"
    )
    with psycopg.connect(isolated_otlp_database) as connection:
        connection.execute(
            """
            UPDATE runtime_sensor_rate_window
            SET otlp_request_count = 120
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_a, identity_a["sensor_id"]),
        )

    with psycopg.connect(isolated_otlp_database) as blocker:
        blocker.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
            ("denali-runtime-otlp-deployment-admission",),
        )
        with ThreadPoolExecutor(max_workers=2) as executor:
            replay_future = executor.submit(
                _admit_wire,
                repository,
                identity_a,
                label="replay-before-rate",
            )
            limited_future = executor.submit(
                _admit_wire,
                repository,
                identity_a,
                label="saturated-before-global-lock",
            )
            try:
                replay = replay_future.result(timeout=2)
                limited = limited_future.result(timeout=2)
            finally:
                blocker.commit()

    assert replay["state"] == "authentication_failed"
    assert limited["state"] == "rate_limited"
    assert _admit_wire(repository, identity_b, label="tenant-b-unaffected")["state"] == (
        "admitted"
    )


def test_otlp_tenant_active_attempt_boundary_is_exact_across_sensors(
    isolated_otlp_database: str,
) -> None:
    repository = PostgresInventoryRepository(isolated_otlp_database)
    tenant_id = repository.resolve_tenant(f"org_OtlpAttempts{uuid.uuid4().hex}")
    identities = [
        _enroll(repository, tenant_id, source_contract="otlp_genai")
        for _index in range(9)
    ]

    def begin(identity: dict[str, str], sequence: int) -> tuple[dict[str, object], bool]:
        now = datetime.now(UTC)
        return repository.begin_runtime_otlp_ingress_attempt(
            sensor_id=identity["sensor_id"],
            key_id=identity["key_id"],
            attempt_id=str(uuid.uuid4()),
            signal="traces",
            request_digest=_digest(f"tenant-attempt:{sequence}:{uuid.uuid4()}"),
            request_bytes=512,
            sequence_start=sequence,
            sequence_end=sequence,
            lease_expires_at=now + timedelta(minutes=2),
            expires_at=now + timedelta(minutes=10),
        )

    for sequence in range(1, 64):
        identity = identities[min((sequence - 1) // 8, 7)]
        _attempt, created = begin(identity, sequence)
        assert created

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(
            executor.map(
                lambda sequence: begin(identities[8], sequence),
                (64, 65),
            )
        )
    assert sorted((row[0]["state"], row[1]) for row in outcomes) == [
        ("projecting", True),
        ("rejected", False),
    ]
    assert any(
        row[0].get("rejection_code") == "capacity_exceeded" for row in outcomes
    )
    with psycopg.connect(isolated_otlp_database) as connection:
        active_count = connection.execute(
            """
            SELECT count(*) FROM runtime_otlp_ingress_attempt
            WHERE tenant_id = %s::uuid AND state IN ('projecting', 'staged')
            """,
            (tenant_id,),
        ).fetchone()[0]
    assert active_count == 64

    other_tenant = repository.resolve_tenant(f"org_OtlpAttemptsOther{uuid.uuid4().hex}")
    other_identity = _enroll(repository, other_tenant, source_contract="otlp_genai")
    _attempt, created = begin(other_identity, 1)
    assert created


def test_otlp_enrollment_and_active_sensor_caps_are_exact_and_tenant_local(
    isolated_otlp_database: str,
) -> None:
    repository = PostgresInventoryRepository(isolated_otlp_database)

    def create_pending(tenant_id: str, label: str) -> str:
        token_digest = _digest(f"pending:{label}:{uuid.uuid4()}")
        repository.create_runtime_sensor_enrollment(
            tenant_id,
            enrollment_id=str(uuid.uuid4()),
            token_digest=token_digest,
            display_name=f"Eiger {label}",
            environment="denali-dev",
            source_contract="otlp_genai",
            expected_cadence_seconds=60,
            created_by="user_admin",
            expires_at=datetime.now(UTC) + timedelta(minutes=15),
        )
        return token_digest

    pending_tenant = repository.resolve_tenant(
        f"org_OtlpPendingCap{uuid.uuid4().hex}"
    )
    for index in range(31):
        create_pending(pending_tenant, f"seed-{index}")

    def bounded_create(index: int) -> str:
        try:
            create_pending(pending_tenant, f"race-{index}")
            return "created"
        except RuntimeEvidenceCapacityError:
            return "capacity"

    with ThreadPoolExecutor(max_workers=2) as executor:
        pending_outcomes = list(executor.map(bounded_create, range(2)))
    assert sorted(pending_outcomes) == ["capacity", "created"]
    with psycopg.connect(isolated_otlp_database) as connection:
        assert connection.execute(
            """
            SELECT count(*) FROM runtime_sensor_enrollment
            WHERE tenant_id = %s::uuid AND source_contract = 'otlp_genai'
              AND state = 'pending' AND expires_at > now()
            """,
            (pending_tenant,),
        ).fetchone()[0] == 32

    active_tenant = repository.resolve_tenant(
        f"org_OtlpActiveCap{uuid.uuid4().hex}"
    )
    tokens = [create_pending(active_tenant, f"active-{index}") for index in range(32)]
    for index, token_digest in enumerate(tokens[:31]):
        consumed = repository.consume_runtime_sensor_enrollment(
            token_digest=token_digest,
            sensor_id=str(uuid.uuid4()),
            key_id=str(uuid.uuid4()),
            public_key=hashlib.sha256(f"key:{index}".encode()).digest(),
        )
        assert consumed is not None
    extra_token = create_pending(active_tenant, "active-extra")
    final_tokens = [tokens[31], extra_token]

    def bounded_consume(item: tuple[int, str]) -> str:
        index, token_digest = item
        try:
            result = repository.consume_runtime_sensor_enrollment(
                token_digest=token_digest,
                sensor_id=str(uuid.uuid4()),
                key_id=str(uuid.uuid4()),
                public_key=hashlib.sha256(f"final-key:{index}".encode()).digest(),
            )
            return "consumed" if result is not None else "unavailable"
        except RuntimeEvidenceCapacityError:
            return "capacity"

    with ThreadPoolExecutor(max_workers=2) as executor:
        active_outcomes = list(executor.map(bounded_consume, enumerate(final_tokens)))
    assert sorted(active_outcomes) == ["capacity", "consumed"]
    with psycopg.connect(isolated_otlp_database) as connection:
        active_count, pending_count = connection.execute(
            """
            SELECT
              (SELECT count(*) FROM runtime_sensor
               WHERE tenant_id = %s::uuid AND source_contract = 'otlp_genai'
                 AND lifecycle_state = 'active'),
              (SELECT count(*) FROM runtime_sensor_enrollment
               WHERE tenant_id = %s::uuid AND source_contract = 'otlp_genai'
                 AND state = 'pending')
            """,
            (active_tenant, active_tenant),
        ).fetchone()
    assert (active_count, pending_count) == (32, 1)

    other_tenant = repository.resolve_tenant(f"org_OtlpCapOther{uuid.uuid4().hex}")
    other_token = create_pending(other_tenant, "unaffected")
    assert repository.consume_runtime_sensor_enrollment(
        token_digest=other_token,
        sensor_id=str(uuid.uuid4()),
        key_id=str(uuid.uuid4()),
        public_key=hashlib.sha256(b"other-tenant-key").digest(),
    ) is not None


def test_otlp_nonce_and_rate_window_cleanup_is_bounded_and_retains_live_rows() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpPurge{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    assert _admit_wire(repository, identity, label="expired-for-purge")["state"] == "admitted"
    assert _admit_wire(repository, identity, label="live-for-purge")["state"] == "admitted"
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_sensor_nonce
            SET signed_at = now() - interval '20 minutes',
                expires_at = now() - interval '10 minutes'
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
              AND nonce_digest = %s
            """,
            (
                tenant_id,
                identity["sensor_id"],
                _digest("nonce:expired-for-purge"),
            ),
        )
        connection.execute(
            """
            UPDATE runtime_sensor_rate_window
            SET window_started_at = window_started_at - interval '25 hours'
            WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid
            """,
            (tenant_id, identity["sensor_id"]),
        )

    assert repository.purge_runtime_sensor_nonces(limit=1) == 1
    assert repository.purge_runtime_sensor_nonces(limit=1) == 0
    assert repository.purge_runtime_sensor_rate_windows(
        retention_hours=24,
        limit=1,
    ) == 1
    with psycopg.connect(DSN) as connection:
        live_nonce_count, rate_count = connection.execute(
            """
            SELECT
              (SELECT count(*) FROM runtime_sensor_nonce
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid),
              (SELECT count(*) FROM runtime_sensor_rate_window
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid)
            """,
            (
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
            ),
        ).fetchone()
    assert live_nonce_count == 1
    assert rate_count == 0


def test_otlp_exhausted_stale_attempt_becomes_durable_expiry() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpExhausted{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    attempt_id = str(uuid.uuid4())
    request_digest = _digest("exhausted-attempt")
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            INSERT INTO runtime_otlp_ingress_attempt
              (id, tenant_id, sensor_id, key_id, sensor_epoch, signal,
               requested_schema_version, resolved_schema_version, profile_schema,
               request_digest, request_bytes, sequence_start, sequence_end,
               generation, attempt_count, max_attempts, lease_expires_at,
               last_retry_at, expires_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'traces',
               '1', '1', 'denali.otlp_genai.metadata.v1', %s, 512, 1, 1,
               5, 5, 5, now() - interval '1 second',
               now() - interval '2 seconds', now() + interval '5 minutes')
            """,
            (
                attempt_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                request_digest,
            ),
        )

    now = datetime.now(UTC)
    expired, created = repository.begin_runtime_otlp_ingress_attempt(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(uuid.uuid4()),
        signal="traces",
        request_digest=request_digest,
        request_bytes=512,
        sequence_start=1,
        sequence_end=1,
        lease_expires_at=now + timedelta(minutes=2),
        expires_at=now + timedelta(minutes=10),
    )
    assert created is False
    assert expired["state"] == "expired"
    assert expired["rejection_code"] == "attempt_expired"
    assert expired["lease_expires_at"] is None
    assert expired["completed_at"] is not None

    replay, created = repository.begin_runtime_otlp_ingress_attempt(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(uuid.uuid4()),
        signal="traces",
        request_digest=request_digest,
        request_bytes=512,
        sequence_start=1,
        sequence_end=1,
        lease_expires_at=now + timedelta(minutes=2),
        expires_at=now + timedelta(minutes=10),
    )
    assert created is False
    assert replay["state"] == "expired"


def test_otlp_rotation_disable_and_teardown_expire_active_projection_objects() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpLifecycle{uuid.uuid4().hex}")

    lifecycle_results: list[
        tuple[dict[str, object], dict[str, object], dict[str, object]]
    ] = []
    for operation in ("rotate", "disable", "teardown"):
        identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
        attempt, intent = _stage_attempt(
            repository,
            identity,
            label=f"lifecycle:{operation}",
            sequence=1,
        )
        if operation == "rotate":
            result = repository.rotate_runtime_sensor_key(
                tenant_id=tenant_id,
                sensor_id=identity["sensor_id"],
                rotation_id=str(uuid.uuid4()),
                new_key_id=str(uuid.uuid4()),
                public_key=hashlib.sha256(b"rotated-key").digest(),
            )
        elif operation == "disable":
            result = repository.disable_runtime_sensor(tenant_id, identity["sensor_id"])
        else:
            result = repository.teardown_runtime_sensor(tenant_id, identity["sensor_id"])
        assert result is not None
        assert len(result["cleanup_job_ids"]) == 1
        lifecycle_results.append((attempt, intent, result))

    with psycopg.connect(DSN) as connection:
        for attempt, intent, _ in lifecycle_results:
            state = connection.execute(
                """
                SELECT attempt.state, attempt.rejection_code, upload.state,
                       count(cleanup.id), bool_and(cleanup.available_at > now())
                FROM runtime_otlp_ingress_attempt attempt
                JOIN runtime_evidence_upload_intent upload
                  ON upload.tenant_id = attempt.tenant_id
                 AND upload.id = attempt.upload_intent_id
                LEFT JOIN runtime_evidence_object_cleanup_job cleanup
                  ON cleanup.tenant_id = upload.tenant_id
                 AND cleanup.upload_intent_id = upload.id
                WHERE attempt.id = %s::uuid AND upload.id = %s::uuid
                GROUP BY attempt.state, attempt.rejection_code, upload.state
                """,
                (attempt["id"], intent["id"]),
            ).fetchone()
            assert state == ("expired", "attempt_expired", "expired", 1, True)


def test_disable_wins_over_locked_acceptance_and_reconciles_skipped_attempt(
    isolated_otlp_database: str,
) -> None:
    repository = PostgresInventoryRepository(isolated_otlp_database)
    tenant_id = repository.resolve_tenant(f"org_OtlpDisableRace{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=2)
    assert _admit_wire(repository, identity, label="disable-race")["state"] == "admitted"
    attempt, created = repository.begin_runtime_otlp_ingress_attempt(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(uuid.uuid4()),
        signal="traces",
        request_digest=_digest(f"disable-race:{uuid.uuid4()}"),
        request_bytes=512,
        sequence_start=1,
        sequence_end=1,
        lease_expires_at=now + timedelta(seconds=1),
        expires_at=expires_at,
    )
    assert created
    intent, staged = repository.stage_runtime_otlp_projection(
        sensor_id=identity["sensor_id"],
        key_id=identity["key_id"],
        attempt_id=str(attempt["id"]),
        generation=int(attempt["generation"]),
        intent_id=str(uuid.uuid4()),
        expected_bytes=2048,
        batch_digest=_digest("bundle:disable-race"),
        source_observed_started_at=now - timedelta(seconds=2),
        source_observed_ended_at=now - timedelta(seconds=1),
        expires_at=expires_at,
    )
    assert staged

    with psycopg.connect(isolated_otlp_database) as blocker:
        blocker.execute(
            """
            SELECT id FROM runtime_otlp_ingress_attempt
            WHERE id = %s::uuid FOR UPDATE
            """,
            (attempt["id"],),
        )
        with ThreadPoolExecutor(max_workers=2) as executor:
            disable_future = executor.submit(
                repository.disable_runtime_sensor,
                tenant_id,
                identity["sensor_id"],
            )
            disabled = disable_future.result(timeout=2)
            assert disabled is not None
            assert disabled["state"] == "disabled"

            def accept() -> str:
                try:
                    repository.accept_runtime_evidence_upload(
                        sensor_id=identity["sensor_id"],
                        key_id=identity["key_id"],
                        intent_id=str(intent["id"]),
                        receipt_id=str(uuid.uuid4()),
                        job_id=str(uuid.uuid4()),
                        storage_observed_bytes=2048,
                        storage_observed_digest=_digest("bundle:disable-race"),
                        otlp_attempt_id=str(attempt["id"]),
                        otlp_generation=int(attempt["generation"]),
                        otlp_projection=_projection_summary(),
                    )
                except ValueError:
                    return "unavailable"
                return "accepted"

            accept_future = executor.submit(accept)
            time.sleep(0.05)
            blocker.commit()
            assert accept_future.result(timeout=2) == "unavailable"

    while datetime.now(UTC) <= expires_at:
        time.sleep(0.01)
    repository.expire_runtime_evidence_uploads(limit=10)
    with psycopg.connect(isolated_otlp_database) as connection:
        states = connection.execute(
            """
            SELECT
              (SELECT lifecycle_state FROM runtime_sensor
               WHERE tenant_id = %s::uuid AND id = %s::uuid),
              (SELECT state FROM runtime_otlp_ingress_attempt
               WHERE id = %s::uuid),
              (SELECT state FROM runtime_evidence_upload_intent
               WHERE id = %s::uuid),
              (SELECT count(*) FROM runtime_evidence_receipt
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid),
              (SELECT count(*) FROM runtime_evidence_normalization_job job
               JOIN runtime_evidence_receipt receipt
                 ON receipt.tenant_id = job.tenant_id
                AND receipt.id = job.receipt_id
               WHERE receipt.tenant_id = %s::uuid
                 AND receipt.sensor_id = %s::uuid),
              (SELECT count(*) FROM runtime_evidence_otlp_projection
               WHERE tenant_id = %s::uuid AND sensor_id = %s::uuid)
            """,
            (
                tenant_id,
                identity["sensor_id"],
                attempt["id"],
                intent["id"],
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
                tenant_id,
                identity["sensor_id"],
            ),
        ).fetchone()
    assert states == ("disabled", "expired", "expired", 0, 0, 0)


def test_otlp_provenance_replay_and_redaction_constraints_fail_closed() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpConstraints{uuid.uuid4().hex}")
    other_tenant = repository.resolve_tenant(f"org_OtlpOther{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    other_identity = _enroll(repository, other_tenant, source_contract="otlp_genai")
    first_intent, first_receipt, _ = _reserve_and_accept(
        repository, identity, label="first", sequence=1
    )
    _, second_receipt, _ = _reserve_and_accept(
        repository, identity, label="second", sequence=2
    )

    with pytest.raises((psycopg.errors.RaiseException, psycopg.errors.UniqueViolation)):
        _insert_attempt(
            tenant_id,
            identity,
            digest=_digest("mismatched-receipt"),
            sequence=3,
            state="accepted",
            upload_intent_id=first_intent,
            receipt_id=second_receipt,
            terminal=True,
        )

    with pytest.raises(
        psycopg.errors.RaiseException,
        match="does not match its runtime evidence receipt",
    ):
        _insert_projection(other_tenant, other_identity, first_receipt)

    with pytest.raises(psycopg.errors.CheckViolation):
        with psycopg.connect(DSN) as connection:
            connection.execute(
                """
                INSERT INTO runtime_evidence_otlp_projection
                  (tenant_id, receipt_id, sensor_id, sensor_epoch, profile_schema,
                   signal, record_count, resource_group_count, scope_group_count,
                   otel_genai_record_count, openinference_record_count,
                   redacted_attribute_count, redacted_families,
                   unmapped_attribute_count, upstream_dropped_attributes_count,
                   upstream_dropped_events_count, upstream_dropped_links_count)
                VALUES
                  (%s::uuid, %s::uuid, %s::uuid, 1,
                   'denali.otlp_genai.metadata.v1', 'traces', 1, 1, 1, 1, 0,
                   1, ARRAY['model_input', 'model_input']::text[], 0, 0, 0, 0)
                """,
                (tenant_id, first_receipt, identity["sensor_id"]),
            )

    with pytest.raises(psycopg.errors.CheckViolation):
        _insert_attempt(
            tenant_id,
            identity,
            digest=_digest("half-terminal-rejection"),
            sequence=4,
            state="rejected",
            rejection_code="profile_rejected",
            terminal=False,
        )

    with pytest.raises(psycopg.errors.CheckViolation):
        _insert_attempt(
            tenant_id,
            identity,
            digest=_digest("terminal-rejection-without-code"),
            sequence=41,
            state="rejected",
            rejection_code=None,
            terminal=True,
        )

    with pytest.raises(psycopg.errors.CheckViolation):
        _insert_attempt(
            tenant_id,
            identity,
            digest=_digest("accepted-without-provenance"),
            sequence=42,
            state="accepted",
            terminal=True,
        )

    with pytest.raises(psycopg.errors.ForeignKeyViolation):
        _insert_attempt(
            tenant_id,
            identity,
            digest=_digest("wrong-epoch"),
            sequence=5,
            state="projecting",
            epoch=2,
        )

    legacy_identity = _enroll(
        repository,
        tenant_id,
        source_contract="runtime_sensor",
    )
    with pytest.raises(
        psycopg.errors.RaiseException,
        match="does not match its sensor source",
    ):
        _insert_attempt(
            tenant_id,
            legacy_identity,
            digest=_digest("legacy-source"),
            sequence=6,
            state="projecting",
        )

    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            INSERT INTO runtime_sensor_checkpoint
              (tenant_id, sensor_id, sensor_epoch)
            VALUES (%s::uuid, %s::uuid, 2)
            """,
            (tenant_id, identity["sensor_id"]),
        )
    wrong_epoch_states = (
        ("projecting", None, False),
        ("rejected", "profile_rejected", True),
        ("expired", "attempt_expired", True),
    )
    for offset, (state, rejection_code, terminal) in enumerate(
        wrong_epoch_states,
        start=7,
    ):
        with pytest.raises(
            psycopg.errors.RaiseException,
            match="does not match its sensor epoch",
        ):
            _insert_attempt(
                tenant_id,
                identity,
                digest=_digest(f"wrong-current-epoch:{state}"),
                sequence=offset,
                state=state,
                rejection_code=rejection_code,
                terminal=terminal,
                epoch=2,
            )

    with pytest.raises(psycopg.errors.CheckViolation):
        _insert_attempt(
            tenant_id,
            identity,
            digest=_digest("retention-too-long"),
            sequence=10,
            state="projecting",
            retention_days=8,
        )

    replay_digest = _digest("replayed-request")
    terminal_id = _insert_attempt(
        tenant_id,
        identity,
        digest=replay_digest,
        sequence=11,
        state="rejected",
        rejection_code="profile_rejected",
        terminal=True,
    )
    with pytest.raises(psycopg.errors.RaiseException, match="terminal.*immutable"):
        with psycopg.connect(DSN) as connection:
            connection.execute(
                """
                UPDATE runtime_otlp_ingress_attempt
                SET purge_after = purge_after + interval '1 day'
                WHERE id = %s::uuid
                """,
                (terminal_id,),
            )
    with pytest.raises(psycopg.errors.UniqueViolation):
        _insert_attempt(
            tenant_id,
            identity,
            digest=replay_digest,
            sequence=12,
            state="rejected",
            rejection_code="profile_rejected",
            terminal=True,
        )


def test_terminal_otlp_attempt_purge_is_bounded_and_keeps_active_attempts() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpPurge{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    terminal_ids = [
        _insert_attempt(
            tenant_id,
            identity,
            digest=_digest(f"purge:{index}"),
            sequence=index,
            state="rejected",
            rejection_code="profile_rejected",
            terminal=True,
            purge_ready=True,
        )
        for index in (1, 2)
    ]
    active_id = _insert_attempt(
        tenant_id,
        identity,
        digest=_digest("purge:active"),
        sequence=3,
        state="projecting",
    )
    assert repository.purge_runtime_otlp_ingress_attempts(limit=1) == 1
    assert repository.purge_runtime_otlp_ingress_attempts(limit=1) == 1
    assert repository.purge_runtime_otlp_ingress_attempts(limit=1) == 0
    with pytest.raises(ValueError, match="purge limit"):
        repository.purge_runtime_otlp_ingress_attempts(limit=0)
    with psycopg.connect(DSN) as connection:
        remaining = connection.execute(
            """
            SELECT id FROM runtime_otlp_ingress_attempt
            WHERE id = ANY(%s::uuid[])
            """,
            ([*terminal_ids, active_id],),
        ).fetchall()
    assert {str(row[0]) for row in remaining} == {active_id}


def test_overdue_otlp_attempts_terminalize_and_purge_without_extending_retention() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpOverdue{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    projecting_id = str(uuid.uuid4())
    staged_id = str(uuid.uuid4())
    intent_id = str(uuid.uuid4())
    object_key = (
        f"runtime-evidence/v1/{tenant_id}/{identity['sensor_id']}/1/"
        f"{intent_id}.zip"
    )
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            INSERT INTO runtime_evidence_upload_intent
              (id, tenant_id, sensor_id, key_id, sensor_epoch, state,
               source_contract, requested_schema_version, resolved_schema_version,
               transport_kind, content_type, object_key, expected_bytes,
               batch_digest, sequence_start, sequence_end,
               source_observed_started_at, source_observed_ended_at,
               created_at, expires_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'staging',
               'otlp_genai', '1', '1', 'server_projection', 'application/zip',
               %s, 512, %s, 2, 2, now() - interval '8 days',
               now() - interval '8 days', now() - interval '8 days',
               now() - interval '7 days')
            """,
            (
                intent_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                object_key,
                _digest("overdue-upload"),
            ),
        )
        for attempt_id, sequence, state, upload_id in (
            (projecting_id, 1, "projecting", None),
            (staged_id, 2, "staged", intent_id),
        ):
            connection.execute(
                """
                INSERT INTO runtime_otlp_ingress_attempt
                  (id, tenant_id, sensor_id, key_id, sensor_epoch, signal,
                   requested_schema_version, resolved_schema_version,
                   profile_schema, request_digest, request_bytes,
                   sequence_start, sequence_end, state, upload_intent_id,
                   created_at, expires_at, purge_after, lease_expires_at)
                VALUES
                  (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'traces',
                   '1', '1', 'denali.otlp_genai.metadata.v1', %s, 512,
                   %s, %s, %s, %s::uuid, now() - interval '8 days',
                   now() - interval '7 days', now() - interval '1 day',
                   now() - interval '7 days')
                """,
                (
                    attempt_id,
                    tenant_id,
                    identity["sensor_id"],
                    identity["key_id"],
                    _digest(f"overdue:{sequence}"),
                    sequence,
                    sequence,
                    state,
                    upload_id,
                ),
            )

    cleanup_ids = repository.expire_runtime_evidence_uploads(limit=10)
    assert len(cleanup_ids) == 1
    with psycopg.connect(DSN) as connection:
        rows = connection.execute(
            """
            SELECT id, state, rejection_code, completed_at, purge_after
            FROM runtime_otlp_ingress_attempt
            WHERE id = ANY(%s::uuid[])
            ORDER BY id
            """,
            ([projecting_id, staged_id],),
        ).fetchall()
        upload_state, cleanup_count = connection.execute(
            """
            SELECT upload.state, count(cleanup.id)
            FROM runtime_evidence_upload_intent upload
            LEFT JOIN runtime_evidence_object_cleanup_job cleanup
              ON cleanup.tenant_id = upload.tenant_id
             AND cleanup.upload_intent_id = upload.id
            WHERE upload.id = %s::uuid
            GROUP BY upload.state
            """,
            (intent_id,),
        ).fetchone()
    assert len(rows) == 2
    assert all(row[1] == "expired" and row[2] == "attempt_expired" for row in rows)
    assert all(row[3] is not None and row[4] < row[3] for row in rows)
    assert (upload_state, cleanup_count) == ("expired", 1)
    assert repository.purge_runtime_otlp_ingress_attempts(limit=1) == 1
    assert repository.purge_runtime_otlp_ingress_attempts(limit=1) == 1
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            "SELECT count(*) FROM runtime_evidence_upload_intent WHERE id = %s::uuid",
            (intent_id,),
        ).fetchone()[0] == 1
        assert connection.execute(
            """
            SELECT count(*) FROM runtime_evidence_object_cleanup_job
            WHERE upload_intent_id = %s::uuid
            """,
            (intent_id,),
        ).fetchone()[0] == 1


def test_otlp_upload_identity_is_immutable_and_locator_clears_only_after_cleanup() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpUploadGuard{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    _attempt, staged = _stage_attempt(
        repository,
        identity,
        label="upload-identity",
        sequence=5,
    )
    mutations = (
        ("id", "gen_random_uuid()"),
        ("tenant_id", "gen_random_uuid()"),
        ("sensor_id", "gen_random_uuid()"),
        ("key_id", "gen_random_uuid()"),
        ("sensor_epoch", "sensor_epoch + 1"),
        ("source_contract", "'runtime_sensor'"),
        ("requested_schema_version", "'changed'"),
        ("resolved_schema_version", "'changed'"),
        ("transport_kind", "'client_presigned'"),
        ("content_type", "'application/gzip'"),
        ("expected_bytes", "expected_bytes + 1"),
        ("batch_digest", f"'{_digest('changed-upload-digest')}'"),
        ("sequence_start", "sequence_start - 1"),
        ("sequence_end", "sequence_end + 1"),
        (
            "source_observed_started_at",
            "source_observed_started_at - interval '1 second'",
        ),
        (
            "source_observed_ended_at",
            "source_observed_ended_at + interval '1 second'",
        ),
        ("created_at", "created_at - interval '1 second'"),
        ("expires_at", "expires_at + interval '1 second'"),
    )
    for column, expression in mutations:
        with pytest.raises(
            psycopg.errors.RaiseException,
            match="OTLP projection upload identity is immutable",
        ):
            with psycopg.connect(DSN) as connection:
                connection.execute(
                    sql.SQL(
                        "UPDATE runtime_evidence_upload_intent "
                        "SET {} = {} WHERE id = %s::uuid"
                    ).format(
                        sql.Identifier(column),
                        sql.SQL(expression),
                    ),
                    (staged["id"],),
                )

    with pytest.raises(
        psycopg.errors.RaiseException,
        match="object locator cleanup is not complete",
    ):
        with psycopg.connect(DSN) as connection:
            connection.execute(
                """
                UPDATE runtime_evidence_upload_intent SET object_key = NULL
                WHERE id = %s::uuid
                """,
                (staged["id"],),
            )

    accepted_intent_id, _receipt_id, _intent = _reserve_and_accept(
        repository,
        identity,
        label="cleanup-authorizes-locator-clear",
        sequence=6,
    )
    with psycopg.connect(DSN) as connection:
        cleanup_id = str(
            connection.execute(
                """
                INSERT INTO runtime_evidence_object_cleanup_job
                  (tenant_id, upload_intent_id, cleanup_reason)
                VALUES (%s::uuid, %s::uuid, 'normalized')
                RETURNING id
                """,
                (tenant_id, accepted_intent_id),
            ).fetchone()[0]
        )
    claim = repository.claim_runtime_evidence_cleanup_job(cleanup_id, lease_seconds=60)
    assert claim is not None
    assert repository.complete_runtime_evidence_cleanup_job(
        cleanup_id,
        generation=int(claim["generation"]),
        attempt_count=int(claim["attempt_count"]),
    ) == "succeeded"
    assert repository.complete_runtime_evidence_cleanup_job(
        cleanup_id,
        generation=int(claim["generation"]),
        attempt_count=int(claim["attempt_count"]),
    ) is None
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            "SELECT object_key FROM runtime_evidence_upload_intent WHERE id = %s::uuid",
            (accepted_intent_id,),
        ).fetchone()[0] is None


def test_otlp_accepted_state_is_bidirectional_and_upload_terminals_do_not_regress() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpAcceptedPair{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")

    upload_attempt, upload = _stage_attempt(
        repository,
        identity,
        label="upload-without-accepted-attempt",
        sequence=10,
    )
    upload_receipt_id = str(uuid.uuid4())
    with pytest.raises(
        psycopg.errors.RaiseException,
        match="accepted OTLP upload does not match an accepted ingress attempt",
    ):
        with psycopg.connect(DSN) as connection:
            connection.execute(
                """
                INSERT INTO runtime_evidence_receipt
                  (id, tenant_id, sensor_id, key_id, upload_intent_id,
                   sensor_epoch, receipt_kind, source_contract,
                   requested_schema_version, resolved_schema_version,
                   batch_digest, byte_count, sequence_start, sequence_end,
                   source_observed_started_at, source_observed_ended_at)
                SELECT %s::uuid, tenant_id, sensor_id, key_id, id,
                       sensor_epoch, 'evidence', source_contract,
                       requested_schema_version, resolved_schema_version,
                       batch_digest, expected_bytes, sequence_start, sequence_end,
                       source_observed_started_at, source_observed_ended_at
                FROM runtime_evidence_upload_intent WHERE id = %s::uuid
                """,
                (upload_receipt_id, upload["id"]),
            )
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
                (upload_receipt_id, upload["id"]),
            )

    attempt, attempt_upload = _stage_attempt(
        repository,
        identity,
        label="accepted-attempt-with-staging-upload",
        sequence=11,
    )
    attempt_receipt_id = str(uuid.uuid4())
    with pytest.raises(
        psycopg.errors.RaiseException,
        match="accepted OTLP ingress attempt does not match its receipt",
    ):
        with psycopg.connect(DSN) as connection:
            connection.execute(
                """
                INSERT INTO runtime_evidence_receipt
                  (id, tenant_id, sensor_id, key_id, upload_intent_id,
                   sensor_epoch, receipt_kind, source_contract,
                   requested_schema_version, resolved_schema_version,
                   batch_digest, byte_count, sequence_start, sequence_end,
                   source_observed_started_at, source_observed_ended_at)
                SELECT %s::uuid, tenant_id, sensor_id, key_id, id,
                       sensor_epoch, 'evidence', source_contract,
                       requested_schema_version, resolved_schema_version,
                       batch_digest, expected_bytes, sequence_start, sequence_end,
                       source_observed_started_at, source_observed_ended_at
                FROM runtime_evidence_upload_intent WHERE id = %s::uuid
                """,
                (attempt_receipt_id, attempt_upload["id"]),
            )
            connection.execute(
                """
                UPDATE runtime_otlp_ingress_attempt
                SET state = 'accepted', receipt_id = %s::uuid,
                    lease_expires_at = NULL, completed_at = now()
                WHERE id = %s::uuid
                """,
                (attempt_receipt_id, attempt["id"]),
            )

    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            UPDATE runtime_evidence_upload_intent
            SET state = 'rejected', rejected_at = now(),
                rejection_code = 'test_rejection'
            WHERE id = %s::uuid
            """,
            (upload["id"],),
        )
    with pytest.raises(
        psycopg.errors.RaiseException,
        match="OTLP projection upload state transition is invalid",
    ):
        with psycopg.connect(DSN) as connection:
            connection.execute(
                """
                UPDATE runtime_evidence_upload_intent
                SET state = 'expired' WHERE id = %s::uuid
                """,
                (upload["id"],),
            )

    accepted_intent_id, _receipt_id, _intent = _reserve_and_accept(
        repository,
        identity,
        label="accepted-upload-terminal",
        sequence=12,
    )
    with pytest.raises(
        psycopg.errors.RaiseException,
        match="OTLP projection upload state transition is invalid",
    ):
        with psycopg.connect(DSN) as connection:
            connection.execute(
                """
                UPDATE runtime_evidence_upload_intent
                SET state = 'rejected' WHERE id = %s::uuid
                """,
                (accepted_intent_id,),
            )

    assert upload_attempt["state"] == "projecting"


@pytest.mark.parametrize("mismatch", ["sequence", "expiry"])
def test_otlp_attempt_rejects_inexact_upload_sequence_or_expiry(mismatch: str) -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpBinding{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    intent_id = str(uuid.uuid4())
    attempt_id = str(uuid.uuid4())
    now = datetime.now(UTC)
    attempt_expires_at = now + timedelta(minutes=10)
    upload_expires_at = (
        attempt_expires_at + timedelta(minutes=1)
        if mismatch == "expiry"
        else attempt_expires_at
    )
    upload_sequence = 8 if mismatch == "sequence" else 7
    object_key = (
        f"runtime-evidence/v1/{tenant_id}/{identity['sensor_id']}/1/"
        f"{intent_id}.zip"
    )
    with pytest.raises(
        psycopg.errors.RaiseException,
        match="does not match its projected upload",
    ):
        with psycopg.connect(DSN) as connection:
            connection.execute(
                """
                INSERT INTO runtime_evidence_upload_intent
                  (id, tenant_id, sensor_id, key_id, sensor_epoch,
                   source_contract, requested_schema_version,
                   resolved_schema_version, transport_kind, content_type,
                   object_key, expected_bytes, batch_digest,
                   sequence_start, sequence_end,
                   source_observed_started_at, source_observed_ended_at,
                   expires_at)
                VALUES
                  (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1,
                   'otlp_genai', '1', '1', 'server_projection',
                   'application/zip', %s, 512, %s, %s, %s, %s, %s, %s)
                """,
                (
                    intent_id,
                    tenant_id,
                    identity["sensor_id"],
                    identity["key_id"],
                    object_key,
                    _digest(f"binding:{mismatch}"),
                    upload_sequence,
                    upload_sequence,
                    now,
                    now,
                    upload_expires_at,
                ),
            )
            connection.execute(
                """
                INSERT INTO runtime_otlp_ingress_attempt
                  (id, tenant_id, sensor_id, key_id, sensor_epoch, signal,
                   requested_schema_version, resolved_schema_version,
                   profile_schema, request_digest, request_bytes,
                   sequence_start, sequence_end, state, upload_intent_id,
                   lease_expires_at, expires_at)
                VALUES
                  (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'traces',
                   '1', '1', 'denali.otlp_genai.metadata.v1', %s, 512,
                   7, 7, 'staged', %s::uuid, %s, %s)
                """,
                (
                    attempt_id,
                    tenant_id,
                    identity["sensor_id"],
                    identity["key_id"],
                    _digest(f"binding-attempt:{mismatch}"),
                    intent_id,
                    now + timedelta(minutes=2),
                    attempt_expires_at,
                ),
            )


def test_otlp_cleanup_started_before_writer_expiry_requeues_before_final_clear() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpLateWriter{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    intent_id = str(uuid.uuid4())
    object_key = (
        f"runtime-evidence/v1/{tenant_id}/{identity['sensor_id']}/1/"
        f"{intent_id}.zip"
    )
    expires_at = datetime.now(UTC) + timedelta(milliseconds=750)
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            INSERT INTO runtime_evidence_upload_intent
              (id, tenant_id, sensor_id, key_id, sensor_epoch, state,
               source_contract, requested_schema_version, resolved_schema_version,
               transport_kind, content_type, object_key, expected_bytes,
               batch_digest, sequence_start, sequence_end,
               source_observed_started_at, source_observed_ended_at,
               created_at, expires_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'expired',
               'otlp_genai', '1', '1', 'server_projection', 'application/zip',
               %s, 512, %s, 1, 1, now() - interval '1 minute',
               now() - interval '1 minute', now() - interval '2 minutes', %s)
            """,
            (
                intent_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                object_key,
                _digest("late-writer-upload"),
                expires_at,
            ),
        )
        cleanup_id = str(
            connection.execute(
                """
                INSERT INTO runtime_evidence_object_cleanup_job
                  (tenant_id, upload_intent_id, cleanup_reason)
                VALUES
                  (%s::uuid, %s::uuid, 'expired')
                RETURNING id
                """,
                (tenant_id, intent_id),
            ).fetchone()[0]
        )

    class RecreatedObjectStore:
        exists = True
        delete_calls: list[str] = []

        def delete_object(self, key: str) -> None:
            assert key == object_key
            assert self.exists
            self.exists = False
            self.delete_calls.append(key)

    store = RecreatedObjectStore()
    run_durable_runtime_evidence_cleanup_job(repository, store, cleanup_id)
    with psycopg.connect(DSN) as connection:
        generation, state, retained_key = connection.execute(
            """
            SELECT cleanup.generation, cleanup.state, upload.object_key
            FROM runtime_evidence_object_cleanup_job cleanup
            JOIN runtime_evidence_upload_intent upload
              ON upload.tenant_id = cleanup.tenant_id
             AND upload.id = cleanup.upload_intent_id
            WHERE cleanup.id = %s::uuid
            """,
            (cleanup_id,),
        ).fetchone()
    assert (generation, state, retained_key) == (2, "queued", object_key)
    assert store.delete_calls == [object_key]
    assert not store.exists

    # A writer that was authorized before expiry may arrive after the first
    # delete. The post-horizon generation must therefore delete and verify it
    # again before the durable locator can be cleared.
    store.exists = True
    while datetime.now(UTC) <= expires_at:
        time.sleep(0.01)
    run_durable_runtime_evidence_cleanup_job(repository, store, cleanup_id)
    assert store.delete_calls == [object_key, object_key]
    assert not store.exists
    with psycopg.connect(DSN) as connection:
        state, cleared_key = connection.execute(
            """
            SELECT cleanup.state, upload.object_key
            FROM runtime_evidence_object_cleanup_job cleanup
            JOIN runtime_evidence_upload_intent upload
              ON upload.tenant_id = cleanup.tenant_id
             AND upload.id = cleanup.upload_intent_id
            WHERE cleanup.id = %s::uuid
            """,
            (cleanup_id,),
        ).fetchone()
    assert (state, cleared_key) == ("succeeded", None)


def test_accepted_attempt_purge_does_not_block_later_locator_cleanup() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpPurgeCleanup{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    intent_id = str(uuid.uuid4())
    receipt_id = str(uuid.uuid4())
    attempt_id = str(uuid.uuid4())
    digest = _digest(f"purge-cleanup:{uuid.uuid4()}")
    object_key = (
        f"runtime-evidence/v1/{tenant_id}/{identity['sensor_id']}/1/"
        f"{intent_id}.zip"
    )
    with psycopg.connect(DSN) as connection:
        connection.execute(
            """
            INSERT INTO runtime_evidence_upload_intent
              (id, tenant_id, sensor_id, key_id, sensor_epoch, source_contract,
               requested_schema_version, resolved_schema_version, transport_kind,
               content_type, object_key, expected_bytes, batch_digest,
               sequence_start, sequence_end, source_observed_started_at,
               source_observed_ended_at, created_at, expires_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'otlp_genai',
               '1', '1', 'server_projection', 'application/zip', %s, 512, %s,
               1, 1, now() - interval '8 days', now() - interval '8 days',
               now() - interval '8 days', now() - interval '7 days')
            """,
            (
                intent_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                object_key,
                digest,
            ),
        )
        connection.execute(
            """
            INSERT INTO runtime_evidence_receipt
              (id, tenant_id, sensor_id, key_id, upload_intent_id, sensor_epoch,
               receipt_kind, source_contract, requested_schema_version,
               resolved_schema_version, batch_digest, byte_count,
               sequence_start, sequence_end, source_observed_started_at,
               source_observed_ended_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, 1,
               'evidence', 'otlp_genai', '1', '1', %s, 512,
               1, 1, now() - interval '8 days', now() - interval '8 days')
            """,
            (
                receipt_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                intent_id,
                digest,
            ),
        )
        connection.execute(
            """
            INSERT INTO runtime_evidence_normalization_job
              (id, tenant_id, receipt_id)
            VALUES (%s::uuid, %s::uuid, %s::uuid)
            """,
            (str(uuid.uuid4()), tenant_id, receipt_id),
        )
        connection.execute(
            """
            INSERT INTO runtime_evidence_otlp_projection
              (tenant_id, receipt_id, sensor_id, sensor_epoch,
               profile_schema, signal, record_count, resource_group_count,
               scope_group_count, otel_genai_record_count,
               openinference_record_count, redacted_attribute_count,
               redacted_families, unmapped_attribute_count,
               upstream_dropped_attributes_count,
               upstream_dropped_events_count, upstream_dropped_links_count)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, 1,
               'denali.otlp_genai.metadata.v1', 'traces', 1, 1, 1, 1, 0,
               0, '{}'::text[], 0, 0, 0, 0)
            """,
            (tenant_id, receipt_id, identity["sensor_id"]),
        )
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
            (receipt_id, intent_id),
        )
        connection.execute(
            """
            INSERT INTO runtime_otlp_ingress_attempt
              (id, tenant_id, sensor_id, key_id, sensor_epoch, signal,
               requested_schema_version, resolved_schema_version,
               profile_schema, request_digest, request_bytes,
               sequence_start, sequence_end, state, upload_intent_id,
               receipt_id, created_at, expires_at, completed_at, purge_after)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'traces',
               '1', '1', 'denali.otlp_genai.metadata.v1', %s, 512,
               1, 1, 'accepted', %s::uuid, %s::uuid,
               now() - interval '8 days', now() - interval '7 days',
               now() - interval '2 days', now() - interval '1 day')
            """,
            (
                attempt_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                _digest(f"purge-cleanup-attempt:{attempt_id}"),
                intent_id,
                receipt_id,
            ),
        )

    assert repository.purge_runtime_otlp_ingress_attempts(limit=1) == 1
    with psycopg.connect(DSN) as connection:
        cleanup_id = str(
            connection.execute(
                """
                INSERT INTO runtime_evidence_object_cleanup_job
                  (tenant_id, upload_intent_id, cleanup_reason)
                VALUES (%s::uuid, %s::uuid, 'normalized')
                RETURNING id
                """,
                (tenant_id, intent_id),
            ).fetchone()[0]
        )

    class ObjectStore:
        deleted: list[str] = []

        def delete_object(self, key: str) -> None:
            self.deleted.append(key)

    store = ObjectStore()
    run_durable_runtime_evidence_cleanup_job(repository, store, cleanup_id)
    assert store.deleted == [object_key]
    with psycopg.connect(DSN) as connection:
        attempt_count, cleanup_state, locator = connection.execute(
            """
            SELECT
              (SELECT count(*) FROM runtime_otlp_ingress_attempt
               WHERE id = %s::uuid),
              (SELECT state FROM runtime_evidence_object_cleanup_job
               WHERE id = %s::uuid),
              (SELECT object_key FROM runtime_evidence_upload_intent
               WHERE id = %s::uuid)
            """,
            (attempt_id, cleanup_id, intent_id),
        ).fetchone()
    assert (attempt_count, cleanup_state, locator) == (0, "succeeded", None)


def test_existing_sources_default_to_client_presigned_transport() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_OtlpCompatibility{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="runtime_sensor")
    _, _, intent = _reserve_and_accept(
        repository,
        identity,
        label="legacy-default",
        sequence=1,
        source_contract="runtime_sensor",
        transport_kind="client_presigned",
    )
    assert intent["transport_kind"] == "client_presigned"


def test_migration_039_upgrades_and_purges_overdue_release_a_attempts(
    pre_otlp_intake_database: str,
) -> None:
    repository = PostgresInventoryRepository(pre_otlp_intake_database)
    tenant_id = repository.resolve_tenant(f"org_Otlp039Upgrade{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    projecting_id = str(uuid.uuid4())
    staged_id = str(uuid.uuid4())
    intent_id = str(uuid.uuid4())
    object_key = (
        f"runtime-evidence/v1/{tenant_id}/{identity['sensor_id']}/1/"
        f"{intent_id}.zip"
    )
    with psycopg.connect(pre_otlp_intake_database) as connection:
        connection.execute(
            """
            INSERT INTO runtime_evidence_upload_intent
              (id, tenant_id, sensor_id, key_id, sensor_epoch, source_contract,
               requested_schema_version, resolved_schema_version, transport_kind,
               content_type, object_key, expected_bytes, batch_digest,
               sequence_start, sequence_end, source_observed_started_at,
               source_observed_ended_at, created_at, expires_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'otlp_genai',
               '1', '1', 'server_projection', 'application/zip', %s, 512, %s,
               2, 2, now() - interval '8 days', now() - interval '8 days',
               now() - interval '8 days', now() - interval '7 days')
            """,
            (
                intent_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                object_key,
                _digest("release-a-overdue-upload"),
            ),
        )
        for attempt_id, sequence, state, upload_id in (
            (projecting_id, 1, "projecting", None),
            (staged_id, 2, "staged", intent_id),
        ):
            connection.execute(
                """
                INSERT INTO runtime_otlp_ingress_attempt
                  (id, tenant_id, sensor_id, key_id, sensor_epoch, signal,
                   requested_schema_version, resolved_schema_version,
                   profile_schema, request_digest, request_bytes,
                   sequence_start, sequence_end, state, upload_intent_id,
                   created_at, expires_at, purge_after)
                VALUES
                  (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'traces',
                   '1', '1', 'denali.otlp_genai.metadata.v1', %s, 512,
                   %s, %s, %s, %s::uuid, now() - interval '8 days',
                   now() - interval '7 days', now() - interval '1 day')
                """,
                (
                    attempt_id,
                    tenant_id,
                    identity["sensor_id"],
                    identity["key_id"],
                    _digest(f"release-a-overdue:{sequence}"),
                    sequence,
                    sequence,
                    state,
                    upload_id,
                ),
            )

    migrate(pre_otlp_intake_database)
    cleanup_ids = repository.expire_runtime_evidence_uploads(limit=10)
    assert len(cleanup_ids) == 1
    assert repository.purge_runtime_otlp_ingress_attempts(limit=10) == 2
    with psycopg.connect(pre_otlp_intake_database) as connection:
        version_count, attempt_count, upload_state, cleanup_count = connection.execute(
            """
            SELECT
              (SELECT count(*) FROM schema_migration
               WHERE version = '039_otlp_genai_receiver_intake.sql'),
              (SELECT count(*) FROM runtime_otlp_ingress_attempt
               WHERE id = ANY(%s::uuid[])),
              (SELECT state FROM runtime_evidence_upload_intent
               WHERE id = %s::uuid),
              (SELECT count(*) FROM runtime_evidence_object_cleanup_job
               WHERE upload_intent_id = %s::uuid)
            """,
            ([projecting_id, staged_id], intent_id, intent_id),
        ).fetchone()
    assert (version_count, attempt_count, upload_state, cleanup_count) == (
        1,
        0,
        "expired",
        1,
    )


def test_migration_039_aborts_transactionally_on_inconsistent_release_a_binding(
    pre_otlp_intake_database: str,
) -> None:
    repository = PostgresInventoryRepository(pre_otlp_intake_database)
    tenant_id = repository.resolve_tenant(f"org_Otlp039Abort{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    intent_id = str(uuid.uuid4())
    attempt_id = str(uuid.uuid4())
    object_key = (
        f"runtime-evidence/v1/{tenant_id}/{identity['sensor_id']}/1/"
        f"{intent_id}.zip"
    )
    with psycopg.connect(pre_otlp_intake_database) as connection:
        connection.execute(
            """
            INSERT INTO runtime_evidence_upload_intent
              (id, tenant_id, sensor_id, key_id, sensor_epoch, source_contract,
               requested_schema_version, resolved_schema_version, transport_kind,
               content_type, object_key, expected_bytes, batch_digest,
               sequence_start, sequence_end, source_observed_started_at,
               source_observed_ended_at, expires_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'otlp_genai',
               '1', '1', 'server_projection', 'application/zip', %s, 512, %s,
               2, 2, now(), now(), now() + interval '10 minutes')
            """,
            (
                intent_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                object_key,
                _digest("release-a-mismatched-upload"),
            ),
        )
        connection.execute(
            """
            INSERT INTO runtime_otlp_ingress_attempt
              (id, tenant_id, sensor_id, key_id, sensor_epoch, signal,
               requested_schema_version, resolved_schema_version,
               profile_schema, request_digest, request_bytes,
               sequence_start, sequence_end, state, upload_intent_id, expires_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'traces',
               '1', '1', 'denali.otlp_genai.metadata.v1', %s, 512,
               1, 1, 'staged', %s::uuid, now() + interval '10 minutes')
            """,
            (
                attempt_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                _digest("release-a-mismatched-attempt"),
                intent_id,
            ),
        )

    with pytest.raises(
        psycopg.errors.RaiseException,
        match="existing OTLP attempt/upload provenance is inconsistent",
    ):
        migrate(pre_otlp_intake_database)
    with psycopg.connect(pre_otlp_intake_database) as connection:
        migration_count, generation_column_count = connection.execute(
            """
            SELECT
              (SELECT count(*) FROM schema_migration
               WHERE version = '039_otlp_genai_receiver_intake.sql'),
              (SELECT count(*) FROM information_schema.columns
               WHERE table_name = 'runtime_otlp_ingress_attempt'
                 AND column_name = 'generation')
            """
        ).fetchone()
        assert (migration_count, generation_column_count) == (0, 0)
        connection.execute(
            "DELETE FROM runtime_otlp_ingress_attempt WHERE id = %s::uuid",
            (attempt_id,),
        )
        connection.execute(
            "DELETE FROM runtime_evidence_upload_intent WHERE id = %s::uuid",
            (intent_id,),
        )
    migrate(pre_otlp_intake_database)
    with psycopg.connect(pre_otlp_intake_database) as connection:
        assert connection.execute(
            """
            SELECT count(*) FROM schema_migration
            WHERE version = '039_otlp_genai_receiver_intake.sql'
            """
        ).fetchone()[0] == 1


@pytest.mark.parametrize("missing", ["job", "projection"])
def test_migration_039_aborts_atomically_on_incomplete_accepted_chain(
    pre_otlp_intake_database: str,
    missing: str,
) -> None:
    repository = PostgresInventoryRepository(pre_otlp_intake_database)
    tenant_id = repository.resolve_tenant(f"org_Otlp039Incomplete{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    seeded = _seed_pre_039_accepted_chain(
        pre_otlp_intake_database,
        tenant_id,
        identity,
        include_job=missing != "job",
        include_projection=missing != "projection",
    )

    with pytest.raises(
        psycopg.errors.RaiseException,
        match="existing accepted OTLP attempt provenance is incomplete",
    ):
        migrate(pre_otlp_intake_database)

    with psycopg.connect(pre_otlp_intake_database) as connection:
        migration_count, generation_column_count, prior_trigger_count = connection.execute(
            """
            SELECT
              (SELECT count(*) FROM schema_migration
               WHERE version = '039_otlp_genai_receiver_intake.sql'),
              (SELECT count(*) FROM information_schema.columns
               WHERE table_name = 'runtime_otlp_ingress_attempt'
                 AND column_name = 'generation'),
              (SELECT count(*) FROM pg_trigger
               WHERE tgrelid = 'runtime_otlp_ingress_attempt'::regclass
                 AND tgname = 'runtime_otlp_ingress_attempt_update_guard'
                 AND NOT tgisinternal)
            """
        ).fetchone()
        assert (migration_count, generation_column_count, prior_trigger_count) == (0, 0, 1)
        if missing == "job":
            connection.execute(
                """
                INSERT INTO runtime_evidence_normalization_job
                  (id, tenant_id, receipt_id)
                VALUES (%s::uuid, %s::uuid, %s::uuid)
                """,
                (seeded["job_id"], tenant_id, seeded["receipt_id"]),
            )
        else:
            connection.execute(
                """
                INSERT INTO runtime_evidence_otlp_projection
                  (tenant_id, receipt_id, sensor_id, sensor_epoch,
                   profile_schema, signal, record_count, resource_group_count,
                   scope_group_count, otel_genai_record_count,
                   openinference_record_count, redacted_attribute_count,
                   redacted_families, unmapped_attribute_count,
                   upstream_dropped_attributes_count,
                   upstream_dropped_events_count, upstream_dropped_links_count)
                VALUES
                  (%s::uuid, %s::uuid, %s::uuid, 1,
                   'denali.otlp_genai.metadata.v1', 'traces', 1, 1, 1, 1, 0,
                   0, '{}'::text[], 0, 0, 0, 0)
                """,
                (tenant_id, seeded["receipt_id"], identity["sensor_id"]),
            )

    migrate(pre_otlp_intake_database)
    with psycopg.connect(pre_otlp_intake_database) as connection:
        assert connection.execute(
            """
            SELECT count(*) FROM schema_migration
            WHERE version = '039_otlp_genai_receiver_intake.sql'
            """
        ).fetchone()[0] == 1


@pytest.mark.parametrize("incomplete_side", ["upload", "attempt"])
def test_migration_039_rejects_either_half_of_accepted_state(
    pre_otlp_intake_database: str,
    incomplete_side: str,
) -> None:
    repository = PostgresInventoryRepository(pre_otlp_intake_database)
    tenant_id = repository.resolve_tenant(f"org_Otlp039Half{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="otlp_genai")
    seeded = _seed_pre_039_accepted_chain(
        pre_otlp_intake_database,
        tenant_id,
        identity,
        upload_state="staging" if incomplete_side == "upload" else "accepted",
        attempt_state="accepted" if incomplete_side == "upload" else "staged",
    )
    expected = (
        "existing accepted OTLP attempt provenance is incomplete"
        if incomplete_side == "upload"
        else "existing accepted OTLP upload provenance is incomplete"
    )
    with pytest.raises(psycopg.errors.RaiseException, match=expected):
        migrate(pre_otlp_intake_database)

    with psycopg.connect(pre_otlp_intake_database) as connection:
        assert connection.execute(
            """
            SELECT count(*) FROM schema_migration
            WHERE version = '039_otlp_genai_receiver_intake.sql'
            """
        ).fetchone()[0] == 0
        if incomplete_side == "upload":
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
                (seeded["receipt_id"], seeded["intent_id"]),
            )
        else:
            connection.execute(
                """
                UPDATE runtime_otlp_ingress_attempt
                SET state = 'accepted', receipt_id = %s::uuid, completed_at = now()
                WHERE id = %s::uuid
                """,
                (seeded["receipt_id"], seeded["attempt_id"]),
            )

    migrate(pre_otlp_intake_database)


def test_migration_upgrades_a_populated_pre_otlp_database(
    pre_otlp_database: str,
) -> None:
    repository = PostgresInventoryRepository(pre_otlp_database)
    tenant_id = repository.resolve_tenant(f"org_OtlpUpgrade{uuid.uuid4().hex}")
    identity = _enroll(repository, tenant_id, source_contract="runtime_sensor")
    intent_id = str(uuid.uuid4())
    digest = _digest("pre-038-upload")
    object_key = (
        f"runtime-evidence/v1/{tenant_id}/{identity['sensor_id']}/1/"
        f"{intent_id}.zip"
    )
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    with psycopg.connect(pre_otlp_database) as connection:
        connection.execute(
            """
            INSERT INTO runtime_evidence_upload_intent
              (id, tenant_id, sensor_id, key_id, sensor_epoch, source_contract,
               requested_schema_version, resolved_schema_version, content_type,
               object_key, expected_bytes, batch_digest, sequence_start, sequence_end,
               source_observed_started_at, source_observed_ended_at, expires_at)
            VALUES
              (%s::uuid, %s::uuid, %s::uuid, %s::uuid, 1, 'runtime_sensor',
               '1', '1', 'application/zip', %s, 1024, %s, 1, 1, %s, %s,
               now() + interval '10 minutes')
            """,
            (
                intent_id,
                tenant_id,
                identity["sensor_id"],
                identity["key_id"],
                object_key,
                digest,
                observed_at,
                observed_at,
            ),
        )

    migrate(pre_otlp_database)
    with psycopg.connect(pre_otlp_database) as connection:
        upgraded = connection.execute(
            """
            SELECT transport_kind FROM runtime_evidence_upload_intent
            WHERE id = %s::uuid
            """,
            (intent_id,),
        ).fetchone()
        versions = connection.execute(
            """
            SELECT count(*) FROM schema_migration
            WHERE version IN (
              '038_otlp_genai_receiver_compatibility.sql',
              '039_otlp_genai_receiver_intake.sql'
            )
            """
        ).fetchone()[0]
    assert upgraded == ("client_presigned",)
    assert versions == 2
    snapshot = repository.runtime_sensor_health_snapshot(tenant_id)
    assert snapshot["sensors"][0]["otlp_rejection_count"] == 0
    assert snapshot["sensors"][0]["otlp_projection_receipt_id"] is None
