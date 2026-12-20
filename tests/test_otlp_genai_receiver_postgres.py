"""PostgreSQL proofs for the dark OTLP GenAI compatibility release."""

from __future__ import annotations

import hashlib
import os
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from importlib.resources import files

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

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


def _reserve_and_accept(
    repository: PostgresInventoryRepository,
    identity: dict[str, str],
    *,
    label: str,
    sequence: int,
    source_contract: str = "otlp_genai",
    transport_kind: str = "server_projection",
) -> tuple[str, str, dict[str, object]]:
    intent_id = str(uuid.uuid4())
    receipt_id = str(uuid.uuid4())
    observed_at = datetime.now(UTC) - timedelta(minutes=1)
    digest = _digest(f"bundle:{label}")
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
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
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
    )
    assert accepted_created is True
    return intent_id, receipt_id, intent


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
               completed_at, purge_after)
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
                    ELSE now() + (%s * interval '1 day') END)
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

    intent_id, receipt_id, intent = _reserve_and_accept(
        repository,
        identity,
        label="accepted",
        sequence=1,
    )
    assert intent["transport_kind"] == "server_projection"
    _insert_projection(tenant_id, identity, receipt_id)
    _insert_attempt(
        tenant_id,
        identity,
        digest=_digest("accepted-request"),
        sequence=1,
        state="accepted",
        upload_intent_id=intent_id,
        receipt_id=receipt_id,
        terminal=True,
    )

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

    with pytest.raises(psycopg.errors.RaiseException, match="does not match its receipt"):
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
            WHERE version = '038_otlp_genai_receiver_compatibility.sql'
            """
        ).fetchone()[0]
    assert upgraded == ("client_presigned",)
    assert versions == 1
    snapshot = repository.runtime_sensor_health_snapshot(tenant_id)
    assert snapshot["sensors"][0]["otlp_rejection_count"] == 0
    assert snapshot["sensors"][0]["otlp_projection_receipt_id"] is None
