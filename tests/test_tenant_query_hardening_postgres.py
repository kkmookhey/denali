"""Defensive reads remain tenant-safe even with malformed legacy links.

The fixture installs migrations 001-040 into a private schema. It models rows
that were possible before migration 041 without disabling constraints or
weakening the current application schema.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from importlib.resources import files
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row

from denali.domain import (
    AssertionType,
    AssetAssertion,
    AssetKind,
    AssetRef,
    Coverage,
    CoverageState,
    Evidence,
    InventoryBatch,
)
from denali.store.repository import PostgresInventoryRepository

DSN = os.environ.get("DENALI_TEST_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="DENALI_TEST_DSN is not set")
MIGRATION = "041_tenant_evidence_relationships.sql"


@pytest.fixture
def legacy_repository():
    assert DSN
    schema = f"tenant_query_legacy_{uuid4().hex}"
    with psycopg.connect(DSN) as database:
        database.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public")
        database.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    legacy_dsn = make_conninfo(DSN, options=f"-c search_path={schema},public")
    try:
        with psycopg.connect(legacy_dsn) as database:
            migrations = files("denali.store").joinpath("migrations")
            for migration in sorted(migrations.iterdir(), key=lambda item: item.name):
                if migration.name.endswith(".sql") and migration.name < MIGRATION:
                    database.execute(migration.read_text())
        yield legacy_dsn, PostgresInventoryRepository(legacy_dsn)
    finally:
        with psycopg.connect(DSN) as database:
            database.execute(
                sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema))
            )


def _asset(repository, tenant: str, key: str) -> str:
    observed_at = datetime.now(UTC)
    repository.ingest(
        tenant,
        InventoryBatch(
            connector_id="fixture",
            connection_id="tenant-query-fixture",
            run_id=uuid4().hex,
            scope_key=key,
            collected_at=observed_at,
            coverage=(Coverage("agents", CoverageState.COMPLETE, key),),
            assets=(
                AssetAssertion(
                    asset=AssetRef(AssetKind.AI_AGENT, key),
                    coverage_plane="agents",
                    display_name=key,
                    assertion_type=AssertionType.OBSERVED,
                    confidence=1.0,
                    evidence=Evidence("fixture", f"fixture://{key}", observed_at),
                ),
            ),
        ),
    )
    return str(repository.list_assets(tenant, search=key)[0]["id"])


def _relationship(database, tenant: str, source: str, target: str) -> str:
    return str(
        database.execute(
            """INSERT INTO relationship_assertion
                 (tenant_id, source_asset_id, target_asset_id, kind, category,
                  connector_id, connection_id, scope_key, coverage_plane,
                  assertion_type, confidence, evidence, first_seen_at, last_seen_at,
                  last_observed_run_id)
               VALUES (%s, %s, %s, 'uses', 'capability', 'fixture', 'fixture',
                       'fixture', 'agents', 'observed', 1.0, '{}', now(), now(), 'legacy')
               RETURNING id""",
            (tenant, source, target),
        ).fetchone()[0]
    )


@pytest.mark.parametrize("foreign_endpoint", ["source", "target"])
def test_asset_detail_and_issue_snapshot_ignore_foreign_relationship_endpoints(
    legacy_repository, foreign_endpoint: str
):
    dsn, repository = legacy_repository
    alpha, beta = str(uuid4()), str(uuid4())
    own = _asset(repository, alpha, "own-agent")
    neighbor = _asset(repository, alpha, "own-neighbor")
    foreign = _asset(repository, beta, "foreign-private-agent")
    with psycopg.connect(dsn) as database:
        valid = _relationship(database, alpha, own, neighbor)
        malformed = _relationship(
            database,
            alpha,
            foreign if foreign_endpoint == "source" else own,
            own if foreign_endpoint == "source" else foreign,
        )

    detail = repository.get_asset(alpha, own)
    assert detail is not None
    assert {str(item["id"]) for item in detail["relationships"]} == {valid}
    assert foreign not in str(detail)
    assert "foreign-private-agent" not in str(detail)
    assert repository.get_asset(alpha, foreign) is None

    with psycopg.connect(dsn, row_factory=dict_row) as database:
        snapshot = repository._load_correlation_snapshot(database, alpha)
        assert {item.id for item in snapshot.relationships} == {valid}
        # Defensive reads must not silently delete malformed historical evidence.
        assert database.execute(
            "SELECT count(*) AS count FROM relationship_assertion WHERE id=%s",
            (malformed,),
        ).fetchone()["count"] == 1


def _activity(database, tenant: str, name: str) -> str:
    return str(
        database.execute(
            """INSERT INTO activity_event
                 (tenant_id, connector_id, connection_id, run_id, scope_key, source_uid,
                  category, activity_name, title, outcome, provider, occurred_at,
                  source_observed_at, evidence, session_key)
               VALUES (%s, 'fixture', 'fixture', 'legacy', 'fixture', %s,
                       'agent_invocation', 'invoke', %s, 'success', 'fixture',
                       now(), now(), '{}', 'shared-session-key') RETURNING id""",
            (tenant, name, name),
        ).fetchone()[0]
    )


def _detection(database, tenant: str, name: str) -> str:
    return str(
        database.execute(
            """INSERT INTO runtime_detection
                 (tenant_id, correlation_key, rule_uid, title, description, risk,
                  investigation_guidance, severity, state, confidence,
                  first_seen_at, last_seen_at, last_changed_at, last_evaluated_at)
               VALUES (%s, %s, 'fixture', %s, 'fixture', 'fixture', 'fixture',
                       'medium', 'open', 1.0, now(), now(), now(), now()) RETURNING id""",
            (tenant, name, name),
        ).fetchone()[0]
    )


def test_runtime_correlation_loads_only_same_tenant_activity_and_asset_links(
    legacy_repository,
):
    dsn, repository = legacy_repository
    alpha, beta = str(uuid4()), str(uuid4())
    own_asset = _asset(repository, alpha, "own-agent")
    foreign_asset = _asset(repository, beta, "foreign-private-agent")
    with psycopg.connect(dsn) as database:
        own_event = _activity(database, alpha, "own-event")
        foreign_event = _activity(database, beta, "foreign-event")
        own_detection = _detection(database, alpha, "own-detection")
        foreign_detection = _detection(database, beta, "foreign-detection")
        for detection, activity in (
            (own_detection, own_event),
            (own_detection, foreign_event),
            (foreign_detection, own_event),
        ):
            database.execute(
                """INSERT INTO runtime_detection_activity
                     (tenant_id, detection_id, activity_id, role)
                   VALUES (%s, %s, %s, 'trigger')""",
                (alpha, detection, activity),
            )
        for detection, asset in (
            (own_detection, own_asset),
            (own_detection, foreign_asset),
            (foreign_detection, own_asset),
        ):
            database.execute(
                """INSERT INTO runtime_detection_asset
                     (tenant_id, detection_id, asset_id, role)
                   VALUES (%s, %s, %s, 'agent')""",
                (alpha, detection, asset),
            )

    with psycopg.connect(dsn, row_factory=dict_row) as database:
        [detection] = repository._load_correlation_runtime_detections(database, alpha)

    assert detection.id == own_detection
    assert detection.activity_ids == (own_event,)
    assert detection.asset_ids == (own_asset,)
    detail = repository.get_runtime_detection(alpha, own_detection)
    assert detail is not None
    assert [str(event["id"]) for event in detail["activities"]] == [own_event]
    assert [str(asset["id"]) for asset in detail["assets"]] == [own_asset]


def test_runtime_session_summary_uses_tenant_qualified_link_joins(legacy_repository):
    _, repository = legacy_repository
    query = repository._runtime_session_summary_sql(
        "event.tenant_id = %s::uuid AND event.session_key IS NOT NULL"
    )
    assert "event.tenant_id = entity.tenant_id" in query
    assert "event.tenant_id = link.tenant_id" in query
