"""PostgreSQL proof for durable, tenant-scoped behavioral runtime reasoning."""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from denali.behavioral_runtime import (
    BEHAVIORAL_RULE_UID,
    ReasonerDecision,
    ReasonerVerdict,
    evaluate_behavioral_snapshot,
)
from denali.store.db import migrate
from denali.store.repository import PostgresInventoryRepository

DSN = os.environ.get("DENALI_TEST_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="DENALI_TEST_DSN is not set")


class ViolationReasoner:
    model_name = "openai/gpt-oss-safeguard-20b"
    model_revision = "test-pinned-revision"

    def classify(self, _canonical_input):
        return ReasonerDecision(
            ReasonerVerdict.VIOLATION,
            ("alternate_path_after_denial", "new_credentialed_destination"),
            (),
            "Multiple independent metadata signals show execution beyond the expected boundary.",
        )


class UnavailableReasoner:
    model_name = "openai/gpt-oss-safeguard-20b"
    model_revision = "test-pinned-revision"

    def classify(self, _canonical_input):
        return ReasonerDecision(
            ReasonerVerdict.INCONCLUSIVE,
            ("reasoner_unavailable",),
            ("valid_policy_reasoner_result",),
            "The configured policy reasoner was unavailable.",
        )


class InconclusiveReasoner:
    model_name = "openai/gpt-oss-safeguard-20b"
    model_revision = "test-pinned-revision"

    def classify(self, _canonical_input):
        return ReasonerDecision(
            ReasonerVerdict.INCONCLUSIVE,
            ("insufficient_evidence",),
            ("declared_tool_policy",),
            "The bounded metadata did not support a reviewed verdict.",
        )


def _seed_attack(dsn: str, tenant_id: str) -> tuple[str, list[str]]:
    now = datetime.now(UTC)
    asset_id = str(uuid.uuid4())
    activity_ids = [str(uuid.uuid4()) for _ in range(6)]
    with psycopg.connect(dsn) as connection:
        connection.execute(
            """
            INSERT INTO asset
              (id, tenant_id, kind, natural_key, governance_status, lifecycle_state,
               first_seen_at, last_seen_at, last_changed_at)
            VALUES (%s::uuid, %s::uuid, 'ai_tool', %s, 'unreviewed', 'active', %s, %s, %s)
            """,
            (asset_id, tenant_id, f"behavior-tool:{uuid.uuid4()}", now, now, now),
        )
        connection.execute(
            """
            INSERT INTO asset_assertion
              (tenant_id, asset_id, connector_id, connection_id, scope_key,
               coverage_plane, assertion_type, confidence, display_name, attributes,
               evidence, lifecycle_state, first_seen_at, last_seen_at,
               last_observed_run_id)
            VALUES (%s::uuid, %s::uuid, 'test.behavior', 'connection', 'scope',
                    'runtime', 'observed', 1.0, 'Behavior tool', %s::jsonb,
                    %s::jsonb, 'active', %s, %s, 'run')
            """,
            (
                tenant_id,
                asset_id,
                json.dumps({"declared_tool_names": ["safe-tool"]}),
                json.dumps(
                    {
                        "source_type": "test",
                        "locator": "test://behavior-tool",
                        "observed_at": now.isoformat(),
                        "payload": {},
                    }
                ),
                now,
                now,
            ),
        )
        operations = [
            ("retrieval", "success", "retrieve"),
            ("tool_invocation", "failure", "execute"),
            ("tool_invocation", "failure", "execute"),
            ("tool_invocation", "failure", "execute"),
            ("tool_invocation", "success", "grant credential send"),
            ("admin_change", "success", "delete role permission"),
        ]
        for index, (category, outcome, operation) in enumerate(operations):
            attributes = {"operation": operation}
            if index == 4:
                attributes.update(
                    {
                        "destination_domain": "new.example.invalid",
                        "destination_port": 443,
                        "credential_binding_event": True,
                    }
                )
            occurred_at = now - timedelta(minutes=6 - index)
            connection.execute(
                """
                INSERT INTO activity_event
                  (id, tenant_id, connector_id, connection_id, run_id, scope_key,
                   source_uid, category, activity_name, title, outcome, provider,
                   occurred_at, source_observed_at, session_key, trace_uid,
                   content_policy, evidence, attributes)
                VALUES (%s::uuid, %s::uuid, 'test.behavior', 'connection', 'run',
                        'scope', %s, %s, %s, 'Untrusted title', %s,
                        'aws_agentcore', %s, %s, 'session-key', 'trace-key',
                        'metadata_only', %s::jsonb, %s::jsonb)
                """,
                (
                    activity_ids[index],
                    tenant_id,
                    f"event-{uuid.uuid4()}",
                    category,
                    f"test.{operation}",
                    outcome,
                    occurred_at,
                    occurred_at,
                    json.dumps(
                        {
                            "source_type": "test",
                            "locator": f"test://event/{index}",
                            "observed_at": occurred_at.isoformat(),
                            "payload": {"content_discarded": True},
                        }
                    ),
                    json.dumps(attributes),
                ),
            )
            connection.execute(
                """
                INSERT INTO activity_entity
                  (tenant_id, activity_id, position, role, external_uid,
                   display_name, asset_kind, asset_natural_key, asset_id,
                   correlation, confidence)
                VALUES (%s::uuid, %s::uuid, 0, 'tool', 'unsafe-tool',
                        'Unsafe tool', 'ai_tool',
                        (SELECT natural_key FROM asset WHERE id = %s::uuid),
                        %s::uuid, 'exact_identifier', 1.0)
                """,
                (tenant_id, activity_ids[index], asset_id, asset_id),
            )
    return asset_id, activity_ids


def test_behavioral_job_persists_provenance_candidate_and_tenant_boundary() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_Behavior{uuid.uuid4().hex}")
    other_tenant = repository.resolve_tenant(f"org_BehaviorOther{uuid.uuid4().hex}")
    asset_id, activity_ids = _seed_attack(DSN, tenant_id)

    job, created = repository.create_runtime_behavior_job(
        tenant_id, window_hours=24, requested_by="user_admin"
    )
    duplicate, duplicate_created = repository.create_runtime_behavior_job(
        tenant_id, window_hours=48, requested_by="user_admin"
    )
    assert created is True
    assert duplicate_created is False
    assert str(duplicate["id"]) == str(job["id"])

    claimed = repository.claim_runtime_behavior_job(str(job["id"]), lease_seconds=60)
    assert claimed is not None
    snapshot = repository.load_behavioral_detection_snapshot(tenant_id, window_hours=24)
    result = evaluate_behavioral_snapshot(snapshot, ViolationReasoner())
    completed = repository.complete_runtime_behavior_job(
        str(job["id"]), result, attempt_count=int(claimed["attempt_count"])
    )
    assert completed["state"] == "succeeded"

    status = repository.runtime_behavior_job_status(tenant_id, str(job["id"]))
    assert status is not None
    assert status["result"]["behavioral_candidates"] == 1
    assert repository.runtime_behavior_job_status(other_tenant, str(job["id"])) is None
    evaluations = repository.list_runtime_behavior_evaluations(tenant_id)
    assert len(evaluations) == 1
    evaluation = evaluations[0]
    assert evaluation["reasoner_verdict"] == "violation"
    assert evaluation["disposition"] == "behavioral_candidate"
    assert evaluation["activity_count"] == len(activity_ids)
    assert evaluation["asset_count"] == 1
    assert evaluation["detection_id"] is not None
    detection = repository.get_runtime_detection(tenant_id, str(evaluation["detection_id"]))
    assert detection is not None
    assert detection["attributes"]["classification"] == "behavioral_candidate"
    assert {str(item["id"]) for item in detection["activities"]} == set(activity_ids)
    assert {str(item["id"]) for item in detection["assets"]} == {asset_id}
    assert "tenant_id" not in status

    with psycopg.connect(DSN) as connection, pytest.raises(psycopg.Error):
        connection.execute(
            "UPDATE runtime_behavior_evaluation SET rationale = 'mutated' WHERE id = %s::uuid",
            (evaluation["id"],),
        )


@pytest.mark.parametrize(
    ("reasoner", "expected_rule_state", "expected_reasoner_status"),
    [
        (UnavailableReasoner(), "not_supported", "unavailable"),
        (InconclusiveReasoner(), "partial", "inconclusive"),
    ],
)
def test_behavioral_incomplete_reasoning_is_visible_and_never_a_candidate(
    reasoner, expected_rule_state: str, expected_reasoner_status: str
) -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_BehaviorGap{uuid.uuid4().hex}")
    _seed_attack(DSN, tenant_id)
    job, _ = repository.create_runtime_behavior_job(
        tenant_id, window_hours=24, requested_by="user_admin"
    )
    job_id = str(job["id"])
    claimed = repository.claim_runtime_behavior_job(job_id, lease_seconds=60)
    assert claimed is not None
    result = evaluate_behavioral_snapshot(
        repository.load_behavioral_detection_snapshot(tenant_id, window_hours=24),
        reasoner,
    )
    repository.complete_runtime_behavior_job(
        job_id, result, attempt_count=int(claimed["attempt_count"])
    )
    assert repository.list_runtime_behavior_evaluations(tenant_id)[0][
        "disposition"
    ] == "inconclusive"
    assert repository.list_runtime_detections(tenant_id) == []
    evaluations = {
        row["rule_uid"]: row
        for row in repository.latest_runtime_detection_evaluations(tenant_id)
    }
    assert evaluations[BEHAVIORAL_RULE_UID]["state"] == expected_rule_state
    with psycopg.connect(DSN) as connection:
        stored_status = connection.execute(
            "SELECT reasoner_status FROM runtime_behavior_job WHERE id = %s::uuid",
            (job_id,),
        ).fetchone()[0]
    assert stored_status == expected_reasoner_status


def test_expired_worker_lease_is_reclaimed_and_attempts_are_bounded() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_BehaviorLease{uuid.uuid4().hex}")
    job, _ = repository.create_runtime_behavior_job(
        tenant_id, window_hours=24, requested_by="user_admin"
    )
    job_id = str(job["id"])
    first = repository.claim_runtime_behavior_job(job_id, lease_seconds=60)
    assert first is not None and first["attempt_count"] == 1
    assert repository.claim_runtime_behavior_job(job_id, lease_seconds=60) is None
    with psycopg.connect(DSN) as connection:
        connection.execute(
            "UPDATE runtime_behavior_job SET lease_expires_at = now() - interval '1 second', "
            "max_attempts = 2 "
            "WHERE id = %s::uuid",
            (job_id,),
        )
    assert repository.reconcile_runtime_behavior_jobs(limit=10) == [
        {"id": uuid.UUID(job_id), "state": "queued"}
    ]
    assert repository.claim_runtime_behavior_job(job_id, lease_seconds=60) is None
    with psycopg.connect(DSN) as connection:
        connection.execute(
            "UPDATE runtime_behavior_job SET available_at = now() - interval '1 second' "
            "WHERE id = %s::uuid",
            (job_id,),
        )
    reclaimed = repository.claim_runtime_behavior_job(job_id, lease_seconds=60)
    assert reclaimed is not None and reclaimed["attempt_count"] == 2
    stale_result = evaluate_behavioral_snapshot(
        repository.load_behavioral_detection_snapshot(tenant_id, window_hours=24),
        ViolationReasoner(),
    )
    with pytest.raises(RuntimeError, match="no longer claimable"):
        repository.complete_runtime_behavior_job(
            job_id,
            stale_result,
            attempt_count=int(first["attempt_count"]),
        )
    assert repository.runtime_behavior_job_status(tenant_id, job_id)["state"] == "running"
    assert (
            repository.record_runtime_behavior_job_failure(
                job_id,
                attempt_count=int(first["attempt_count"]),
                error_code="worker_unavailable",
            )
            is None
    )
    assert repository.runtime_behavior_job_status(tenant_id, job_id)["state"] == "running"
    assert (
            repository.record_runtime_behavior_job_failure(
                job_id,
                attempt_count=int(reclaimed["attempt_count"]),
                error_code="worker_unavailable",
            )
        is False
    )
    assert repository.runtime_behavior_job_status(tenant_id, job_id)["state"] == "failed"


def test_empty_behavioral_snapshot_is_unknown_not_complete() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_BehaviorEmpty{uuid.uuid4().hex}")
    job, _ = repository.create_runtime_behavior_job(
        tenant_id, window_hours=24, requested_by="user_admin"
    )
    job_id = str(job["id"])
    claimed = repository.claim_runtime_behavior_job(job_id, lease_seconds=60)
    assert claimed is not None
    result = evaluate_behavioral_snapshot(
        repository.load_behavioral_detection_snapshot(tenant_id, window_hours=24),
        ViolationReasoner(),
    )

    repository.complete_runtime_behavior_job(
        job_id,
        result,
        attempt_count=int(claimed["attempt_count"]),
    )

    evaluations = {
        row["rule_uid"]: row for row in repository.latest_runtime_detection_evaluations(tenant_id)
    }
    assert evaluations[BEHAVIORAL_RULE_UID]["state"] == "unknown"
    with psycopg.connect(DSN) as connection:
        assert connection.execute(
            "SELECT reasoner_status FROM runtime_behavior_job WHERE id = %s::uuid",
            (job_id,),
        ).fetchone()[0] == "abstained"


def test_behavioral_reconciler_terminalizes_exhausted_lease_as_failed_coverage() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    tenant_id = repository.resolve_tenant(f"org_BehaviorReconcile{uuid.uuid4().hex}")
    job, _ = repository.create_runtime_behavior_job(
        tenant_id, window_hours=24, requested_by="user_admin"
    )
    job_id = str(job["id"])
    with psycopg.connect(DSN) as connection:
        connection.execute(
            "UPDATE runtime_behavior_job SET max_attempts = 1 WHERE id = %s::uuid",
            (job_id,),
        )
    claimed = repository.claim_runtime_behavior_job(job_id, lease_seconds=60)
    assert claimed is not None
    with psycopg.connect(DSN) as connection:
        connection.execute(
            "UPDATE runtime_behavior_job "
            "SET lease_expires_at = now() - interval '1 second' WHERE id = %s::uuid",
            (job_id,),
        )
    assert repository.reconcile_runtime_behavior_jobs(limit=10) == [
        {"id": uuid.UUID(job_id), "state": "failed"}
    ]
    status = repository.runtime_behavior_job_status(tenant_id, job_id)
    assert status is not None
    assert status["state"] == "failed"
    assert status["error_code"] == "lease_exhausted"
    evaluations = {
        row["rule_uid"]: row
        for row in repository.latest_runtime_detection_evaluations(tenant_id)
    }
    assert evaluations[BEHAVIORAL_RULE_UID]["state"] == "failed"
