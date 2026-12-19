from __future__ import annotations

from contextlib import contextmanager

from fastapi.testclient import TestClient

from denali.api.app import DEFAULT_LOCAL_TENANT, create_app


class BehaviorRepository:
    def __init__(self):
        self.job = None
        self.call_id = None
        self.failed = None

    def latest_runtime_behavior_job(self, tenant_id: str):
        assert tenant_id == DEFAULT_LOCAL_TENANT
        return self.job

    def list_runtime_behavior_evaluations(self, tenant_id: str, *, limit: int = 100):
        assert tenant_id == DEFAULT_LOCAL_TENANT
        assert limit == 100
        return []

    def create_runtime_behavior_job(self, tenant_id: str, *, window_hours: int, requested_by: str):
        assert tenant_id == DEFAULT_LOCAL_TENANT
        assert requested_by == "local-admin"
        self.job = {
            "id": "00000000-0000-4000-8000-000000000700",
            "state": "queued",
            "window_hours": window_hours,
        }
        return self.job, True

    def set_runtime_behavior_call_id(self, job_id: str, call_id: str):
        self.call_id = (job_id, call_id)

    def fail_runtime_behavior_job(self, job_id: str, summary: str):
        self.failed = (job_id, summary)

    def runtime_behavior_job_status(self, tenant_id: str, job_id: str):
        assert tenant_id == DEFAULT_LOCAL_TENANT
        if self.job is None or self.job["id"] != job_id:
            return None
        return self.job


@contextmanager
def client(repository, *, configured=True, dispatcher=lambda _job: "call-1"):
    with TestClient(
        create_app(
            repository=repository,
            behavioral_runtime_dispatcher=dispatcher,
            behavior_reasoner_configured=configured,
        )
    ) as value:
        yield value


def test_admin_starts_tenant_scoped_durable_behavior_job() -> None:
    repository = BehaviorRepository()
    with client(repository) as api:
        response = api.post(
            "/v1/detections/behavior/evaluations",
            json={"window_hours": 24},
        )

        assert response.status_code == 202
        assert response.json() == {
            "id": "00000000-0000-4000-8000-000000000700",
            "state": "queued",
            "created": True,
        }
        assert repository.call_id == (
            "00000000-0000-4000-8000-000000000700",
            "call-1",
        )


def test_unconfigured_reasoner_cannot_create_job_and_status_is_explicit() -> None:
    repository = BehaviorRepository()
    with client(repository, configured=False) as api:
        status = api.get("/v1/detections/behavior/status")
        created = api.post("/v1/detections/behavior/evaluations", json={})

    assert status.status_code == 200
    assert status.json()["configured"] is False
    assert status.json()["privacy_mode"] == "metadata_only"
    assert status.json()["autonomous_response_allowed"] is False
    assert created.status_code == 503
    assert repository.job is None


def test_dispatch_failure_terminalizes_committed_job_without_exposing_details() -> None:
    repository = BehaviorRepository()

    def unavailable(_job):
        raise RuntimeError("private worker detail")

    with client(repository, dispatcher=unavailable) as api:
        response = api.post("/v1/detections/behavior/evaluations", json={})

    assert response.status_code == 503
    assert response.json() == {"detail": "behavioral runtime worker unavailable"}
    assert repository.failed == (
        "00000000-0000-4000-8000-000000000700",
        "Unable to dispatch behavioral runtime worker.",
    )


def test_job_status_is_uuid_bounded_and_not_found_outside_repository_scope() -> None:
    repository = BehaviorRepository()
    with client(repository) as api:
        malformed = api.get("/v1/detections/behavior/evaluations/not-a-uuid")
        missing = api.get(
            "/v1/detections/behavior/evaluations/00000000-0000-4000-8000-000000000701"
        )

    assert malformed.status_code == 422
    assert missing.status_code == 404
