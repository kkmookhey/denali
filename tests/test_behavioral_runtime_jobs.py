from __future__ import annotations

from datetime import UTC, datetime

from denali.api.behavioral_runtime import run_durable_behavioral_runtime_job
from denali.behavioral_runtime import ReasonerDecision, ReasonerVerdict
from denali.domain import DetectionSnapshot


class NoopReasoner:
    model_name = "openai/gpt-oss-safeguard-20b"
    model_revision = "test"

    def classify(self, _canonical_input):
        return ReasonerDecision(ReasonerVerdict.ALLOWED, (), (), "Expected behavior.")


class MemoryRepository:
    def __init__(self, *, load_failures: int = 0, max_attempts: int = 5):
        self.state = "queued"
        self.attempt_count = 0
        self.claimed_leases: list[int] = []
        self.load_failures = load_failures
        self.max_attempts = max_attempts
        self.completed = 0
        self.failure_summaries: list[str] = []
        self.result = None

    def claim_runtime_behavior_job(self, job_id: str, *, lease_seconds: int):
        assert job_id == "job-1"
        if self.state != "queued":
            return None
        self.state = "running"
        self.attempt_count += 1
        self.claimed_leases.append(lease_seconds)
        return {
            "id": job_id,
            "tenant_id": "00000000-0000-4000-8000-000000000001",
            "window_hours": 24,
            "attempt_count": self.attempt_count,
            "max_attempts": self.max_attempts,
        }

    def load_behavioral_detection_snapshot(self, tenant_id: str, *, window_hours: int):
        assert tenant_id == "00000000-0000-4000-8000-000000000001"
        assert window_hours == 24
        if self.load_failures:
            self.load_failures -= 1
            raise ConnectionError("simulated database replacement")
        return DetectionSnapshot(activities=(), assets=())

    def complete_runtime_behavior_job(self, job_id: str, result, *, attempt_count: int):
        assert job_id == "job-1"
        assert self.state == "running"
        assert attempt_count == self.attempt_count
        self.state = "succeeded"
        self.completed += 1
        self.result = result
        return {"id": job_id, "state": self.state}

    def record_runtime_behavior_job_failure(
        self,
        job_id: str,
        *,
        attempt_count: int,
        error_code: str,
        retryable: bool = True,
    ) -> bool:
        assert job_id == "job-1"
        assert attempt_count == self.attempt_count
        self.failure_summaries.append(error_code)
        if retryable and self.attempt_count < self.max_attempts:
            self.state = "queued"
            return True
        self.state = "failed"
        return False


def test_job_survives_retry_duplicate_delivery_and_api_replacement() -> None:
    repository = MemoryRepository(load_failures=1)

    run_durable_behavioral_runtime_job(repository, NoopReasoner(), "job-1")
    run_durable_behavioral_runtime_job(repository, NoopReasoner(), "job-1")

    assert repository.state == "succeeded"
    assert repository.attempt_count == 2
    assert repository.completed == 1
    assert len(repository.failure_summaries) == 1
    assert repository.result.windows_considered == 0
    assert all(lease > 1200 for lease in repository.claimed_leases)


def test_job_terminalizes_after_bounded_worker_failures() -> None:
    repository = MemoryRepository(load_failures=5, max_attempts=3)

    for _attempt in range(3):
        run_durable_behavioral_runtime_job(repository, NoopReasoner(), "job-1")

    assert repository.state == "failed"
    assert repository.attempt_count == 3
    assert repository.completed == 0
    assert repository.failure_summaries == ["worker_unavailable"] * 3


def test_empty_snapshot_is_a_successful_bounded_evaluation() -> None:
    repository = MemoryRepository()

    run_durable_behavioral_runtime_job(repository, NoopReasoner(), "job-1")

    assert repository.state == "succeeded"
    assert repository.result.windows_reasoned == 0
    assert repository.result.evaluations == ()
    assert datetime.now(UTC).tzinfo is UTC
