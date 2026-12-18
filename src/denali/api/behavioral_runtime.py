"""Durable execution for metadata-only behavioral runtime reasoning."""

from __future__ import annotations

import logging
from typing import Protocol

from denali.behavioral_runtime import PolicyReasoner, evaluate_behavioral_snapshot
from denali.domain import DetectionSnapshot
from denali.worker_limits import BEHAVIOR_WORKER_LEASE_SECONDS

logger = logging.getLogger(__name__)


class BehavioralRuntimeRepository(Protocol):
    def claim_runtime_behavior_job(
        self, job_id: str, *, lease_seconds: int
    ) -> dict[str, object] | None: ...

    def load_behavioral_detection_snapshot(
        self, tenant_id: str, *, window_hours: int
    ) -> DetectionSnapshot: ...

    def complete_runtime_behavior_job(
        self, job_id: str, result: object, *, attempt_count: int
    ) -> dict[str, object]: ...

    def record_runtime_behavior_job_failure(
        self, job_id: str, summary: str, *, attempt_count: int, max_attempts: int
    ) -> bool: ...


def run_durable_behavioral_runtime_job(
    repository: BehavioralRuntimeRepository,
    reasoner: PolicyReasoner,
    job_id: str,
    *,
    lease_seconds: int = BEHAVIOR_WORKER_LEASE_SECONDS,
    max_attempts: int = 3,
) -> None:
    """Claim, reason, and atomically persist one bounded tenant job."""

    if not 1 <= max_attempts <= 5:
        raise ValueError("behavioral reasoning attempts must be between 1 and 5")
    for _attempt in range(max_attempts):
        job = repository.claim_runtime_behavior_job(job_id, lease_seconds=lease_seconds)
        if job is None:
            return
        tenant_id = str(job["tenant_id"])
        attempt_count = int(job["attempt_count"])
        try:
            window_hours = int(job["window_hours"])
            snapshot = repository.load_behavioral_detection_snapshot(
                tenant_id, window_hours=window_hours
            )
            result = evaluate_behavioral_snapshot(
                snapshot,
                reasoner,
                window_hours=window_hours,
            )
            repository.complete_runtime_behavior_job(
                job_id,
                result,
                attempt_count=attempt_count,
            )
            return
        except Exception as error:
            error_type = type(error).__name__
            logger.warning(
                "behavioral runtime job attempt failed (%s)",
                error_type,
                extra={
                    "tenant_id": tenant_id,
                    "job_id": job_id,
                    "error_type": error_type,
                },
            )
            retry = repository.record_runtime_behavior_job_failure(
                job_id,
                f"Behavioral runtime evaluation failed ({error_type}).",
                attempt_count=attempt_count,
                max_attempts=max_attempts,
            )
            if not retry:
                return
