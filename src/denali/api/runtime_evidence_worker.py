"""Durable normalization and deletion workers for hosted runtime evidence."""

from __future__ import annotations

import json
import logging
import stat
import tempfile
import zipfile
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import Any, Protocol
from urllib.parse import quote, unquote, urlsplit

from denali.api.runtime_evidence import RuntimeEvidenceObjectStore
from denali.connectors.openshell import (
    OpenShellConnector,
    OpenShellEvidence,
    OpenShellImportError,
)
from denali.connectors.runtime_sensor import (
    RuntimeSensorConnector,
    RuntimeSensorEvidence,
    RuntimeSensorImportError,
)
from denali.domain import (
    ActivityBatch,
    CoverageState,
    Evidence,
    FindingBatch,
    InventoryBatch,
)
from denali.store.repository import RuntimeEvidenceClaimLost
from denali.worker_limits import (
    RUNTIME_EVIDENCE_CLEANUP_WORKER_LEASE_SECONDS,
    RUNTIME_EVIDENCE_WORKER_LEASE_SECONDS,
)

logger = logging.getLogger(__name__)

MAX_ARCHIVE_MEMBERS = 10_000
MAX_ARCHIVE_PATH_BYTES = 1_024
MAX_ARCHIVE_DEPTH = 32
MAX_EXPANDED_ARCHIVE_BYTES = 300 * 1024 * 1024
MAX_EXPANDED_MEMBER_BYTES = 250 * 1024 * 1024
_COPY_CHUNK_BYTES = 1024 * 1024
_SUPPORTED_COMPRESSION = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
_PERMANENT_FAILURE_CODES = frozenset(
    {
        "archive_invalid",
        "normalization_failed",
        "privacy_boundary_violation",
        "schema_unsupported",
    }
)


class RuntimeEvidenceWorkerRepository(Protocol):
    def claim_runtime_evidence_job(
        self, job_id: str, *, lease_seconds: int
    ) -> dict[str, Any] | None: ...

    def for_runtime_evidence_claim(
        self, job_id: str, attempt_count: int
    ) -> RuntimeEvidenceWorkerRepository: ...

    def ingest(self, tenant_id: str, batch: InventoryBatch) -> dict[str, int]: ...

    def ingest_activity(self, tenant_id: str, batch: ActivityBatch) -> dict[str, int]: ...

    def ingest_findings(self, tenant_id: str, batch: FindingBatch) -> dict[str, int]: ...

    def complete_runtime_evidence_job(
        self, job_id: str, result: dict[str, Any], *, attempt_count: int
    ) -> dict[str, Any]: ...

    def record_runtime_evidence_job_failure(
        self,
        job_id: str,
        *,
        attempt_count: int,
        error_code: str,
        retryable: bool = True,
    ) -> bool | None: ...

    def claim_runtime_evidence_cleanup_job(
        self, job_id: str, *, lease_seconds: int
    ) -> dict[str, Any] | None: ...

    def complete_runtime_evidence_cleanup_job(
        self, job_id: str, *, generation: int, attempt_count: int
    ) -> bool: ...

    def record_runtime_evidence_cleanup_failure(
        self,
        job_id: str,
        *,
        generation: int,
        attempt_count: int,
        error_code: str,
    ) -> bool | None: ...

    def reconcile_runtime_evidence_jobs(self, *, limit: int) -> list[dict[str, Any]]: ...

    def reconcile_runtime_evidence_cleanup_jobs(
        self, *, limit: int
    ) -> list[dict[str, Any]]: ...

    def expire_runtime_evidence_uploads(self, *, limit: int) -> list[str]: ...

    def list_due_runtime_evidence_jobs(self, *, limit: int) -> list[str]: ...

    def list_due_runtime_evidence_cleanup_jobs(self, *, limit: int) -> list[str]: ...


class RuntimeEvidenceWorkerFailure(RuntimeError):
    """A closed, non-sensitive normalization failure classification."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _ArchiveContractError(ValueError):
    pass


class _PrivacyBoundaryError(ValueError):
    pass


def reconcile_and_dispatch_runtime_evidence(
    repository: RuntimeEvidenceWorkerRepository,
    normalization_dispatcher: Callable[[str], str | None],
    cleanup_dispatcher: Callable[[str], str | None],
    *,
    limit: int = 100,
) -> dict[str, int]:
    """Recover every durable queue using identifier-only, duplicate-safe dispatch."""

    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("runtime evidence reconciliation limit is invalid")
    normalization_reconciled = repository.reconcile_runtime_evidence_jobs(limit=limit)
    cleanup_reconciled = repository.reconcile_runtime_evidence_cleanup_jobs(limit=limit)
    expired = repository.expire_runtime_evidence_uploads(limit=limit)
    normalization_ids = repository.list_due_runtime_evidence_jobs(limit=limit)
    cleanup_ids = repository.list_due_runtime_evidence_cleanup_jobs(limit=limit)
    normalization_dispatched = 0
    cleanup_dispatched = 0
    dispatch_failed = 0
    for job_id in normalization_ids:
        try:
            if normalization_dispatcher(job_id) is not None:
                normalization_dispatched += 1
        except Exception as error:
            dispatch_failed += 1
            logger.error(
                "runtime evidence normalization redispatch deferred (%s)",
                type(error).__name__,
                extra={"job_id": job_id},
                exc_info=False,
            )
    for job_id in cleanup_ids:
        try:
            if cleanup_dispatcher(job_id) is not None:
                cleanup_dispatched += 1
        except Exception as error:
            dispatch_failed += 1
            logger.error(
                "runtime evidence cleanup redispatch deferred (%s)",
                type(error).__name__,
                extra={"job_id": job_id},
                exc_info=False,
            )
    return {
        "normalization_dispatched": normalization_dispatched,
        "cleanup_dispatched": cleanup_dispatched,
        "normalization_reconciled": len(normalization_reconciled),
        "cleanup_reconciled": len(cleanup_reconciled),
        "uploads_expired": len(expired),
        "dispatch_failed": dispatch_failed,
    }


def run_durable_runtime_evidence_job(
    repository: RuntimeEvidenceWorkerRepository,
    object_store: RuntimeEvidenceObjectStore,
    job_id: str,
    *,
    lease_seconds: int = RUNTIME_EVIDENCE_WORKER_LEASE_SECONDS,
    max_attempts: int = 5,
) -> str | None:
    """Normalize one accepted receipt under fenced retries and return its cleanup job."""

    if type(max_attempts) is not int or not 1 <= max_attempts <= 5:
        raise ValueError("runtime evidence attempts must be between 1 and 5")
    for _attempt in range(max_attempts):
        job = repository.claim_runtime_evidence_job(job_id, lease_seconds=lease_seconds)
        if job is None:
            return None
        tenant_id = str(job["tenant_id"])
        receipt_id = str(job["receipt_id"])
        sensor_id = str(job["sensor_id"])
        attempt_count = int(job["attempt_count"])
        try:
            result = _normalize_claimed_receipt(
                repository,
                object_store,
                job_id=job_id,
                job=job,
            )
            completed = repository.complete_runtime_evidence_job(
                job_id,
                result,
                attempt_count=attempt_count,
            )
            return str(completed["cleanup_job_id"])
        except RuntimeEvidenceClaimLost:
            # Another fenced attempt owns the job. It is responsible for status
            # and cleanup; the stale writer must not mutate either.
            return None
        except RuntimeEvidenceWorkerFailure as error:
            error_code = error.code
        except Exception as error:  # storage/database/runtime failure, never source text
            error_code = "worker_unavailable"
            error_type = type(error).__name__
            logger.warning(
                "runtime evidence worker attempt failed (%s)",
                error_type,
                extra={
                    "tenant_id": tenant_id,
                    "job_id": job_id,
                    "receipt_id": receipt_id,
                    "sensor_id": sensor_id,
                    "error_code": error_code,
                    "error_type": error_type,
                },
            )
        retry = repository.record_runtime_evidence_job_failure(
            job_id,
            attempt_count=attempt_count,
            error_code=error_code,
            retryable=error_code not in _PERMANENT_FAILURE_CODES,
        )
        if not retry:
            return None
    return None


def run_durable_runtime_evidence_cleanup_job(
    repository: RuntimeEvidenceWorkerRepository,
    object_store: RuntimeEvidenceObjectStore,
    job_id: str,
    *,
    lease_seconds: int = RUNTIME_EVIDENCE_CLEANUP_WORKER_LEASE_SECONDS,
    max_attempts: int = 5,
) -> None:
    """Delete one transient object idempotently under the cleanup job's fence."""

    if type(max_attempts) is not int or not 1 <= max_attempts <= 5:
        raise ValueError("runtime evidence cleanup attempts must be between 1 and 5")
    for _attempt in range(max_attempts):
        job = repository.claim_runtime_evidence_cleanup_job(job_id, lease_seconds=lease_seconds)
        if job is None:
            return
        generation = int(job["generation"])
        attempt_count = int(job["attempt_count"])
        try:
            object_key = job.get("object_key")
            if object_key is not None:
                object_store.delete_object(str(object_key))
            if repository.complete_runtime_evidence_cleanup_job(
                job_id,
                generation=generation,
                attempt_count=attempt_count,
            ):
                return
            return
        except Exception as error:
            error_type = type(error).__name__
            logger.warning(
                "runtime evidence object cleanup attempt failed (%s)",
                error_type,
                extra={
                    "tenant_id": str(job["tenant_id"]),
                    "job_id": job_id,
                    "error_code": "object_delete_failed",
                    "error_type": error_type,
                },
            )
            retry = repository.record_runtime_evidence_cleanup_failure(
                job_id,
                generation=generation,
                attempt_count=attempt_count,
                error_code="object_delete_failed",
            )
            if not retry:
                return


def _normalize_claimed_receipt(
    repository: RuntimeEvidenceWorkerRepository,
    object_store: RuntimeEvidenceObjectStore,
    *,
    job_id: str,
    job: dict[str, Any],
) -> dict[str, Any]:
    if job.get("resolved_schema_version") != "1":
        raise RuntimeEvidenceWorkerFailure("schema_unsupported")
    object_key = job.get("object_key")
    if not isinstance(object_key, str) or not object_key:
        raise RuntimeEvidenceWorkerFailure("object_unavailable")
    with tempfile.TemporaryDirectory(prefix="denali-runtime-evidence-") as temporary:
        root = Path(temporary)
        archive = root / "evidence.zip"
        bundle = root / "bundle"
        try:
            object_store.download_object(
                object_key=object_key,
                destination=archive,
                expected_bytes=int(job["byte_count"]),
                expected_sha256=str(job["batch_digest"]),
            )
        except Exception as error:
            raise RuntimeEvidenceWorkerFailure("object_unavailable") from error
        try:
            extract_runtime_evidence_archive(archive, bundle)
            _validate_bundle_file_boundary(bundle, str(job["source_contract"]))
        except _PrivacyBoundaryError as error:
            raise RuntimeEvidenceWorkerFailure("privacy_boundary_violation") from error
        except (OSError, ValueError, zipfile.BadZipFile, _ArchiveContractError) as error:
            raise RuntimeEvidenceWorkerFailure("archive_invalid") from error
        try:
            normalized = _collect_evidence(bundle, job)
        except (OpenShellImportError, RuntimeSensorImportError, ValueError) as error:
            raise RuntimeEvidenceWorkerFailure("normalization_failed") from error

        connection_id = _connection_id(job)
        run_id = f"runtime-evidence:{job['receipt_id']}"
        normalized = _with_receipt_provenance(
            normalized,
            bundle_root=bundle,
            job=job,
            connection_id=connection_id,
            run_id=run_id,
        )
        fenced = repository.for_runtime_evidence_claim(job_id, int(job["attempt_count"]))
        fenced.ingest(str(job["tenant_id"]), normalized.inventory)
        fenced.ingest_activity(str(job["tenant_id"]), normalized.activity)
        if normalized.findings is not None:
            fenced.ingest_findings(str(job["tenant_id"]), normalized.findings)
        return {
            "normalized_activities": len(normalized.activity.activities),
            "normalized_assets": len(normalized.inventory.assets),
            "normalized_findings": (
                len(normalized.findings.findings) if normalized.findings is not None else 0
            ),
            "normalized_issues": 0,
            "normalized_detections": 0,
            "evaluation_state": "not_requested",
            "coverage_state": _coverage_state(normalized),
        }


class _NormalizedEvidence:
    def __init__(
        self,
        inventory: InventoryBatch,
        activity: ActivityBatch,
        findings: FindingBatch | None,
    ):
        self.inventory = inventory
        self.activity = activity
        self.findings = findings


def _collect_evidence(bundle: Path, job: dict[str, Any]) -> _NormalizedEvidence:
    connection_id = _connection_id(job)
    run_id = f"runtime-evidence:{job['receipt_id']}"
    source_contract = str(job["source_contract"])
    if source_contract == "openshell":
        evidence: OpenShellEvidence = OpenShellConnector().collect(
            bundle,
            connection_id=connection_id,
            run_id=run_id,
        )
        return _NormalizedEvidence(evidence.inventory, evidence.activity, evidence.findings)
    if source_contract == "runtime_sensor":
        sensor_evidence: RuntimeSensorEvidence = RuntimeSensorConnector().collect(
            bundle,
            connection_id=connection_id,
            run_id=run_id,
        )
        return _NormalizedEvidence(
            sensor_evidence.inventory,
            sensor_evidence.activity,
            None,
        )
    raise RuntimeEvidenceWorkerFailure("schema_unsupported")


def extract_runtime_evidence_archive(archive: Path, destination: Path) -> None:
    """Extract a ZIP without links, traversal, duplicate paths or decompression bombs."""

    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        if not members or len(members) > MAX_ARCHIVE_MEMBERS:
            raise _ArchiveContractError("archive member count is invalid")
        prepared: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
        seen: set[str] = set()
        declared_total = 0
        for member in members:
            relative = _safe_member_path(member.filename)
            canonical = relative.as_posix().casefold()
            if canonical in seen:
                raise _ArchiveContractError("archive contains a duplicate path")
            seen.add(canonical)
            if member.flag_bits & 0x1:
                raise _ArchiveContractError("encrypted archive members are unsupported")
            if member.compress_type not in _SUPPORTED_COMPRESSION:
                raise _ArchiveContractError("archive compression method is unsupported")
            file_type = stat.S_IFMT(member.external_attr >> 16)
            if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
                raise _ArchiveContractError("archive links and special files are unsupported")
            if member.file_size < 0 or member.file_size > MAX_EXPANDED_MEMBER_BYTES:
                raise _ArchiveContractError("archive member exceeds its expanded limit")
            declared_total += member.file_size
            if declared_total > MAX_EXPANDED_ARCHIVE_BYTES:
                raise _ArchiveContractError("archive exceeds its expanded limit")
            prepared.append((member, relative))

        actual_total = 0
        for member, relative in prepared:
            target = destination.joinpath(*relative.parts)
            if member.is_dir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            member_size = 0
            with bundle.open(member, "r") as source, target.open("xb") as output:
                while chunk := source.read(_COPY_CHUNK_BYTES):
                    member_size += len(chunk)
                    actual_total += len(chunk)
                    if (
                        member_size > member.file_size
                        or member_size > MAX_EXPANDED_MEMBER_BYTES
                        or actual_total > MAX_EXPANDED_ARCHIVE_BYTES
                    ):
                        raise _ArchiveContractError("archive expanded beyond its declaration")
                    output.write(chunk)
            if member_size != member.file_size:
                raise _ArchiveContractError("archive member size differs from its declaration")


def _safe_member_path(value: str) -> PurePosixPath:
    if (
        not value
        or "\\" in value
        or "\x00" in value
        or len(value.encode("utf-8")) > MAX_ARCHIVE_PATH_BYTES
    ):
        raise _ArchiveContractError("archive path is invalid")
    path = PurePosixPath(value.rstrip("/"))
    if (
        path.is_absolute()
        or not path.parts
        or len(path.parts) > MAX_ARCHIVE_DEPTH
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise _ArchiveContractError("archive path escapes its boundary")
    return path


def _validate_bundle_file_boundary(root: Path, source_contract: str) -> None:
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file() or manifest_path.stat().st_size > 512 * 1024:
        raise _ArchiveContractError("bundle manifest is unavailable")
    manifest = _strict_json_object(manifest_path.read_bytes())
    if source_contract == "openshell":
        artifacts = manifest.get("artifacts")
        if not isinstance(artifacts, dict):
            raise _ArchiveContractError("bundle artifact declaration is invalid")
        declared = list(artifacts.values())
    elif source_contract == "runtime_sensor":
        declared = [manifest.get("events")]
    else:
        raise _ArchiveContractError("bundle source contract is unsupported")
    if any(not isinstance(value, str) for value in declared):
        raise _ArchiveContractError("bundle artifact declaration is invalid")
    allowed = {"manifest.json"}
    allowed.update(_safe_member_path(value).as_posix() for value in declared)
    actual = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file()
    }
    if actual != allowed:
        raise _PrivacyBoundaryError("bundle contains undeclared files")


def _strict_json_object(raw: bytes) -> dict[str, Any]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        output: dict[str, Any] = {}
        for key, value in pairs:
            if key in output:
                raise _ArchiveContractError("JSON contains a duplicate key")
            output[key] = value
        return output

    def reject_constant(_value: str) -> None:
        raise _ArchiveContractError("JSON contains a non-finite number")

    try:
        value = json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise _ArchiveContractError("manifest is not strict JSON") from error
    if not isinstance(value, dict):
        raise _ArchiveContractError("manifest root is not an object")
    return value


def _with_receipt_provenance(
    normalized: _NormalizedEvidence,
    *,
    bundle_root: Path,
    job: dict[str, Any],
    connection_id: str,
    run_id: str,
) -> _NormalizedEvidence:
    observed_at = job["server_received_at"]

    def evidence(value: Evidence) -> Evidence:
        return replace(
            value,
            locator=_stable_locator(value.locator, bundle_root, str(job["receipt_id"])),
            observed_at=observed_at,
            payload={
                **dict(value.payload),
                "runtime_receipt": _receipt_provenance(job),
            },
        )

    inventory = replace(
        normalized.inventory,
        connection_id=connection_id,
        run_id=run_id,
        collected_at=observed_at,
        assets=tuple(
            replace(item, evidence=evidence(item.evidence))
            for item in normalized.inventory.assets
        ),
        relationships=tuple(
            replace(item, evidence=evidence(item.evidence))
            for item in normalized.inventory.relationships
        ),
    )
    activity = replace(
        normalized.activity,
        connection_id=connection_id,
        run_id=run_id,
        collected_at=observed_at,
        activities=tuple(
            replace(
                item,
                observed_at=observed_at,
                evidence=evidence(item.evidence),
            )
            for item in normalized.activity.activities
        ),
    )
    findings = (
        replace(
            normalized.findings,
            connection_id=connection_id,
            run_id=run_id,
            collected_at=observed_at,
            findings=tuple(
                replace(
                    item,
                    observed_at=observed_at,
                    evidence=evidence(item.evidence),
                )
                for item in normalized.findings.findings
            ),
        )
        if normalized.findings is not None
        else None
    )
    return _NormalizedEvidence(inventory, activity, findings)


def _receipt_provenance(job: dict[str, Any]) -> dict[str, Any]:
    return {
        "receipt_id": str(job["receipt_id"]),
        "sensor_id": str(job["sensor_id"]),
        "sensor_epoch": int(job["sensor_epoch"]),
        "key_id": str(job["key_id"]),
        "key_version": int(job["key_version"]),
        "source_contract": str(job["source_contract"]),
        "requested_schema_version": str(job["requested_schema_version"]),
        "resolved_schema_version": str(job["resolved_schema_version"]),
        "batch_digest": str(job["batch_digest"]),
        "sequence_start": int(job["sequence_start"]),
        "sequence_end": int(job["sequence_end"]),
        "source_observed_started_at": job["source_observed_started_at"].isoformat(),
        "source_observed_ended_at": job["source_observed_ended_at"].isoformat(),
        "server_received_at": job["server_received_at"].isoformat(),
    }


def _stable_locator(locator: str, root: Path, receipt_id: str) -> str:
    base, separator, fragment = locator.partition("#")
    parsed = urlsplit(base)
    if parsed.scheme != "file":
        raise RuntimeEvidenceWorkerFailure("normalization_failed")
    try:
        relative = Path(unquote(parsed.path)).resolve().relative_to(root.resolve())
    except (OSError, ValueError) as error:
        raise RuntimeEvidenceWorkerFailure("normalization_failed") from error
    suffix = ""
    if separator and fragment.startswith("line=") and fragment[5:].isdigit():
        suffix = f"#line={fragment[5:]}"
    return (
        f"runtime-evidence://receipts/{receipt_id}/"
        f"{quote(relative.as_posix(), safe='/._-')}{suffix}"
    )


def _connection_id(job: dict[str, Any]) -> str:
    return f"runtime-evidence:{job['sensor_id']}:epoch:{int(job['sensor_epoch'])}"


def _coverage_state(normalized: _NormalizedEvidence) -> str:
    states = [
        item.state
        for batch in (
            normalized.inventory,
            normalized.activity,
            normalized.findings,
        )
        if batch is not None
        for item in batch.coverage
    ]
    if any(state is CoverageState.FAILED for state in states):
        return "failed"
    if any(state in {CoverageState.PARTIAL, CoverageState.UNKNOWN} for state in states):
        return "partial"
    if states and all(state is CoverageState.NOT_SUPPORTED for state in states):
        return "unsupported"
    if any(state is CoverageState.NOT_SUPPORTED for state in states):
        return "partial"
    return "complete"
