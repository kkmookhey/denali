"""Tenant-bound, replay-resistant hosted runtime evidence receive protocol."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, Protocol
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from starlette.concurrency import run_in_threadpool

from denali.runtime_sensor_health import build_runtime_sensor_health

logger = logging.getLogger(__name__)

MAX_CONTROL_BODY_BYTES = 16 * 1024
MAX_ARCHIVE_BYTES = 262_144_000
UPLOAD_INTENT_TTL_SECONDS = 600
UPLOAD_URL_MAX_TTL_SECONDS = 600
ENROLLMENT_MAX_TTL_SECONDS = 900
SENSOR_AUTH_MAX_CLOCK_SKEW_SECONDS = 300
SENSOR_AUTH_MAX_TTL_SECONDS = 600

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_AUTH_RE = re.compile(
    r"^Denali-Sensor-V1 "
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\."
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\."
    r"([0-9]{10})\.([0-9]{10})\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{86})$"
)
_ENROLLMENT_AUTH_RE = re.compile(r"^Denali-Enrollment-V1 ([A-Za-z0-9_-]{43})$")
_OBJECT_KEY_RE = re.compile(
    r"^runtime-evidence/v1/[0-9a-f-]{36}/[0-9a-f-]{36}/[1-9][0-9]*/"
    r"[0-9a-f-]{36}\.zip$"
)
RUNTIME_EVIDENCE_LOSS_REASONS = frozenset(
    {
        "buffer_overflow",
        "local_storage_unavailable",
        "policy_filtered",
        "sender_shutdown",
        "source_unavailable",
        "telemetry_interrupted",
    }
)
_LOSS_REASONS = Literal[
    "buffer_overflow",
    "local_storage_unavailable",
    "policy_filtered",
    "sender_shutdown",
    "source_unavailable",
    "telemetry_interrupted",
]


class RuntimeEvidenceObjectIntegrityError(RuntimeError):
    """The staged object no longer matches its immutable accepted receipt."""


class RuntimeEvidenceRepository(Protocol):
    def create_runtime_sensor_enrollment(self, tenant_id: str, **kwargs: Any) -> dict[str, Any]: ...

    def revoke_runtime_sensor_enrollment(self, tenant_id: str, enrollment_id: str) -> bool: ...

    def consume_runtime_sensor_enrollment(self, **kwargs: Any) -> dict[str, Any] | None: ...

    def runtime_sensor_auth_context(self, sensor_id: str, key_id: str) -> dict[str, Any] | None: ...

    def runtime_sensor_rotation_auth_context(self, **kwargs: Any) -> dict[str, Any] | None: ...

    def consume_runtime_sensor_nonce(self, **kwargs: Any) -> dict[str, Any] | None: ...

    def consume_runtime_sensor_rotation_nonce(self, **kwargs: Any) -> dict[str, Any] | None: ...

    def record_runtime_sensor_auth_failure(self, **kwargs: Any) -> bool: ...

    def list_runtime_sensors(self, tenant_id: str) -> list[dict[str, Any]]: ...

    def runtime_sensor_health_snapshot(self, tenant_id: str) -> dict[str, Any]: ...

    def rotate_runtime_sensor_key(self, **kwargs: Any) -> dict[str, Any] | None: ...

    def disable_runtime_sensor(self, tenant_id: str, sensor_id: str) -> dict[str, Any] | None: ...

    def teardown_runtime_sensor(self, tenant_id: str, sensor_id: str) -> dict[str, Any] | None: ...

    def create_runtime_evidence_upload_intent(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]: ...

    def runtime_evidence_upload_context(self, **kwargs: Any) -> dict[str, Any] | None: ...

    def accept_runtime_evidence_upload(self, **kwargs: Any) -> tuple[dict[str, Any], bool]: ...

    def record_runtime_evidence_loss(self, **kwargs: Any) -> tuple[dict[str, Any], bool]: ...

    def set_runtime_evidence_job_call_id(
        self, job_id: str, call_id: str, *, attempt_count: int
    ) -> bool: ...


class RuntimeEvidenceObjectStore(Protocol):
    def create_upload(
        self,
        *,
        object_key: str,
        content_type: str,
        size_bytes: int,
        sha256_hex: str,
        expires_in_seconds: int,
    ) -> dict[str, Any]: ...

    def inspect_upload(self, *, object_key: str, content_type: str) -> dict[str, Any]: ...

    def download_object(
        self,
        *,
        object_key: str,
        destination: Path,
        expected_bytes: int,
        expected_sha256: str,
    ) -> None: ...

    def delete_object(self, object_key: str) -> None: ...


class S3RuntimeEvidenceObjectStore:
    """Private checksum-bound storage for transient runtime evidence archives."""

    def __init__(self, bucket_name: str, *, s3_client: Any | None = None):
        if not bucket_name.strip():
            raise ValueError("runtime evidence bucket must not be blank")
        self._bucket_name = bucket_name
        self._s3_client = s3_client or _default_s3_client()

    def create_upload(
        self,
        *,
        object_key: str,
        content_type: str,
        size_bytes: int,
        sha256_hex: str,
        expires_in_seconds: int,
    ) -> dict[str, Any]:
        _validate_object_key(object_key)
        if content_type != "application/zip":
            raise ValueError("runtime evidence archive type is unsupported")
        if type(size_bytes) is not int or not 1 <= size_bytes <= MAX_ARCHIVE_BYTES:
            raise ValueError("runtime evidence archive size is invalid")
        if _SHA256_RE.fullmatch(sha256_hex) is None:
            raise ValueError("runtime evidence checksum is invalid")
        if not 60 <= expires_in_seconds <= UPLOAD_URL_MAX_TTL_SECONDS:
            raise ValueError("runtime evidence upload lifetime is invalid")
        checksum = base64.b64encode(bytes.fromhex(sha256_hex)).decode("ascii")
        headers = {
            "Content-Type": content_type,
            "Content-Length": str(size_bytes),
            "Cache-Control": "no-store",
            "x-amz-server-side-encryption": "AES256",
            "x-amz-checksum-sha256": checksum,
        }
        url = self._s3_client.generate_presigned_url(
            "put_object",
            Params={
                "Bucket": self._bucket_name,
                "Key": object_key,
                "ContentType": content_type,
                "ContentLength": size_bytes,
                "CacheControl": "no-store",
                "ServerSideEncryption": "AES256",
                "ChecksumSHA256": checksum,
            },
            ExpiresIn=expires_in_seconds,
        )
        return {"url": url, "headers": headers}

    def inspect_upload(self, *, object_key: str, content_type: str) -> dict[str, Any]:
        _validate_object_key(object_key)
        response = self._s3_client.head_object(
            Bucket=self._bucket_name,
            Key=object_key,
            ChecksumMode="ENABLED",
        )
        checksum = response.get("ChecksumSHA256")
        try:
            digest = base64.b64decode(checksum, validate=True).hex()
        except (TypeError, ValueError) as error:
            raise ValueError("runtime evidence storage checksum is unavailable") from error
        if (
            response.get("ContentType") != content_type
            or response.get("CacheControl") != "no-store"
            or response.get("ServerSideEncryption") != "AES256"
            or _SHA256_RE.fullmatch(digest) is None
        ):
            raise ValueError("runtime evidence storage metadata is invalid")
        size_bytes = response.get("ContentLength")
        if type(size_bytes) is not int or not 0 <= size_bytes <= MAX_ARCHIVE_BYTES:
            raise ValueError("runtime evidence storage size is invalid")
        return {"size_bytes": size_bytes, "sha256": digest}

    def download_object(
        self,
        *,
        object_key: str,
        destination: Path,
        expected_bytes: int,
        expected_sha256: str,
    ) -> None:
        """Stream one accepted object to a private worker file and verify it again."""

        _validate_object_key(object_key)
        if type(expected_bytes) is not int or not 1 <= expected_bytes <= MAX_ARCHIVE_BYTES:
            raise ValueError("runtime evidence archive size is invalid")
        if _SHA256_RE.fullmatch(expected_sha256) is None:
            raise ValueError("runtime evidence checksum is invalid")
        response = self._s3_client.get_object(
            Bucket=self._bucket_name,
            Key=object_key,
            ChecksumMode="ENABLED",
        )
        stream = response["Body"]
        digest = hashlib.sha256()
        size = 0
        try:
            with destination.open("xb") as output:
                while chunk := stream.read(1024 * 1024):
                    size += len(chunk)
                    if size > expected_bytes:
                        raise RuntimeEvidenceObjectIntegrityError(
                            "runtime evidence object exceeds its accepted size"
                        )
                    digest.update(chunk)
                    output.write(chunk)
        except Exception:
            destination.unlink(missing_ok=True)
            raise
        finally:
            close = getattr(stream, "close", None)
            if callable(close):
                close()
        if size != expected_bytes or digest.hexdigest() != expected_sha256:
            destination.unlink(missing_ok=True)
            raise RuntimeEvidenceObjectIntegrityError(
                "runtime evidence object differs from its accepted receipt"
            )

    def delete_object(self, object_key: str) -> None:
        _validate_object_key(object_key)
        self._s3_client.delete_object(Bucket=self._bucket_name, Key=object_key)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EnrollmentCreate(_StrictModel):
    display_name: str = Field(min_length=1, max_length=120)
    source_contract: Literal["openshell", "runtime_sensor"]
    expected_cadence_seconds: int = Field(strict=True, ge=10, le=86_400)
    workload_asset_id: UUID | None = None
    expires_in_seconds: int = Field(
        default=900, strict=True, ge=60, le=ENROLLMENT_MAX_TTL_SECONDS
    )

    @field_validator("display_name")
    @classmethod
    def clean_display_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("display name is blank")
        return cleaned


class PublicKeyBody(_StrictModel):
    public_key: str = Field(min_length=43, max_length=43)


class UploadIntentBody(_StrictModel):
    source_contract: Literal["openshell", "runtime_sensor"]
    schema_version: Literal["1"]
    content_type: Literal["application/zip"]
    expected_bytes: int = Field(strict=True, ge=1, le=MAX_ARCHIVE_BYTES)
    batch_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    sequence_start: int = Field(strict=True, ge=1, le=9_223_372_036_854_775_806)
    sequence_end: int = Field(strict=True, ge=1, le=9_223_372_036_854_775_806)
    observed_started_at: datetime
    observed_ended_at: datetime

    @model_validator(mode="after")
    def validate_interval(self) -> UploadIntentBody:
        if self.sequence_end < self.sequence_start:
            raise ValueError("sequence interval is reversed")
        if self.observed_started_at.tzinfo is None or self.observed_ended_at.tzinfo is None:
            raise ValueError("observation timestamps require timezones")
        if self.observed_ended_at < self.observed_started_at:
            raise ValueError("observation interval is reversed")
        return self


class UploadCompletionBody(UploadIntentBody):
    pass


class LossReceiptBody(_StrictModel):
    source_contract: Literal["openshell", "runtime_sensor"]
    schema_version: Literal["1"]
    sequence_start: int = Field(strict=True, ge=1, le=9_223_372_036_854_775_806)
    sequence_end: int = Field(strict=True, ge=1, le=9_223_372_036_854_775_806)
    loss_reason: _LOSS_REASONS

    @model_validator(mode="after")
    def validate_sequence(self) -> LossReceiptBody:
        if self.sequence_end < self.sequence_start:
            raise ValueError("sequence interval is reversed")
        return self


class SensorRotationBody(PublicKeyBody):
    rotation_id: UUID


@dataclass(frozen=True)
class SensorAuthorization:
    sensor_id: str
    key_id: str
    signed_at: datetime
    expires_at: datetime
    nonce: str
    signature: bytes


@dataclass(frozen=True)
class CanonicalBinding:
    source_contract: str
    schema_version: str = "-"
    sequence_start: str = "-"
    sequence_end: str = "-"
    object_sha256: str = "-"


def canonical_sensor_request(
    *,
    method: str,
    path: str,
    authorization: SensorAuthorization,
    environment: str,
    body_sha256: str,
    binding: CanonicalBinding,
) -> bytes:
    """Return the exact version-1 LF-delimited Ed25519 signing envelope."""

    values = {
        "method": method,
        "path": path,
        "sensor_id": authorization.sensor_id,
        "key_id": authorization.key_id,
        "environment": environment,
        "signed_at": str(int(authorization.signed_at.timestamp())),
        "expires_at": str(int(authorization.expires_at.timestamp())),
        "nonce": authorization.nonce,
        "source_contract": binding.source_contract,
        "schema_version": binding.schema_version,
        "sequence_start": binding.sequence_start,
        "sequence_end": binding.sequence_end,
        "content_type": "application/json",
        "body_sha256": body_sha256,
        "object_sha256": binding.object_sha256,
    }
    if method != method.upper() or not path.startswith("/v1/") or "?" in path:
        raise ValueError("runtime sensor canonical target is invalid")
    if any("\n" in value or "\r" in value for value in values.values()):
        raise ValueError("runtime sensor canonical value is invalid")
    lines = ["DENALI-SENSOR-REQUEST-V1", *(f"{key}={value}" for key, value in values.items())]
    return ("\n".join(lines) + "\n").encode("ascii")


def register_runtime_evidence_routes(app: FastAPI) -> None:
    @app.get("/v1/runtime-evidence/sensors")
    async def list_sensors(request: Request) -> dict[str, Any]:
        repository, tenant_id = _human_context(request)
        rows = await run_in_threadpool(repository.list_runtime_sensors, tenant_id)
        return {"items": [_sensor_projection(row) for row in rows], "count": len(rows)}

    @app.get("/v1/runtime-evidence/health")
    async def sensor_health(request: Request) -> JSONResponse:
        repository, tenant_id = _human_context(request)
        snapshot = await run_in_threadpool(
            repository.runtime_sensor_health_snapshot, tenant_id
        )
        return _json_response(200, build_runtime_sensor_health(snapshot))

    @app.post("/v1/runtime-evidence/enrollments", status_code=201)
    async def create_enrollment(request: Request, body: EnrollmentCreate) -> JSONResponse:
        repository, tenant_id = _human_context(request)
        identity = getattr(request.state, "denali_auth", None)
        created_by = identity.user_id if identity is not None else "local-admin"
        environment = str(request.app.state.deployment_execution.environment)
        token = _b64url_encode(secrets.token_bytes(32))
        token_digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        expires_at = datetime.now(UTC) + timedelta(seconds=body.expires_in_seconds)
        try:
            row = await run_in_threadpool(
                repository.create_runtime_sensor_enrollment,
                tenant_id,
                enrollment_id=str(uuid4()),
                token_digest=token_digest,
                display_name=body.display_name,
                environment=environment,
                source_contract=body.source_contract,
                workload_asset_id=(
                    str(body.workload_asset_id) if body.workload_asset_id else None
                ),
                expected_cadence_seconds=body.expected_cadence_seconds,
                created_by=created_by,
                expires_at=expires_at,
            )
        except ValueError as error:
            # A missing, inactive, or cross-tenant workload has one indistinguishable result.
            raise HTTPException(
                status_code=404, detail="runtime sensor workload is unavailable"
            ) from error
        response = {**row, "enrollment_token": token}
        return _json_response(201, response)

    @app.delete("/v1/runtime-evidence/enrollments/{enrollment_id}", status_code=204)
    async def revoke_enrollment(request: Request, enrollment_id: UUID) -> JSONResponse:
        repository, tenant_id = _human_context(request)
        revoked = await run_in_threadpool(
            repository.revoke_runtime_sensor_enrollment, tenant_id, str(enrollment_id)
        )
        if not revoked:
            raise HTTPException(status_code=404, detail="runtime sensor enrollment not found")
        return JSONResponse(status_code=204, content=None, headers={"Cache-Control": "no-store"})

    @app.post("/v1/runtime-evidence/sensors/{sensor_id}/keys")
    async def admin_rotate_sensor_key(
        request: Request, sensor_id: UUID, body: PublicKeyBody
    ) -> JSONResponse:
        repository, tenant_id = _human_context(request)
        public_key = _decode_public_key(body.public_key)
        idempotency_key = request.headers.get("Idempotency-Key", "")
        if re.fullmatch(r"[A-Za-z0-9_-]{8,128}", idempotency_key) is None:
            raise HTTPException(status_code=422, detail="valid Idempotency-Key is required")
        rotation_id = str(
            uuid5(
                NAMESPACE_URL,
                f"denali:runtime-sensor-admin-rotation:{tenant_id}:{sensor_id}:{idempotency_key}",
            )
        )
        try:
            result = await run_in_threadpool(
                repository.rotate_runtime_sensor_key,
                sensor_id=str(sensor_id),
                tenant_id=tenant_id,
                rotation_id=rotation_id,
                new_key_id=str(uuid4()),
                public_key=public_key,
            )
        except ValueError as error:
            raise HTTPException(
                status_code=409, detail="runtime sensor rotation conflicts"
            ) from error
        if result is None:
            raise HTTPException(status_code=404, detail="runtime sensor not found")
        return _json_response(200, _rotation_projection(result))

    @app.post("/v1/runtime-evidence/sensors/{sensor_id}/disable")
    async def disable_sensor(request: Request, sensor_id: UUID) -> JSONResponse:
        repository, tenant_id = _human_context(request)
        result = await run_in_threadpool(
            repository.disable_runtime_sensor, tenant_id, str(sensor_id)
        )
        if result is None:
            raise HTTPException(status_code=404, detail="runtime sensor not found")
        return _json_response(200, {"sensor_id": result["sensor_id"], "state": "disabled"})

    @app.delete("/v1/runtime-evidence/sensors/{sensor_id}")
    async def delete_sensor(request: Request, sensor_id: UUID) -> JSONResponse:
        repository, tenant_id = _human_context(request)
        result = await run_in_threadpool(
            repository.teardown_runtime_sensor, tenant_id, str(sensor_id)
        )
        if result is None:
            raise HTTPException(status_code=404, detail="runtime sensor not found")
        return _json_response(200, {"sensor_id": result["sensor_id"], "state": "deleted"})

    @app.post("/v1/runtime-evidence/sensors/enroll")
    async def enroll_sensor(request: Request) -> JSONResponse:
        repository = _repository(request)
        raw, body = await _control_body(request, PublicKeyBody)
        del raw
        token_digest = _enrollment_token_digest(request)
        public_key = _decode_public_key(body.public_key)
        result = await run_in_threadpool(
            repository.consume_runtime_sensor_enrollment,
            token_digest=token_digest,
            sensor_id=str(uuid4()),
            key_id=str(uuid4()),
            public_key=public_key,
        )
        if result is None:
            return _sensor_auth_failure("Denali-Enrollment-V1")
        return _json_response(
            201,
            {
                "sensor_id": result["id"],
                "key_id": result["key_id"],
                "key_version": result["key_version"],
                "public_key_fingerprint": result["public_key_fingerprint"],
                "environment": result["environment"],
                "source_contract": result["source_contract"],
                "sensor_epoch": result["epoch"],
                "expected_cadence_seconds": result["expected_cadence_seconds"],
            },
        )

    @app.post("/v1/runtime-evidence/uploads")
    async def initiate_upload(request: Request) -> JSONResponse:
        repository = _repository(request)
        raw, body = await _control_body(request, UploadIntentBody)
        auth, context = await _authenticate_sensor(
            request,
            repository,
            raw,
            CanonicalBinding(
                source_contract=body.source_contract,
                schema_version=body.schema_version,
                sequence_start=str(body.sequence_start),
                sequence_end=str(body.sequence_end),
                object_sha256=body.batch_digest,
            ),
        )
        if body.source_contract != context["source_contract"]:
            return await _binding_failure(repository, auth)
        expires_at = datetime.now(UTC) + timedelta(seconds=UPLOAD_INTENT_TTL_SECONDS)
        try:
            intent, created = await run_in_threadpool(
                repository.create_runtime_evidence_upload_intent,
                sensor_id=auth.sensor_id,
                key_id=auth.key_id,
                intent_id=str(uuid4()),
                source_contract=body.source_contract,
                requested_schema_version=body.schema_version,
                content_type=body.content_type,
                expected_bytes=body.expected_bytes,
                batch_digest=body.batch_digest,
                sequence_start=body.sequence_start,
                sequence_end=body.sequence_end,
                source_observed_started_at=body.observed_started_at,
                source_observed_ended_at=body.observed_ended_at,
                expires_at=expires_at,
            )
        except ValueError as error:
            return _sensor_conflict(str(error))
        if intent["state"] == "accepted":
            return _json_response(
                200,
                {
                    "state": "accepted",
                    "receipt_id": intent["receipt_id"],
                    "replayed": True,
                },
            )
        store = _object_store(request)
        remaining = min(
            UPLOAD_URL_MAX_TTL_SECONDS,
            int((intent["expires_at"] - datetime.now(UTC)).total_seconds()),
        )
        if remaining < 60:
            return _sensor_conflict("runtime evidence upload is expiring")
        try:
            upload = await run_in_threadpool(
                store.create_upload,
                object_key=str(intent["object_key"]),
                content_type=str(intent["content_type"]),
                size_bytes=int(intent["expected_bytes"]),
                sha256_hex=str(intent["batch_digest"]),
                expires_in_seconds=remaining,
            )
        except Exception:
            return _json_response(503, {"code": "runtime_evidence_storage_unavailable"})
        return _json_response(
            201 if created else 200,
            {
                "state": "staging",
                "intent_id": intent["id"],
                "expires_at": intent["expires_at"],
                "upload_url": upload["url"],
                "required_headers": upload["headers"],
                "replayed": not created,
            },
        )

    @app.post("/v1/runtime-evidence/uploads/{intent_id}/complete")
    async def complete_upload(request: Request, intent_id: UUID) -> JSONResponse:
        repository = _repository(request)
        raw, body = await _control_body(request, UploadCompletionBody)
        auth, context = await _authenticate_sensor(
            request,
            repository,
            raw,
            CanonicalBinding(
                source_contract=body.source_contract,
                schema_version=body.schema_version,
                sequence_start=str(body.sequence_start),
                sequence_end=str(body.sequence_end),
                object_sha256=body.batch_digest,
            ),
        )
        if body.source_contract != context["source_contract"]:
            return await _binding_failure(repository, auth)
        intent = await run_in_threadpool(
            repository.runtime_evidence_upload_context,
            sensor_id=auth.sensor_id,
            key_id=auth.key_id,
            intent_id=str(intent_id),
        )
        if intent is None or not _completion_matches(intent, body):
            return _sensor_conflict("runtime evidence upload is unavailable")
        if intent["state"] == "accepted":
            observed = {
                "size_bytes": int(intent["storage_observed_bytes"]),
                "sha256": str(intent["storage_observed_digest"]),
            }
        else:
            store = _object_store(request)
            try:
                observed = await run_in_threadpool(
                    store.inspect_upload,
                    object_key=str(intent["object_key"]),
                    content_type=str(intent["content_type"]),
                )
            except Exception:
                return _json_response(409, {"code": "runtime_evidence_upload_unavailable"})
        try:
            result, created = await run_in_threadpool(
                repository.accept_runtime_evidence_upload,
                sensor_id=auth.sensor_id,
                key_id=auth.key_id,
                intent_id=str(intent_id),
                receipt_id=str(uuid4()),
                job_id=str(uuid4()),
                storage_observed_bytes=observed["size_bytes"],
                storage_observed_digest=observed["sha256"],
            )
        except ValueError:
            return _sensor_conflict("runtime evidence upload is unavailable")
        if result.get("state") == "accepted" and result.get("job_state") == "queued":
            await _dispatch_normalization_job(request, repository, result)
        cleanup_job_id = result.get("cleanup_job_id")
        if cleanup_job_id is not None:
            await _dispatch_cleanup_job(request, str(cleanup_job_id))
        status_code = 409 if result["state"] == "rejected" else (202 if created else 200)
        return _json_response(
            status_code,
            {
                "state": result["state"],
                "receipt_id": result.get("receipt_id"),
                "job_id": result.get("job_id"),
                "job_state": result.get("job_state", "queued" if created else None),
                "duplicate": bool(result.get("duplicate", False)),
                "replayed": not created,
                "rejection_code": result.get("rejection_code"),
            },
        )

    @app.post("/v1/runtime-evidence/losses")
    async def record_loss(request: Request) -> JSONResponse:
        repository = _repository(request)
        raw, body = await _control_body(request, LossReceiptBody)
        auth, context = await _authenticate_sensor(
            request,
            repository,
            raw,
            CanonicalBinding(
                source_contract=body.source_contract,
                schema_version=body.schema_version,
                sequence_start=str(body.sequence_start),
                sequence_end=str(body.sequence_end),
            ),
        )
        if body.source_contract != context["source_contract"]:
            return await _binding_failure(repository, auth)
        try:
            result, created = await run_in_threadpool(
                repository.record_runtime_evidence_loss,
                sensor_id=auth.sensor_id,
                key_id=auth.key_id,
                receipt_id=str(uuid4()),
                requested_schema_version=body.schema_version,
                sequence_start=body.sequence_start,
                sequence_end=body.sequence_end,
                loss_reason=body.loss_reason,
            )
        except ValueError:
            return _sensor_conflict("runtime evidence loss receipt conflicts")
        return _json_response(
            201 if created else 200,
            {
                "state": "recorded",
                "receipt_id": result["id"],
                "sensor_epoch": result["sensor_epoch"],
                "replayed": not created,
            },
        )

    @app.post("/v1/runtime-evidence/sensors/{sensor_id}/key-rotations")
    async def rotate_sensor_key(request: Request, sensor_id: UUID) -> JSONResponse:
        repository = _repository(request)
        raw, body = await _control_body(request, SensorRotationBody)
        public_key = _decode_public_key(body.public_key)
        fingerprint = hashlib.sha256(public_key).hexdigest()
        auth, _context = await _authenticate_sensor(
            request,
            repository,
            raw,
            CanonicalBinding(source_contract="-"),
            rotation_id=str(body.rotation_id),
            rotation_fingerprint=fingerprint,
        )
        if str(sensor_id) != auth.sensor_id:
            return _binding_failure(repository, auth)
        try:
            result = await run_in_threadpool(
                repository.rotate_runtime_sensor_key,
                sensor_id=auth.sensor_id,
                current_key_id=auth.key_id,
                rotation_id=str(body.rotation_id),
                new_key_id=str(uuid4()),
                public_key=public_key,
            )
        except ValueError:
            return _sensor_conflict("runtime sensor rotation conflicts")
        if result is None:
            return _sensor_auth_failure("Denali-Sensor-V1")
        return _json_response(200, _rotation_projection(result))


async def _control_body(request: Request, model: type[_StrictModel]) -> tuple[bytes, Any]:
    if request.query_params:
        raise HTTPException(status_code=422, detail="unsupported query parameter")
    if request.headers.get("content-type", "") != "application/json":
        raise HTTPException(status_code=415, detail="application/json is required")
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > MAX_CONTROL_BODY_BYTES:
                raise HTTPException(status_code=413, detail="runtime evidence request is too large")
        except ValueError as error:
            raise HTTPException(status_code=400, detail="invalid content length") from error
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_CONTROL_BODY_BYTES:
            raise HTTPException(status_code=413, detail="runtime evidence request is too large")
        raw.extend(chunk)
    request._body = bytes(raw)
    try:
        value = json.loads(raw)
        parsed = model.model_validate(value)
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError):
        raise HTTPException(status_code=422, detail="invalid runtime evidence request") from None
    return bytes(raw), parsed


async def _authenticate_sensor(
    request: Request,
    repository: RuntimeEvidenceRepository,
    raw_body: bytes,
    binding: CanonicalBinding,
    *,
    rotation_id: str | None = None,
    rotation_fingerprint: str | None = None,
) -> tuple[SensorAuthorization, dict[str, Any]]:
    auth = _parse_sensor_authorization(request.headers.get("authorization", ""))
    if auth is None:
        raise _SensorAuthFailure
    claimed_body_digest = request.headers.get("x-denali-content-sha256", "")
    actual_body_digest = hashlib.sha256(raw_body).hexdigest()
    if claimed_body_digest != actual_body_digest:
        await _record_auth_failure(repository, auth, "body_digest_mismatch")
        raise _SensorAuthFailure
    if rotation_id is not None and rotation_fingerprint is not None:
        context = await run_in_threadpool(
            repository.runtime_sensor_rotation_auth_context,
            sensor_id=auth.sensor_id,
            key_id=auth.key_id,
            rotation_id=rotation_id,
            new_public_key_fingerprint=rotation_fingerprint,
        )
    else:
        context = await run_in_threadpool(
            repository.runtime_sensor_auth_context, auth.sensor_id, auth.key_id
        )
    if context is None:
        raise _SensorAuthFailure
    message = canonical_sensor_request(
        method=request.method,
        path=request.url.path,
        authorization=auth,
        environment=str(context["environment"]),
        body_sha256=claimed_body_digest,
        binding=(
            CanonicalBinding(
                source_contract=str(context["source_contract"]),
                schema_version=binding.schema_version,
                sequence_start=binding.sequence_start,
                sequence_end=binding.sequence_end,
                object_sha256=binding.object_sha256,
            )
            if binding.source_contract == "-"
            else binding
        ),
    )
    try:
        Ed25519PublicKey.from_public_bytes(bytes(context["public_key"])).verify(
            auth.signature, message
        )
    except (InvalidSignature, ValueError):
        await _record_auth_failure(repository, auth, "invalid_signature")
        raise _SensorAuthFailure from None
    now = datetime.now(UTC)
    if (
        auth.signed_at < now - timedelta(seconds=SENSOR_AUTH_MAX_CLOCK_SKEW_SECONDS)
        or auth.signed_at > now + timedelta(seconds=SENSOR_AUTH_MAX_CLOCK_SKEW_SECONDS)
        or auth.expires_at <= now
        or auth.expires_at > auth.signed_at + timedelta(seconds=SENSOR_AUTH_MAX_TTL_SECONDS)
    ):
        await _record_auth_failure(repository, auth, "timestamp_window")
        raise _SensorAuthFailure
    nonce_digest = hashlib.sha256(auth.nonce.encode("ascii")).hexdigest()
    if rotation_id is not None and rotation_fingerprint is not None:
        consumed = await run_in_threadpool(
            repository.consume_runtime_sensor_rotation_nonce,
            sensor_id=auth.sensor_id,
            key_id=auth.key_id,
            rotation_id=rotation_id,
            new_public_key_fingerprint=rotation_fingerprint,
            nonce_digest=nonce_digest,
            signed_at=auth.signed_at,
            expires_at=auth.expires_at,
        )
    else:
        consumed = await run_in_threadpool(
            repository.consume_runtime_sensor_nonce,
            sensor_id=auth.sensor_id,
            key_id=auth.key_id,
            nonce_digest=nonce_digest,
            signed_at=auth.signed_at,
            expires_at=auth.expires_at,
        )
    if consumed is None:
        await _record_auth_failure(repository, auth, "nonce_replay_or_window")
        raise _SensorAuthFailure
    return auth, context


class _SensorAuthFailure(Exception):
    pass


def install_runtime_evidence_exception_handler(app: FastAPI) -> None:
    @app.exception_handler(_SensorAuthFailure)
    async def sensor_auth_failure_handler(
        request: Request, error: _SensorAuthFailure
    ) -> JSONResponse:
        del request, error
        return _sensor_auth_failure("Denali-Sensor-V1")


def _parse_sensor_authorization(value: str) -> SensorAuthorization | None:
    match = _AUTH_RE.fullmatch(value)
    if match is None:
        return None
    sensor_id, key_id, signed_at, expires_at, nonce, signature = match.groups()
    try:
        if str(UUID(sensor_id)) != sensor_id or str(UUID(key_id)) != key_id:
            return None
        nonce_bytes = _b64url_decode(nonce)
        signature_bytes = _b64url_decode(signature)
        if len(nonce_bytes) != 32 or len(signature_bytes) != 64:
            return None
        return SensorAuthorization(
            sensor_id=sensor_id,
            key_id=key_id,
            signed_at=datetime.fromtimestamp(int(signed_at), UTC),
            expires_at=datetime.fromtimestamp(int(expires_at), UTC),
            nonce=nonce,
            signature=signature_bytes,
        )
    except (OverflowError, ValueError):
        return None


def _enrollment_token_digest(request: Request) -> str:
    match = _ENROLLMENT_AUTH_RE.fullmatch(request.headers.get("authorization", ""))
    if match is None:
        raise _SensorAuthFailure
    token = match.group(1)
    try:
        if len(_b64url_decode(token)) != 32:
            raise _SensorAuthFailure
    except ValueError:
        raise _SensorAuthFailure from None
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _human_context(request: Request) -> tuple[RuntimeEvidenceRepository, str]:
    repository = _repository(request)
    if request.app.state.auth_mode == "clerk":
        tenant_id = getattr(request.state, "denali_tenant_id", None)
        if tenant_id is None:
            raise HTTPException(status_code=401, detail="authentication required")
        return repository, str(tenant_id)
    return repository, str(request.app.state.tenant_id)


def _repository(request: Request) -> RuntimeEvidenceRepository:
    repository = request.app.state.repository
    if repository is None:
        raise HTTPException(status_code=503, detail="Denali storage is not configured")
    return repository


def _object_store(request: Request) -> RuntimeEvidenceObjectStore:
    store = request.app.state.runtime_evidence_store
    if store is None:
        raise HTTPException(status_code=503, detail="runtime evidence storage is unavailable")
    return store


async def _dispatch_normalization_job(
    request: Request,
    repository: RuntimeEvidenceRepository,
    result: dict[str, Any],
) -> None:
    dispatcher = getattr(request.app.state, "runtime_evidence_dispatcher", None)
    job_id = result.get("job_id")
    if dispatcher is None or job_id is None:
        return
    try:
        call_id = await run_in_threadpool(dispatcher, str(job_id))
        if call_id:
            await run_in_threadpool(
                repository.set_runtime_evidence_job_call_id,
                str(job_id),
                str(call_id),
                attempt_count=int(result.get("job_attempt_count", 0)),
            )
    except Exception as error:
        logger.error(
            "runtime evidence normalization dispatch deferred (%s)",
            type(error).__name__,
            extra={
                "job_id": str(job_id),
                "receipt_id": str(result.get("receipt_id", "")),
                "sensor_id": str(result.get("sensor_id", "")),
            },
            exc_info=False,
        )


async def _dispatch_cleanup_job(request: Request, job_id: str) -> None:
    dispatcher = getattr(request.app.state, "runtime_evidence_cleanup_dispatcher", None)
    if dispatcher is None:
        return
    try:
        await run_in_threadpool(dispatcher, job_id)
    except Exception as error:
        logger.error(
            "runtime evidence cleanup dispatch deferred (%s)",
            type(error).__name__,
            extra={"job_id": job_id},
            exc_info=False,
        )


def runtime_evidence_store_from_environment() -> RuntimeEvidenceObjectStore | None:
    bucket = os.environ.get("DENALI_RUNTIME_EVIDENCE_BUCKET", "").strip()
    return S3RuntimeEvidenceObjectStore(bucket) if bucket else None


async def _record_auth_failure(
    repository: RuntimeEvidenceRepository, auth: SensorAuthorization, error_code: str
) -> None:
    await run_in_threadpool(
        repository.record_runtime_sensor_auth_failure,
        sensor_id=auth.sensor_id,
        key_id=auth.key_id,
        error_code=error_code,
    )


async def _binding_failure(
    repository: RuntimeEvidenceRepository, auth: SensorAuthorization
) -> JSONResponse:
    # The authenticated key exists, so recording this bounded code creates no identity oracle.
    await run_in_threadpool(
        repository.record_runtime_sensor_auth_failure,
        sensor_id=auth.sensor_id,
        key_id=auth.key_id,
        error_code="request_binding_mismatch",
    )
    return _sensor_auth_failure("Denali-Sensor-V1")


def _completion_matches(intent: dict[str, Any], body: UploadCompletionBody) -> bool:
    return (
        intent["source_contract"] == body.source_contract
        and intent["requested_schema_version"] == body.schema_version
        and intent["content_type"] == body.content_type
        and int(intent["expected_bytes"]) == body.expected_bytes
        and intent["batch_digest"] == body.batch_digest
        and int(intent["sequence_start"]) == body.sequence_start
        and int(intent["sequence_end"]) == body.sequence_end
        and intent["source_observed_started_at"] == body.observed_started_at
        and intent["source_observed_ended_at"] == body.observed_ended_at
    )


def _sensor_projection(row: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "id",
        "display_name",
        "environment",
        "source_contract",
        "workload_asset_id",
        "expected_cadence_seconds",
        "epoch",
        "lifecycle_state",
        "created_at",
        "updated_at",
        "schema_rejection_count",
        "last_schema_rejection_at",
        "last_unsupported_schema_version",
        "auth_failure_count",
        "last_auth_failure_at",
        "last_auth_failure_code",
        "active_key_id",
        "key_version",
        "public_key_fingerprint",
        "highest_contiguous_sequence",
        "highest_accepted_sequence",
        "accepted_count",
        "duplicate_count",
        "contradiction_count",
        "loss_count",
        "last_accepted_at",
        "last_normalized_at",
    )
    return {key: row.get(key) for key in keys}


def _rotation_projection(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "rotation_id": result["rotation_id"],
        "key_id": result["id"],
        "key_version": result["key_version"],
        "algorithm": result["algorithm"],
        "public_key_fingerprint": result["public_key_fingerprint"],
        "state": result["state"],
        "replayed": bool(result["replayed"]),
    }


def _sensor_auth_failure(scheme: str) -> JSONResponse:
    return JSONResponse(
        status_code=401,
        content={"code": "sensor_auth_failed"},
        headers={"WWW-Authenticate": scheme, "Cache-Control": "no-store"},
    )


def _sensor_conflict(detail: str) -> JSONResponse:
    del detail
    return _json_response(409, {"code": "runtime_evidence_conflict"})


def _json_response(status_code: int, value: Any) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=jsonable_encoder(value, exclude_none=True),
        headers={"Cache-Control": "no-store"},
    )


def _decode_public_key(value: str) -> bytes:
    try:
        decoded = _b64url_decode(value)
    except ValueError as error:
        raise HTTPException(status_code=422, detail="invalid runtime sensor public key") from error
    if len(decoded) != 32:
        raise HTTPException(status_code=422, detail="invalid runtime sensor public key")
    return decoded


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    if _B64URL_RE.fullmatch(value) is None or "=" in value:
        raise ValueError("invalid base64url")
    padding = "=" * (-len(value) % 4)
    try:
        decoded = base64.b64decode(value + padding, altchars=b"-_", validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError("invalid base64url") from error
    if _b64url_encode(decoded) != value:
        raise ValueError("non-canonical base64url")
    return decoded


def _validate_object_key(object_key: str) -> None:
    if _OBJECT_KEY_RE.fullmatch(object_key) is None:
        raise ValueError("runtime evidence object key is invalid")
    parts = object_key.split("/")
    if str(UUID(parts[2])) != parts[2] or str(UUID(parts[3])) != parts[3]:
        raise ValueError("runtime evidence object key is invalid")
    if str(UUID(parts[5].removesuffix(".zip"))) != parts[5].removesuffix(".zip"):
        raise ValueError("runtime evidence object key is invalid")


def _default_s3_client() -> Any:
    import boto3

    return boto3.client("s3")
