"""Shared, dependency-light runtime evidence sensor protocol primitives.

The hosted receiver and reference senders import this module so the signed wire
envelope cannot drift between client and server implementations.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from datetime import datetime


class RuntimeEvidenceCapacityError(RuntimeError):
    """A server-owned runtime-evidence capacity boundary rejected new work."""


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

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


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
    content_type: str = "application/json"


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
        "content_type": binding.content_type,
        "body_sha256": body_sha256,
        "object_sha256": binding.object_sha256,
    }
    if method != method.upper() or not path.startswith("/v1/") or "?" in path:
        raise ValueError("runtime sensor canonical target is invalid")
    if any("\n" in value or "\r" in value for value in values.values()):
        raise ValueError("runtime sensor canonical value is invalid")
    lines = ["DENALI-SENSOR-REQUEST-V1", *(f"{key}={value}" for key, value in values.items())]
    return ("\n".join(lines) + "\n").encode("ascii")


def b64url_encode(value: bytes) -> str:
    """Encode bytes as canonical unpadded URL-safe base64."""

    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Decode canonical unpadded URL-safe base64."""

    if _B64URL_RE.fullmatch(value) is None or "=" in value:
        raise ValueError("invalid base64url")
    padding = "=" * (-len(value) % 4)
    try:
        decoded = base64.b64decode(value + padding, altchars=b"-_", validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError("invalid base64url") from error
    if b64url_encode(decoded) != value:
        raise ValueError("non-canonical base64url")
    return decoded
