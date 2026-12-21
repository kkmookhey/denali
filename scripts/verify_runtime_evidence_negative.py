#!/usr/bin/env python3
"""Run a closed, development-only negative matrix against the OTLP receiver.

This verifier is deliberately separate from Denali's positive OTLP sender.  It
loads an already-enrolled, dedicated sensor identity, generates only the fixed
requests below, and writes a redacted owner-only evidence file.  It cannot be
pointed at production or supplied with an arbitrary path, header, or payload.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import stat
import sys
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from denali.runtime_evidence_protocol import (
    CanonicalBinding,
    SensorAuthorization,
    b64url_encode,
    canonical_sensor_request,
)
from denali.runtime_evidence_sender import (
    SenderIdentity,
    SenderStateError,
    SenderStateStore,
    normalize_api_origin,
)

ACKNOWLEDGEMENT = "DEDICATED-OTLP-NEGATIVE-SENSOR"
OTLP_PATH = "/v1/runtime-evidence/otlp/v1/traces"
OTLP_CONTENT_TYPE = "application/x-protobuf"
DEVELOPMENT_WEB_ORIGIN = "https://denali-dev.transilience.cloud"
NEGATIVE_SEQUENCE = 8_888_888_888_888_888_001
MAX_RESPONSE_BYTES = 16 * 1024
MALFORMED_CANARY = b"\x80DENALI_RUNTIME_NEGATIVE_NON_ECHO_V1"

_PRODUCTION_MARKERS = frozenset({"production", "denali-prod", "denali-production"})
_DEPLOYMENT_ENVIRONMENT_KEYS = (
    "DENALI_DEPLOYMENT_ENVIRONMENT",
    "DENALI_DEPLOYMENT_APP",
    "DENALI_MODAL_APP_NAME",
    "MODAL_ENVIRONMENT",
    "VERCEL_ENV",
)
_SAFE_ERROR_CODES = frozenset(
    {
        "invalid_payload",
        "invalid_request_binding",
        "sensor_auth_failed",
        "unsupported_media_type",
    }
)


class NegativeVerifierError(RuntimeError):
    """A bounded verifier failure that contains no remote or request material."""

    def __init__(self, code: str, *, case: str | None = None):
        super().__init__(code)
        self.code = code
        self.case = case


@dataclass(frozen=True, slots=True)
class CaseResult:
    name: str
    expected_statuses: tuple[int, ...]
    observed_statuses: tuple[int, ...]
    outcome: str


@dataclass(frozen=True, slots=True)
class _SignedRequest:
    path: str
    query: str
    body: bytes
    headers: dict[str, str]


@dataclass(frozen=True, slots=True)
class _Case:
    name: str
    expected_statuses: tuple[int, ...]
    expected_codes: tuple[str | None, ...]
    requests: tuple[_SignedRequest, ...]


def _target_class(identity: SenderIdentity, values: Mapping[str, str]) -> str:
    """Validate the complete execution fence before any network request occurs."""

    if identity.source_contract != "otlp_genai":
        raise NegativeVerifierError("negative_verifier_contract_refused")
    try:
        if (
            str(UUID(identity.sensor_id)) != identity.sensor_id
            or str(UUID(identity.key_id)) != identity.key_id
            or normalize_api_origin(identity.api_origin) != identity.api_origin
        ):
            raise ValueError
    except (ValueError, RuntimeError) as error:
        raise NegativeVerifierError("negative_verifier_identity_refused") from error
    for key in _DEPLOYMENT_ENVIRONMENT_KEYS:
        if values.get(key, "").strip().lower() in _PRODUCTION_MARKERS:
            raise NegativeVerifierError("negative_verifier_production_refused")

    parsed = urlsplit(identity.api_origin)
    local = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    if local and parsed.scheme == "http" and identity.environment in {
        "denali-dev",
        "development",
        "local",
    }:
        return "local"
    if (
        identity.api_origin == DEVELOPMENT_WEB_ORIGIN
        and identity.environment == "denali-dev"
    ):
        return "development"
    raise NegativeVerifierError("negative_verifier_target_refused")


def _authorization_headers(
    identity: SenderIdentity,
    private_key: Ed25519PrivateKey,
    *,
    body: bytes,
    now: datetime,
    nonce: bytes,
    canonical_environment: str | None = None,
    claimed_body_sha256: str | None = None,
    canonical_source_contract: str = "otlp_genai",
    tamper_signature: bool = False,
    expired: bool = False,
) -> dict[str, str]:
    if len(nonce) != 32:
        raise NegativeVerifierError("negative_verifier_nonce_failed")
    signed_at = now.astimezone(UTC).replace(microsecond=0)
    if expired:
        signed_at -= timedelta(minutes=10)
    expires_at = signed_at + timedelta(minutes=5)
    encoded_nonce = b64url_encode(nonce)
    body_sha256 = claimed_body_sha256 or hashlib.sha256(body).hexdigest()
    unsigned = SensorAuthorization(
        sensor_id=identity.sensor_id,
        key_id=identity.key_id,
        signed_at=signed_at,
        expires_at=expires_at,
        nonce=encoded_nonce,
        signature=b"",
    )
    message = canonical_sensor_request(
        method="POST",
        path=OTLP_PATH,
        authorization=unsigned,
        environment=canonical_environment or identity.environment,
        body_sha256=body_sha256,
        binding=CanonicalBinding(
            source_contract=canonical_source_contract,
            schema_version="1",
            sequence_start=str(NEGATIVE_SEQUENCE),
            sequence_end=str(NEGATIVE_SEQUENCE),
            content_type=OTLP_CONTENT_TYPE,
        ),
    )
    signature = bytearray(private_key.sign(message))
    if tamper_signature:
        signature[0] ^= 1
    authorization = (
        "Denali-Sensor-V1 "
        f"{identity.sensor_id}.{identity.key_id}."
        f"{int(signed_at.timestamp())}.{int(expires_at.timestamp())}."
        f"{encoded_nonce}.{b64url_encode(bytes(signature))}"
    )
    return {
        "Authorization": authorization,
        "Cache-Control": "no-store",
        "Content-Encoding": "identity",
        "Content-Type": OTLP_CONTENT_TYPE,
        "X-Denali-Content-SHA256": body_sha256,
        "X-Denali-Schema-Version": "1",
        "X-Denali-Sequence-Start": str(NEGATIVE_SEQUENCE),
        "X-Denali-Sequence-End": str(NEGATIVE_SEQUENCE),
    }


def _request(
    identity: SenderIdentity,
    private_key: Ed25519PrivateKey,
    *,
    now: datetime,
    nonce: bytes,
    body: bytes = b"",
    query: str = "",
    canonical_environment: str | None = None,
    claimed_body_sha256: str | None = None,
    canonical_source_contract: str = "otlp_genai",
    tamper_signature: bool = False,
    expired: bool = False,
    media_type: str | None = None,
    schema_version: str | None = None,
) -> _SignedRequest:
    headers = _authorization_headers(
        identity,
        private_key,
        body=body,
        now=now,
        nonce=nonce,
        canonical_environment=canonical_environment,
        claimed_body_sha256=claimed_body_sha256,
        canonical_source_contract=canonical_source_contract,
        tamper_signature=tamper_signature,
        expired=expired,
    )
    if media_type is not None:
        headers["Content-Type"] = media_type
    if schema_version is not None:
        headers["X-Denali-Schema-Version"] = schema_version
    return _SignedRequest(OTLP_PATH, query, body, headers)


def _cases(
    identity: SenderIdentity,
    private_key: Ed25519PrivateKey,
    *,
    now: datetime,
    nonce_factory: Callable[[], bytes],
) -> tuple[_Case, ...]:
    replay = _request(
        identity, private_key, now=now, nonce=nonce_factory()
    )
    return (
        _Case(
            "valid_empty_baseline",
            (200,),
            (None,),
            (_request(identity, private_key, now=now, nonce=nonce_factory()),),
        ),
        _Case(
            "same_nonce_replay",
            (200, 401),
            (None, "sensor_auth_failed"),
            (replay, replay),
        ),
        _Case(
            "tampered_signature",
            (401,),
            ("sensor_auth_failed",),
            (
                _request(
                    identity,
                    private_key,
                    now=now,
                    nonce=nonce_factory(),
                    tamper_signature=True,
                ),
            ),
        ),
        _Case(
            "expired_signature",
            (401,),
            ("sensor_auth_failed",),
            (
                _request(
                    identity,
                    private_key,
                    now=now,
                    nonce=nonce_factory(),
                    expired=True,
                ),
            ),
        ),
        _Case(
            "wrong_environment_binding",
            (401,),
            ("sensor_auth_failed",),
            (
                _request(
                    identity,
                    private_key,
                    now=now,
                    nonce=nonce_factory(),
                    canonical_environment="denali-negative-mismatch",
                ),
            ),
        ),
        _Case(
            "wrong_source_binding",
            (401,),
            ("sensor_auth_failed",),
            (
                _request(
                    identity,
                    private_key,
                    now=now,
                    nonce=nonce_factory(),
                    canonical_source_contract="agent_beacon",
                ),
            ),
        ),
        _Case(
            "body_digest_mismatch",
            (401,),
            ("sensor_auth_failed",),
            (
                _request(
                    identity,
                    private_key,
                    now=now,
                    nonce=nonce_factory(),
                    body=b"\x80",
                    claimed_body_sha256=hashlib.sha256(b"").hexdigest(),
                ),
            ),
        ),
        _Case(
            "tenant_selector_refused",
            (400,),
            ("invalid_request_binding",),
            (
                _request(
                    identity,
                    private_key,
                    now=now,
                    nonce=nonce_factory(),
                    query="?tenant_id=00000000-0000-4000-8000-000000000000",
                ),
            ),
        ),
        _Case(
            "unsupported_schema",
            (400,),
            ("invalid_request_binding",),
            (
                _request(
                    identity,
                    private_key,
                    now=now,
                    nonce=nonce_factory(),
                    schema_version="2",
                ),
            ),
        ),
        _Case(
            "unsupported_media_type",
            (415,),
            ("unsupported_media_type",),
            (
                _request(
                    identity,
                    private_key,
                    now=now,
                    nonce=nonce_factory(),
                    media_type="application/json",
                ),
            ),
        ),
        _Case(
            "malformed_protobuf_non_echo",
            (400,),
            ("invalid_payload",),
            (
                _request(
                    identity,
                    private_key,
                    now=now,
                    nonce=nonce_factory(),
                    body=MALFORMED_CANARY,
                ),
            ),
        ),
    )


def _bounded_error_code(response: httpx.Response) -> str | None:
    if len(response.content) > MAX_RESPONSE_BYTES:
        raise NegativeVerifierError("negative_verifier_response_refused")
    if not response.content:
        return None
    try:
        value = response.json()
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise NegativeVerifierError("negative_verifier_response_refused") from error
    if not isinstance(value, dict) or set(value) != {"code"}:
        raise NegativeVerifierError("negative_verifier_response_refused")
    code = value.get("code")
    if code not in _SAFE_ERROR_CODES:
        raise NegativeVerifierError("negative_verifier_response_refused")
    return str(code)


def _validate_response(
    response: httpx.Response,
    *,
    expected_status: int,
    expected_code: str | None,
) -> None:
    if MALFORMED_CANARY in response.content:
        raise NegativeVerifierError("negative_verifier_response_echoed_content")
    if response.status_code != expected_status:
        raise NegativeVerifierError("negative_verifier_case_failed")
    if response.headers.get("cache-control") != "no-store":
        raise NegativeVerifierError("negative_verifier_case_failed")
    code = _bounded_error_code(response)
    if code != expected_code:
        raise NegativeVerifierError("negative_verifier_case_failed")
    if expected_status == 200:
        if (
            response.content
            or response.headers.get("content-type", "").split(";", 1)[0]
            != OTLP_CONTENT_TYPE
            or response.headers.get("x-denali-replayed") != "false"
            or "x-denali-receipt-id" in response.headers
            or "x-denali-job-id" in response.headers
        ):
            raise NegativeVerifierError("negative_verifier_case_failed")
    elif {"x-denali-receipt-id", "x-denali-job-id"}.intersection(response.headers):
        raise NegativeVerifierError("negative_verifier_case_failed")


def run_verifier(
    identity: SenderIdentity,
    private_key: Ed25519PrivateKey,
    *,
    expected_sensor_id: str,
    acknowledgement: str,
    client: httpx.Client,
    values: Mapping[str, str] | None = None,
    now: datetime | None = None,
    nonce_factory: Callable[[], bytes] | None = None,
) -> dict[str, Any]:
    """Run the fixed matrix and return only evidence safe for an operator file."""

    target_class = _target_class(identity, os.environ if values is None else values)
    if expected_sensor_id != identity.sensor_id:
        raise NegativeVerifierError("negative_verifier_sensor_refused")
    if acknowledgement != ACKNOWLEDGEMENT:
        raise NegativeVerifierError("negative_verifier_acknowledgement_required")
    observed_at = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    next_nonce = nonce_factory or (lambda: secrets.token_bytes(32))
    results: list[CaseResult] = []
    for case in _cases(
        identity, private_key, now=observed_at, nonce_factory=next_nonce
    ):
        statuses: list[int] = []
        try:
            for request, expected_status, expected_code in zip(
                case.requests,
                case.expected_statuses,
                case.expected_codes,
                strict=True,
            ):
                response = client.post(
                    identity.api_origin + "/api" + request.path + request.query,
                    headers=request.headers,
                    content=request.body,
                )
                statuses.append(response.status_code)
                _validate_response(
                    response,
                    expected_status=expected_status,
                    expected_code=expected_code,
                )
        except httpx.HTTPError as error:
            results.append(
                CaseResult(case.name, case.expected_statuses, tuple(statuses), "transport_failed")
            )
            failure = NegativeVerifierError(
                "negative_verifier_transport_failed", case=case.name
            )
            raise NegativeVerifierRunError(failure, _evidence(
                identity, target_class, observed_at, results, passed=False
            )) from error
        except NegativeVerifierError as error:
            results.append(
                CaseResult(case.name, case.expected_statuses, tuple(statuses), "failed")
            )
            failure = NegativeVerifierError(error.code, case=case.name)
            raise NegativeVerifierRunError(failure, _evidence(
                identity, target_class, observed_at, results, passed=False
            )) from error
        results.append(CaseResult(case.name, case.expected_statuses, tuple(statuses), "passed"))
    return _evidence(identity, target_class, observed_at, results, passed=True)


class NegativeVerifierRunError(NegativeVerifierError):
    """A verifier failure paired with already-redacted partial evidence."""

    def __init__(self, error: NegativeVerifierError, evidence: dict[str, Any]):
        super().__init__(error.code, case=error.case)
        self.evidence = evidence


def _evidence(
    identity: SenderIdentity,
    target_class: str,
    observed_at: datetime,
    results: list[CaseResult],
    *,
    passed: bool,
) -> dict[str, Any]:
    return {
        "version": 1,
        "run_id": str(uuid4()),
        "observed_at": observed_at.isoformat().replace("+00:00", "Z"),
        "target_class": target_class,
        "environment": identity.environment,
        "source_contract": identity.source_contract,
        "sensor_id": identity.sensor_id,
        "sensor_epoch": identity.sensor_epoch,
        "passed": passed,
        "cases": [asdict(result) for result in results],
        "acceptance_claim": "none",
    }


def write_evidence(path: Path, evidence: Mapping[str, Any]) -> None:
    """Create a new owner-only evidence file without following the final symlink."""

    parent = path.expanduser().absolute().parent
    if not parent.is_dir():
        raise NegativeVerifierError("negative_verifier_evidence_parent_refused")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path.expanduser().absolute(), flags, 0o600)
    except OSError as error:
        raise NegativeVerifierError("negative_verifier_evidence_file_refused") from error
    try:
        os.fchmod(descriptor, stat.S_IRUSR | stat.S_IWUSR)
        raw = json.dumps(
            evidence,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii") + b"\n"
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(descriptor)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--expected-sensor-id", required=True)
    parser.add_argument("--evidence-out", type=Path, required=True)
    parser.add_argument("--acknowledge", required=True, metavar=ACKNOWLEDGEMENT)
    return parser


def main(arguments: list[str] | None = None) -> int:
    options = _parser().parse_args(arguments)
    try:
        if options.evidence_out.expanduser().absolute().exists():
            raise NegativeVerifierError("negative_verifier_evidence_file_refused")
        identity, private_key = SenderStateStore(options.state_dir).load_identity()
        with httpx.Client(
            follow_redirects=False,
            timeout=httpx.Timeout(15.0),
        ) as client:
            try:
                evidence = run_verifier(
                    identity,
                    private_key,
                    expected_sensor_id=options.expected_sensor_id,
                    acknowledgement=options.acknowledge,
                    client=client,
                )
            except NegativeVerifierRunError as error:
                write_evidence(options.evidence_out, error.evidence)
                raise
        write_evidence(options.evidence_out, evidence)
    except NegativeVerifierError as error:
        label = error.case or "preflight"
        print(f"{label}: {error.code}", file=sys.stderr)
        return 2
    except (OSError, SenderStateError):
        print("preflight: negative_verifier_state_refused", file=sys.stderr)
        return 2
    print("negative_verifier_passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
