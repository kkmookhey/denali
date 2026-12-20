"""End-to-end API and PostgreSQL proof for the REG-003 receive boundary."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Request
from fastapi.testclient import TestClient

from denali.api.app import create_app
from denali.api.auth import AuthContext, AuthenticationError, AuthorizationError
from denali.api.runtime_evidence import (
    CanonicalBinding,
    SensorAuthorization,
    canonical_sensor_request,
)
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
from denali.store.db import migrate
from denali.store.repository import PostgresInventoryRepository

DSN = os.environ.get("DENALI_TEST_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="DENALI_TEST_DSN is not set")


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


class Authenticator:
    def __init__(self, alpha_organization: str, beta_organization: str) -> None:
        self.alpha_organization = alpha_organization
        self.beta_organization = beta_organization

    def authenticate(self, request: Request) -> AuthContext:
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        if token == "alpha-admin":
            return AuthContext("user_alpha", self.alpha_organization, "admin")
        if token == "alpha-member":
            return AuthContext("user_member", self.alpha_organization, "member")
        if token == "beta-admin":
            return AuthContext("user_beta", self.beta_organization, "admin")
        if token == "pending":
            raise AuthorizationError("organization membership is pending")
        if token == "missing-org":
            raise AuthorizationError("select an organization to access Denali")
        raise AuthenticationError("invalid session")


class Store:
    def __init__(self) -> None:
        self.objects: dict[str, dict[str, Any]] = {}

    def create_upload(self, **kwargs: Any) -> dict[str, Any]:
        self.objects[kwargs["object_key"]] = {
            "size_bytes": kwargs["size_bytes"],
            "sha256": kwargs["sha256_hex"],
            "content_type": kwargs["content_type"],
        }
        return {
            "url": "https://private-upload.example/presigned",
            "headers": {
                "Content-Type": kwargs["content_type"],
                "Content-Length": str(kwargs["size_bytes"]),
                "x-amz-checksum-sha256": "checksum",
            },
        }

    def inspect_upload(self, **kwargs: Any) -> dict[str, Any]:
        return dict(self.objects[kwargs["object_key"]])

    def delete_object(self, object_key: str) -> None:
        self.objects.pop(object_key, None)


def _sensor_headers(
    *,
    private_key: Ed25519PrivateKey,
    sensor_id: str,
    key_id: str,
    environment: str,
    path: str,
    body: bytes,
    binding: CanonicalBinding,
    nonce: bytes,
) -> dict[str, str]:
    signed_at = datetime.now(UTC).replace(microsecond=0)
    expires_at = signed_at + timedelta(minutes=5)
    nonce_text = _b64url(nonce)
    body_digest = hashlib.sha256(body).hexdigest()
    authorization = SensorAuthorization(
        sensor_id,
        key_id,
        signed_at,
        expires_at,
        nonce_text,
        b"",
    )
    signature = private_key.sign(
        canonical_sensor_request(
            method="POST",
            path=path,
            authorization=authorization,
            environment=environment,
            body_sha256=body_digest,
            binding=binding,
        )
    )
    return {
        "Authorization": (
            f"Denali-Sensor-V1 {sensor_id}.{key_id}."
            f"{int(signed_at.timestamp())}.{int(expires_at.timestamp())}."
            f"{nonce_text}.{_b64url(signature)}"
        ),
        "Content-Type": "application/json",
        "X-Denali-Content-SHA256": body_digest,
    }


def _upload_body() -> tuple[bytes, CanonicalBinding]:
    digest = hashlib.sha256(b"hosted-postgres-archive").hexdigest()
    value = {
        "source_contract": "runtime_sensor",
        "schema_version": "1",
        "content_type": "application/zip",
        "expected_bytes": 4096,
        "batch_digest": digest,
        "sequence_start": 1,
        "sequence_end": 3,
        "observed_started_at": "2026-12-19T18:00:00Z",
        "observed_ended_at": "2026-12-19T18:00:03Z",
    }
    return json.dumps(value, separators=(",", ":")).encode(), CanonicalBinding(
        "runtime_sensor", "1", "1", "3", digest
    )


def _app(
    repository: PostgresInventoryRepository,
    store: Store,
    authenticator: Authenticator,
):
    return create_app(
        repository=repository,
        runtime_evidence_store=store,
        auth_mode="clerk",
        authenticator=authenticator,
        migrate_on_start=False,
    )


def test_hosted_receive_survives_api_replacement_and_preserves_tenant_boundary() -> None:
    assert DSN
    migrate(DSN)
    repository = PostgresInventoryRepository(DSN)
    suffix = uuid.uuid4().hex
    alpha_org = f"org_RuntimeAlpha{suffix}"
    beta_org = f"org_RuntimeBeta{suffix}"
    alpha = repository.resolve_tenant(alpha_org)
    beta = repository.resolve_tenant(beta_org)
    observed_at = datetime.now(UTC)
    beta_workload = AssetRef(
        AssetKind.AI_WORKLOAD, f"eiger-cross-tenant-{suffix}"
    )
    repository.ingest(
        beta,
        InventoryBatch(
            connector_id="fixture.runtime_evidence",
            connection_id=f"fixture:{suffix}",
            run_id=f"runtime-evidence-{suffix}",
            scope_key=f"fixture:{suffix}",
            collected_at=observed_at,
            coverage=(Coverage("runtime", CoverageState.COMPLETE, f"fixture:{suffix}"),),
            assets=(
                AssetAssertion(
                    asset=beta_workload,
                    coverage_plane="runtime",
                    display_name="Other tenant workload",
                    assertion_type=AssertionType.OBSERVED,
                    confidence=1.0,
                    evidence=Evidence(
                        "fixture", f"fixture://{suffix}", observed_at
                    ),
                ),
            ),
        ),
    )
    beta_workload_id = next(
        str(row["id"])
        for row in repository.list_assets(beta)
        if row["natural_key"] == beta_workload.natural_key
    )
    authenticator = Authenticator(alpha_org, beta_org)
    store = Store()
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

    with TestClient(_app(repository, store, authenticator)) as client:
        for token, status in (
            (None, 401),
            ("expired", 401),
            ("pending", 403),
            ("missing-org", 403),
        ):
            headers = {} if token is None else {"Authorization": f"Bearer {token}"}
            assert client.get(
                "/v1/runtime-evidence/sensors", headers=headers
            ).status_code == status
        assert client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer alpha-member"},
            json={
                "display_name": "Eiger",
                "source_contract": "runtime_sensor",
                "expected_cadence_seconds": 60,
            },
        ).status_code == 403
        cross_tenant = client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer alpha-admin"},
            json={
                "display_name": "Cross-tenant attempt",
                "source_contract": "runtime_sensor",
                "expected_cadence_seconds": 60,
                "workload_asset_id": beta_workload_id,
            },
        )
        assert cross_tenant.status_code == 404
        assert cross_tenant.json() == {"detail": "runtime sensor workload is unavailable"}
        assert beta_workload_id not in cross_tenant.text
        enrollment = client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer alpha-admin"},
            json={
                "display_name": "Eiger hosted sensor",
                "source_contract": "runtime_sensor",
                "expected_cadence_seconds": 60,
            },
        )
        assert enrollment.status_code == 201
        token = enrollment.json()["enrollment_token"]
        pending_health = client.get(
            "/v1/runtime-evidence/health",
            headers={"Authorization": "Bearer alpha-member"},
        ).json()
        assert pending_health["summary"]["expected"] == 1
        assert pending_health["summary"]["enrolled"] == 0
        assert pending_health["summary"]["pending_enrollment"] == 1
        assert pending_health["pending_enrollments"][0]["state"] == "pending"
        assert "enrollment_token" not in pending_health["pending_enrollments"][0]
        enrolled = client.post(
            "/v1/runtime-evidence/sensors/enroll",
            headers={
                "Authorization": f"Denali-Enrollment-V1 {token}",
                "Content-Type": "application/json",
            },
            content=json.dumps(
                {"public_key": _b64url(public_key)}, separators=(",", ":")
            ),
        )
        assert enrolled.status_code == 201
        identity = enrolled.json()
        assert identity["environment"] == "denali-prod"
        assert client.post(
            "/v1/runtime-evidence/sensors/enroll",
            headers={
                "Authorization": f"Denali-Enrollment-V1 {token}",
                "Content-Type": "application/json",
            },
            content=json.dumps(
                {"public_key": _b64url(public_key)}, separators=(",", ":")
            ),
        ).status_code == 401

        alpha_roster = client.get(
            "/v1/runtime-evidence/sensors",
            headers={"Authorization": "Bearer alpha-member"},
        ).json()
        assert alpha_roster["count"] == 1
        assert alpha_roster["items"][0]["id"] == identity["sensor_id"]
        assert client.get(
            "/v1/runtime-evidence/sensors",
            headers={"Authorization": "Bearer beta-admin"},
        ).json() == {"items": [], "count": 0}
        alpha_health = client.get(
            "/v1/runtime-evidence/health",
            headers={"Authorization": "Bearer alpha-member"},
        )
        assert alpha_health.status_code == 200
        assert alpha_health.headers["cache-control"] == "no-store"
        assert alpha_health.json()["summary"]["expected"] == 1
        assert alpha_health.json()["summary"]["enrolled"] == 1
        assert alpha_health.json()["summary"]["silent"] == 1
        assert alpha_health.json()["items"][0]["source_health_state"] == "silent"
        beta_health = client.get(
            "/v1/runtime-evidence/health",
            headers={"Authorization": "Bearer beta-admin"},
        ).json()
        assert beta_health["summary"]["enrolled"] == 0
        assert beta_health["items"] == []

        body, binding = _upload_body()
        initiated = client.post(
            "/v1/runtime-evidence/uploads",
            content=body,
            headers=_sensor_headers(
                private_key=private_key,
                sensor_id=identity["sensor_id"],
                key_id=identity["key_id"],
                environment=identity["environment"],
                path="/v1/runtime-evidence/uploads",
                body=body,
                binding=binding,
                nonce=b"a" * 32,
            ),
        )
        assert initiated.status_code == 201
        intent_id = initiated.json()["intent_id"]
        complete_path = f"/v1/runtime-evidence/uploads/{intent_id}/complete"
        completed = client.post(
            complete_path,
            content=body,
            headers=_sensor_headers(
                private_key=private_key,
                sensor_id=identity["sensor_id"],
                key_id=identity["key_id"],
                environment=identity["environment"],
                path=complete_path,
                body=body,
                binding=binding,
                nonce=b"b" * 32,
            ),
        )
        assert completed.status_code == 202
        receipt_id = completed.json()["receipt_id"]
        job_id = completed.json()["job_id"]
        queued_health = client.get(
            "/v1/runtime-evidence/health",
            headers={"Authorization": "Bearer alpha-member"},
        ).json()["items"][0]
        assert queued_health["reporting_state"] == "fresh"
        assert queued_health["pipeline"]["state"] == "normalization_queued"
        assert queued_health["pipeline"]["latest_receipt_id"] == receipt_id
        assert queued_health["coverage_state"] == "unknown"

    # A new API container recovers the committed receipt without the original process state.
    with TestClient(_app(repository, store, authenticator)) as replacement:
        replayed = replacement.post(
            complete_path,
            content=body,
            headers=_sensor_headers(
                private_key=private_key,
                sensor_id=identity["sensor_id"],
                key_id=identity["key_id"],
                environment=identity["environment"],
                path=complete_path,
                body=body,
                binding=binding,
                nonce=b"c" * 32,
            ),
        )
        assert replayed.status_code == 200
        assert replayed.json()["receipt_id"] == receipt_id
        assert replayed.json()["job_id"] == job_id
        assert replayed.json()["replayed"] is True
        disabled = replacement.post(
            f"/v1/runtime-evidence/sensors/{identity['sensor_id']}/disable",
            headers={"Authorization": "Bearer alpha-admin"},
        )
        assert disabled.status_code == 200
        disabled_health = replacement.get(
            "/v1/runtime-evidence/health",
            headers={"Authorization": "Bearer alpha-member"},
        ).json()["items"][0]
        assert disabled_health["reporting_state"] == "disabled"
        assert disabled_health["source_health_state"] == "disabled"
        assert disabled_health["coverage_state"] == "unknown"
        blocked = replacement.post(
            "/v1/runtime-evidence/uploads",
            content=body,
            headers=_sensor_headers(
                private_key=private_key,
                sensor_id=identity["sensor_id"],
                key_id=identity["key_id"],
                environment=identity["environment"],
                path="/v1/runtime-evidence/uploads",
                body=body,
                binding=binding,
                nonce=b"d" * 32,
            ),
        )
        assert blocked.status_code == 401

    assert repository.list_runtime_evidence_receipts(beta, identity["sensor_id"]) == []
    assert repository.runtime_evidence_job_status(beta, job_id) is None
    assert str(
        repository.list_runtime_evidence_receipts(alpha, identity["sensor_id"])[0]["id"]
    ) == receipt_id
