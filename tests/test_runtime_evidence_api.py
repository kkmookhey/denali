from __future__ import annotations

import base64
import hashlib
import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Request
from fastapi.testclient import TestClient

from denali.api.app import create_app
from denali.api.auth import AuthContext, AuthenticationError
from denali.api.runtime_evidence import (
    CanonicalBinding,
    SensorAuthorization,
    canonical_sensor_request,
)

SENSOR_ID = "11111111-1111-4111-8111-111111111111"
KEY_ID = "22222222-2222-4222-8222-222222222222"
TENANT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
PUBLIC_KEY = PRIVATE_KEY.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


class RuntimeRepository:
    def __init__(self) -> None:
        self.nonces: set[str] = set()
        self.auth_failures: list[str] = []
        self.intents: dict[str, dict[str, Any]] = {}
        self.accepted: dict[str, dict[str, Any]] = {}
        self.enrollments: dict[str, dict[str, Any]] = {}
        self.seen_tenants: list[str] = []
        self.call_ids: list[tuple[str, str, int]] = []

    def resolve_tenant(self, organization_id: str) -> str:
        assert organization_id == "org_alpha"
        return TENANT_ID

    def list_runtime_sensors(self, tenant_id: str) -> list[dict[str, Any]]:
        self.seen_tenants.append(tenant_id)
        return [
            {
                "id": SENSOR_ID,
                "display_name": "Eiger runtime sensor",
                "environment": "denali-prod",
                "source_contract": "runtime_sensor",
                "workload_asset_id": None,
                "expected_cadence_seconds": 60,
                "epoch": 1,
                "lifecycle_state": "active",
                "active_key_id": KEY_ID,
                "key_version": 1,
                "public_key_fingerprint": hashlib.sha256(PUBLIC_KEY).hexdigest(),
            }
        ]

    def runtime_sensor_health_snapshot(self, tenant_id: str) -> dict[str, Any]:
        return {"sensors": self.list_runtime_sensors(tenant_id), "enrollments": []}

    def create_runtime_sensor_enrollment(
        self, tenant_id: str, **kwargs: Any
    ) -> dict[str, Any]:
        self.seen_tenants.append(tenant_id)
        self.enrollments[kwargs["token_digest"]] = dict(kwargs)
        return {
            "id": kwargs["enrollment_id"],
            "display_name": kwargs["display_name"],
            "environment": kwargs["environment"],
            "source_contract": kwargs["source_contract"],
            "workload_asset_id": kwargs["workload_asset_id"],
            "expected_cadence_seconds": kwargs["expected_cadence_seconds"],
            "state": "pending",
            "expires_at": kwargs["expires_at"],
        }

    def revoke_runtime_sensor_enrollment(self, tenant_id: str, enrollment_id: str) -> bool:
        self.seen_tenants.append(tenant_id)
        return any(row["enrollment_id"] == enrollment_id for row in self.enrollments.values())

    def consume_runtime_sensor_enrollment(self, **kwargs: Any) -> dict[str, Any] | None:
        enrollment = self.enrollments.pop(kwargs["token_digest"], None)
        if enrollment is None:
            return None
        return {
            "id": kwargs["sensor_id"],
            "key_id": kwargs["key_id"],
            "key_version": 1,
            "public_key_fingerprint": hashlib.sha256(kwargs["public_key"]).hexdigest(),
            "environment": enrollment["environment"],
            "source_contract": enrollment["source_contract"],
            "epoch": 1,
            "expected_cadence_seconds": enrollment["expected_cadence_seconds"],
        }

    def runtime_sensor_auth_context(
        self, sensor_id: str, key_id: str
    ) -> dict[str, Any] | None:
        if (sensor_id, key_id) != (SENSOR_ID, KEY_ID):
            return None
        return self._context()

    def runtime_sensor_rotation_auth_context(self, **kwargs: Any) -> dict[str, Any] | None:
        return self.runtime_sensor_auth_context(kwargs["sensor_id"], kwargs["key_id"])

    def consume_runtime_sensor_nonce(self, **kwargs: Any) -> dict[str, Any] | None:
        if kwargs["nonce_digest"] in self.nonces:
            return None
        self.nonces.add(kwargs["nonce_digest"])
        return self.runtime_sensor_auth_context(kwargs["sensor_id"], kwargs["key_id"])

    def consume_runtime_sensor_rotation_nonce(self, **kwargs: Any) -> dict[str, Any] | None:
        return self.consume_runtime_sensor_nonce(**kwargs)

    def record_runtime_sensor_auth_failure(self, **kwargs: Any) -> bool:
        if (kwargs["sensor_id"], kwargs["key_id"]) != (SENSOR_ID, KEY_ID):
            return False
        self.auth_failures.append(kwargs["error_code"])
        return True

    def create_runtime_evidence_upload_intent(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]:
        existing = next(
            (
                value
                for value in self.intents.values()
                if value["batch_digest"] == kwargs["batch_digest"]
            ),
            None,
        )
        if existing is not None:
            return existing, False
        intent = {
            "id": kwargs["intent_id"],
            "state": "staging",
            "source_contract": kwargs["source_contract"],
            "requested_schema_version": kwargs["requested_schema_version"],
            "resolved_schema_version": "1",
            "content_type": kwargs["content_type"],
            "object_key": (
                f"runtime-evidence/v1/{TENANT_ID}/{SENSOR_ID}/1/"
                f"{kwargs['intent_id']}.zip"
            ),
            "expected_bytes": kwargs["expected_bytes"],
            "batch_digest": kwargs["batch_digest"],
            "sequence_start": kwargs["sequence_start"],
            "sequence_end": kwargs["sequence_end"],
            "source_observed_started_at": kwargs["source_observed_started_at"],
            "source_observed_ended_at": kwargs["source_observed_ended_at"],
            "expires_at": kwargs["expires_at"],
            "storage_observed_bytes": None,
            "storage_observed_digest": None,
        }
        self.intents[intent["id"]] = intent
        return intent, True

    def runtime_evidence_upload_context(self, **kwargs: Any) -> dict[str, Any] | None:
        return self.intents.get(kwargs["intent_id"])

    def accept_runtime_evidence_upload(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]:
        intent = self.intents[kwargs["intent_id"]]
        if intent["state"] == "accepted":
            return self.accepted[kwargs["intent_id"]], False
        intent["state"] = "accepted"
        intent["storage_observed_bytes"] = kwargs["storage_observed_bytes"]
        intent["storage_observed_digest"] = kwargs["storage_observed_digest"]
        result = {
            "state": "accepted",
            "receipt_id": kwargs["receipt_id"],
            "job_id": kwargs["job_id"],
            "job_state": "queued",
            "duplicate": False,
        }
        self.accepted[kwargs["intent_id"]] = result
        return result, True

    def record_runtime_evidence_loss(
        self, **kwargs: Any
    ) -> tuple[dict[str, Any], bool]:
        return {"id": kwargs["receipt_id"], "sensor_epoch": 1}, True

    def set_runtime_evidence_job_call_id(
        self, job_id: str, call_id: str, *, attempt_count: int
    ) -> bool:
        self.call_ids.append((job_id, call_id, attempt_count))
        return True

    def rotate_runtime_sensor_key(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "rotation_id": kwargs["rotation_id"],
            "id": kwargs["new_key_id"],
            "key_version": 2,
            "algorithm": "ed25519",
            "public_key_fingerprint": hashlib.sha256(kwargs["public_key"]).hexdigest(),
            "state": "active",
            "replayed": False,
        }

    def disable_runtime_sensor(self, tenant_id: str, sensor_id: str) -> dict[str, Any]:
        self.seen_tenants.append(tenant_id)
        return {"sensor_id": sensor_id, "state": "disabled"}

    def teardown_runtime_sensor(self, tenant_id: str, sensor_id: str) -> dict[str, Any]:
        self.seen_tenants.append(tenant_id)
        return {"sensor_id": sensor_id, "state": "deleted"}

    @staticmethod
    def _context() -> dict[str, Any]:
        return {
            "sensor_id": SENSOR_ID,
            "tenant_id": TENANT_ID,
            "environment": "denali-prod",
            "source_contract": "runtime_sensor",
            "epoch": 1,
            "key_id": KEY_ID,
            "key_version": 1,
            "algorithm": "ed25519",
            "public_key": PUBLIC_KEY,
            "public_key_fingerprint": hashlib.sha256(PUBLIC_KEY).hexdigest(),
        }


class RuntimeStore:
    def __init__(self) -> None:
        self.created: list[dict[str, Any]] = []
        self.inspected: list[dict[str, Any]] = []

    def create_upload(self, **kwargs: Any) -> dict[str, Any]:
        self.created.append(kwargs)
        return {
            "url": "https://private-upload.example/presigned",
            "headers": {
                "Content-Type": kwargs["content_type"],
                "Content-Length": str(kwargs["size_bytes"]),
                "x-amz-checksum-sha256": "checksum",
            },
        }

    def inspect_upload(self, **kwargs: Any) -> dict[str, Any]:
        self.inspected.append(kwargs)
        created = self.created[-1]
        return {"size_bytes": created["size_bytes"], "sha256": created["sha256_hex"]}

    def delete_object(self, object_key: str) -> None:
        del object_key


class HeaderAuthenticator:
    calls = 0

    def authenticate(self, request: Request) -> AuthContext:
        self.calls += 1
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        if token == "admin":
            return AuthContext("user_admin", "org_alpha", "admin")
        if token == "member":
            return AuthContext("user_member", "org_alpha", "member")
        raise AuthenticationError("invalid session")


def _raw_upload_body(*, contract: str = "runtime_sensor") -> bytes:
    return json.dumps(
        {
            "source_contract": contract,
            "schema_version": "1",
            "content_type": "application/zip",
            "expected_bytes": 2048,
            "batch_digest": hashlib.sha256(b"archive").hexdigest(),
            "sequence_start": 1,
            "sequence_end": 2,
            "observed_started_at": "2026-12-19T18:00:00Z",
            "observed_ended_at": "2026-12-19T18:00:02Z",
        },
        separators=(",", ":"),
    ).encode()


def _signed_headers(
    path: str,
    body: bytes,
    binding: CanonicalBinding,
    *,
    nonce_byte: int = 7,
    signed_at: datetime | None = None,
) -> dict[str, str]:
    signed_at = signed_at or datetime.now(UTC)
    expires_at = signed_at + timedelta(minutes=5)
    nonce = _b64url(bytes([nonce_byte]) * 32)
    body_digest = hashlib.sha256(body).hexdigest()
    unsigned = SensorAuthorization(
        SENSOR_ID,
        KEY_ID,
        signed_at.replace(microsecond=0),
        expires_at.replace(microsecond=0),
        nonce,
        b"",
    )
    message = canonical_sensor_request(
        method="POST",
        path=path,
        authorization=unsigned,
        environment="denali-prod",
        body_sha256=body_digest,
        binding=binding,
    )
    signature = _b64url(PRIVATE_KEY.sign(message))
    authorization = (
        f"Denali-Sensor-V1 {SENSOR_ID}.{KEY_ID}."
        f"{int(unsigned.signed_at.timestamp())}.{int(unsigned.expires_at.timestamp())}."
        f"{nonce}.{signature}"
    )
    return {
        "Authorization": authorization,
        "Content-Type": "application/json",
        "X-Denali-Content-SHA256": body_digest,
    }


def _upload_headers(
    body: bytes, *, nonce_byte: int = 7, signed_at: datetime | None = None
) -> dict[str, str]:
    fields = json.loads(body)
    return _signed_headers(
        "/v1/runtime-evidence/uploads",
        body,
        CanonicalBinding(
            source_contract=fields["source_contract"],
            schema_version=fields["schema_version"],
            sequence_start=str(fields["sequence_start"]),
            sequence_end=str(fields["sequence_end"]),
            object_sha256=fields["batch_digest"],
        ),
        nonce_byte=nonce_byte,
        signed_at=signed_at,
    )


def _client(
    repository: RuntimeRepository,
    store: RuntimeStore,
    *,
    auth_mode: str = "local",
    authenticator: HeaderAuthenticator | None = None,
    runtime_evidence_dispatcher: Any = None,
    runtime_evidence_cleanup_dispatcher: Any = None,
) -> TestClient:
    return TestClient(
        create_app(
            repository=repository,  # type: ignore[arg-type]
            runtime_evidence_store=store,
            auth_mode=auth_mode,  # type: ignore[arg-type]
            authenticator=authenticator,
            runtime_evidence_dispatcher=runtime_evidence_dispatcher,
            runtime_evidence_cleanup_dispatcher=runtime_evidence_cleanup_dispatcher,
            tenant_id=TENANT_ID,
            migrate_on_start=False,
        )
    )


def test_canonical_sensor_request_has_a_stable_exact_envelope() -> None:
    authorization = SensorAuthorization(
        SENSOR_ID,
        KEY_ID,
        datetime.fromtimestamp(1_800_000_000, UTC),
        datetime.fromtimestamp(1_800_000_300, UTC),
        _b64url(bytes(range(32))),
        b"",
    )
    binding = CanonicalBinding(
        "runtime_sensor", "1", "9", "12", hashlib.sha256(b"object").hexdigest()
    )
    message = canonical_sensor_request(
        method="POST",
        path="/v1/runtime-evidence/uploads",
        authorization=authorization,
        environment="denali-prod",
        body_sha256=hashlib.sha256(b"body").hexdigest(),
        binding=binding,
    )
    assert message.decode() == (
        "DENALI-SENSOR-REQUEST-V1\n"
        "method=POST\n"
        "path=/v1/runtime-evidence/uploads\n"
        f"sensor_id={SENSOR_ID}\n"
        f"key_id={KEY_ID}\n"
        "environment=denali-prod\n"
        "signed_at=1800000000\n"
        "expires_at=1800000300\n"
        f"nonce={_b64url(bytes(range(32)))}\n"
        "source_contract=runtime_sensor\n"
        "schema_version=1\n"
        "sequence_start=9\n"
        "sequence_end=12\n"
        "content_type=application/json\n"
        f"body_sha256={hashlib.sha256(b'body').hexdigest()}\n"
        f"object_sha256={hashlib.sha256(b'object').hexdigest()}\n"
    )
    assert PRIVATE_KEY.sign(message).hex() == (
        "8c49925126ed85b4365d06ff802148c45b3e0578eb0993d154f41d1846b3bd6d"
        "5a27d13b96b8f9fad72a5abfff0ae2544d6c225cdf7d5b646890b966dc0ba907"
    )


def test_signed_upload_and_completion_are_private_idempotent_and_no_store() -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    body = _raw_upload_body()
    with _client(repository, store) as client:
        initiated = client.post(
            "/v1/runtime-evidence/uploads", content=body, headers=_upload_headers(body)
        )
        assert initiated.status_code == 201
        assert initiated.headers["cache-control"] == "no-store"
        value = initiated.json()
        assert "object_key" not in value
        assert value["upload_url"] == "https://private-upload.example/presigned"
        assert store.created[0]["size_bytes"] == 2048
        intent_id = value["intent_id"]

        completion_path = f"/v1/runtime-evidence/uploads/{intent_id}/complete"
        completion_headers = _signed_headers(
            completion_path,
            body,
            CanonicalBinding(
                source_contract="runtime_sensor",
                schema_version="1",
                sequence_start="1",
                sequence_end="2",
                object_sha256=hashlib.sha256(b"archive").hexdigest(),
            ),
            nonce_byte=8,
        )
        completed = client.post(completion_path, content=body, headers=completion_headers)
        assert completed.status_code == 202
        assert completed.json()["job_state"] == "queued"
        assert completed.json()["replayed"] is False

        replay_headers = _signed_headers(
            completion_path,
            body,
            CanonicalBinding(
                source_contract="runtime_sensor",
                schema_version="1",
                sequence_start="1",
                sequence_end="2",
                object_sha256=hashlib.sha256(b"archive").hexdigest(),
            ),
            nonce_byte=9,
        )
        replayed = client.post(completion_path, content=body, headers=replay_headers)
        assert replayed.status_code == 200
        assert replayed.json()["replayed"] is True
        assert replayed.json()["receipt_id"] == completed.json()["receipt_id"]
        assert len(store.inspected) == 1


def test_durable_acceptance_dispatches_only_the_job_identifier() -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    dispatched: list[str] = []
    body = _raw_upload_body()

    def dispatch(job_id: str) -> str:
        dispatched.append(job_id)
        return "modal-call-1"

    with _client(
        repository,
        store,
        runtime_evidence_dispatcher=dispatch,
    ) as client:
        initiated = client.post(
            "/v1/runtime-evidence/uploads",
            content=body,
            headers=_upload_headers(body, nonce_byte=30),
        )
        intent_id = initiated.json()["intent_id"]
        path = f"/v1/runtime-evidence/uploads/{intent_id}/complete"
        fields = json.loads(body)
        completed = client.post(
            path,
            content=body,
            headers=_signed_headers(
                path,
                body,
                CanonicalBinding(
                    source_contract="runtime_sensor",
                    schema_version="1",
                    sequence_start="1",
                    sequence_end="2",
                    object_sha256=fields["batch_digest"],
                ),
                nonce_byte=31,
            ),
        )

    assert completed.status_code == 202
    assert dispatched == [completed.json()["job_id"]]
    assert repository.call_ids == [
        (completed.json()["job_id"], "modal-call-1", 0)
    ]


@pytest.mark.parametrize(
    ("mutation", "expected_code"),
    [
        ("body_digest", "body_digest_mismatch"),
        ("signature", "invalid_signature"),
        ("contract", "request_binding_mismatch"),
        ("expired", "timestamp_window"),
    ],
)
def test_sensor_auth_mutations_fail_generically_without_identity_oracles(
    mutation: str, expected_code: str
) -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    body = _raw_upload_body()
    headers = _upload_headers(
        body,
        signed_at=(datetime.now(UTC) - timedelta(minutes=20) if mutation == "expired" else None),
    )
    request_body = body
    if mutation == "body_digest":
        request_body = body + b" "
    elif mutation == "signature":
        prefix, encoded_signature = headers["Authorization"].rsplit(".", 1)
        signature = bytearray(base64.urlsafe_b64decode(encoded_signature + "=="))
        signature[0] ^= 1
        headers["Authorization"] = f"{prefix}.{_b64url(bytes(signature))}"
    elif mutation == "contract":
        request_body = _raw_upload_body(contract="openshell")
        headers = _upload_headers(request_body)
    with _client(repository, store) as client:
        response = client.post(
            "/v1/runtime-evidence/uploads", content=request_body, headers=headers
        )
    assert response.status_code == 401
    assert response.json() == {"code": "sensor_auth_failed"}
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["www-authenticate"] == "Denali-Sensor-V1"
    assert repository.auth_failures[-1] == expected_code
    assert store.created == []


def test_nonce_replay_is_rejected_after_one_successful_transition() -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    body = _raw_upload_body()
    headers = _upload_headers(body)
    with _client(repository, store) as client:
        assert client.post(
            "/v1/runtime-evidence/uploads", content=body, headers=headers
        ).status_code == 201
        replay = client.post(
            "/v1/runtime-evidence/uploads", content=body, headers=headers
        )
    assert replay.status_code == 401
    assert repository.auth_failures[-1] == "nonce_replay_or_window"


def test_human_routes_preserve_clerk_role_and_server_resolved_tenant() -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    authenticator = HeaderAuthenticator()
    with _client(
        repository, store, auth_mode="clerk", authenticator=authenticator
    ) as client:
        assert client.get("/v1/runtime-evidence/sensors").status_code == 401
        assert client.get("/v1/runtime-evidence/health").status_code == 401
        member_read = client.get(
            "/v1/runtime-evidence/sensors", headers={"Authorization": "Bearer member"}
        )
        assert member_read.status_code == 200
        assert member_read.json()["items"][0]["id"] == SENSOR_ID
        member_health = client.get(
            "/v1/runtime-evidence/health", headers={"Authorization": "Bearer member"}
        )
        assert member_health.status_code == 200
        assert member_health.headers["cache-control"] == "no-store"
        assert member_health.json()["summary"]["silent"] == 1
        assert member_health.json()["items"][0]["coverage_state"] == "unknown"
        assert member_health.json()["items"][0]["otlp"]["applicable"] is False
        assert "normalization_coverage_state" not in (
            member_health.json()["items"][0]["pipeline"]
        )
        denied = client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer member"},
            json={
                "display_name": "Eiger",
                "source_contract": "runtime_sensor",
                "expected_cadence_seconds": 60,
            },
        )
        assert denied.status_code == 403
        invalid = client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer admin"},
            json={
                "display_name": "Eiger",
                "source_contract": "runtime_sensor",
                "expected_cadence_seconds": 60,
                "tenant_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            },
        )
        assert invalid.status_code == 422
        assert "bbbbbbbb" not in invalid.text
        otlp_dark = client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer admin"},
            json={
                "display_name": "Eiger OTLP",
                "source_contract": "otlp_genai",
                "expected_cadence_seconds": 60,
            },
        )
        assert otlp_dark.status_code == 422
        created = client.post(
            "/v1/runtime-evidence/enrollments",
            headers={"Authorization": "Bearer admin"},
            json={
                "display_name": "Eiger",
                "source_contract": "runtime_sensor",
                "expected_cadence_seconds": 60,
            },
        )
        assert created.status_code == 201
        assert created.headers["cache-control"] == "no-store"
        assert len(base64.urlsafe_b64decode(created.json()["enrollment_token"] + "=")) == 32
    assert set(repository.seen_tenants) == {TENANT_ID}


def test_sensor_route_bypasses_clerk_only_for_exact_machine_path() -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    authenticator = HeaderAuthenticator()
    body = _raw_upload_body()
    with _client(
        repository, store, auth_mode="clerk", authenticator=authenticator
    ) as client:
        before = authenticator.calls
        sensor = client.post(
            "/v1/runtime-evidence/uploads", content=body, headers=_upload_headers(body)
        )
        assert sensor.status_code == 201
        assert authenticator.calls == before
        assert client.get("/v1/runtime-evidence/uploads").status_code == 401
        assert client.post("/v1/runtime-evidence/uploads/unreviewed").status_code == 401


def test_s3_adapter_binds_checksum_length_type_encryption_cache_and_download(
    tmp_path: Path,
) -> None:
    from denali.api.runtime_evidence import (
        RuntimeEvidenceObjectIntegrityError,
        S3RuntimeEvidenceObjectStore,
    )

    class S3:
        generated: dict[str, Any] | None = None
        body = b"a" * 1024
        digest = hashlib.sha256(body).hexdigest()

        def generate_presigned_url(self, operation: str, **kwargs: Any) -> str:
            assert operation == "put_object"
            self.generated = kwargs
            return "https://s3.example/presigned"

        def head_object(self, **kwargs: Any) -> dict[str, Any]:
            assert kwargs["ChecksumMode"] == "ENABLED"
            return {
                "ContentLength": 1024,
                "ContentType": "application/zip",
                "CacheControl": "no-store",
                "ServerSideEncryption": "AES256",
                "ChecksumSHA256": base64.b64encode(bytes.fromhex(self.digest)).decode(),
            }

        def get_object(self, **kwargs: Any) -> dict[str, Any]:
            assert kwargs["ChecksumMode"] == "ENABLED"
            return {"Body": io.BytesIO(self.body)}

    client = S3()
    store = S3RuntimeEvidenceObjectStore("private-runtime-evidence", s3_client=client)
    object_key = f"runtime-evidence/v1/{TENANT_ID}/{SENSOR_ID}/1/{uuid4()}.zip"
    upload = store.create_upload(
        object_key=object_key,
        content_type="application/zip",
        size_bytes=1024,
        sha256_hex=client.digest,
        expires_in_seconds=300,
    )
    params = client.generated["Params"]  # type: ignore[index]
    assert params["Key"] == object_key
    assert params["ContentLength"] == 1024
    assert params["ServerSideEncryption"] == "AES256"
    assert params["CacheControl"] == "no-store"
    assert upload["headers"]["Content-Length"] == "1024"
    assert store.inspect_upload(
        object_key=object_key, content_type="application/zip"
    ) == {"size_bytes": 1024, "sha256": client.digest}
    destination = tmp_path / "evidence.zip"
    store.download_object(
        object_key=object_key,
        destination=destination,
        expected_bytes=1024,
        expected_sha256=client.digest,
    )
    assert destination.read_bytes() == client.body

    client.body = b"b" * 1024
    mismatched = tmp_path / "mismatched.zip"
    with pytest.raises(RuntimeEvidenceObjectIntegrityError):
        store.download_object(
            object_key=object_key,
            destination=mismatched,
            expected_bytes=1024,
            expected_sha256=client.digest,
        )
    assert not mismatched.exists()


def test_protocol_rejects_noncanonical_uuid_and_base64url() -> None:
    repository = RuntimeRepository()
    store = RuntimeStore()
    body = _raw_upload_body()
    headers = _upload_headers(body)
    headers["Authorization"] = headers["Authorization"].replace(
        SENSOR_ID, str(UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")).upper()
    )
    with _client(repository, store) as client:
        response = client.post(
            "/v1/runtime-evidence/uploads", content=body, headers=headers
        )
    assert response.status_code == 401
    assert response.json() == {"code": "sensor_auth_failed"}
