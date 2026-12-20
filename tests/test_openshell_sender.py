from __future__ import annotations

import base64
import hashlib
import json
import os
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from denali.connectors.openshell import OpenShellConnector
from denali.openshell_sender import OpenShellSenderError, prepare_openshell_archive
from denali.runtime_evidence_protocol import (
    CanonicalBinding,
    SensorAuthorization,
    b64url_decode,
    b64url_encode,
    canonical_sensor_request,
)
from denali.runtime_evidence_sender import (
    RuntimeEvidenceSpool,
    SenderStateStore,
    canonical_json,
    enroll_sender,
)

SENSOR_ID = "11111111-1111-4111-8111-111111111111"
KEY_ID = "22222222-2222-4222-8222-222222222222"
TOKEN = b64url_encode(bytes(range(32)))
NOW = datetime(2026, 12, 20, 2, 0, tzinfo=UTC)
PRIVATE_CANARY = "RAW_PRIVATE_CANARY_DO_NOT_SEND"


def _write_bundle(root: Path, *, private_policy: bool = False) -> Path:
    root.mkdir(parents=True)
    policy = {
        "version": 1,
        "network_policies": {
            "crm": {
                "binaries": [{"path": "/usr/bin/curl"}],
                "endpoints": [
                    {
                        "host": "api.example.test",
                        "port": 443,
                        "protocol": "rest",
                        "enforcement": "enforce",
                        "credential_binding": {"type": "bearer"},
                        "rules": [{"allow": {"method": "GET"}}],
                    }
                ],
            }
        },
    }
    if private_policy:
        policy["network_policies"]["crm"]["token"] = PRIVATE_CANARY
    for name in ("declared-policy.yaml", "effective-policy.yaml", "boundary-policy.yaml"):
        import yaml

        (root / name).write_text(yaml.safe_dump(policy), encoding="utf-8")
    prover = {
        "schema_version": 1,
        "prover_version": "0.1.2",
        "check": "boundary",
        "coverage": {
            "domains": ["filesystem", "network_l4", "network_rest", "process", "landlock"]
        },
        "result": "within_boundary",
        "exit_code": 0,
        "inputs": {
            "candidate": "effective-policy.yaml",
            "boundary": "boundary-policy.yaml",
        },
        "counterexample": None,
        "reason": PRIVATE_CANARY,
    }
    (root / "prover.json").write_text(json.dumps(prover), encoding="utf-8")
    event = {
        "category_uid": 4,
        "category_name": "Network Activity",
        "class_uid": 4002,
        "class_name": "HTTP Activity",
        "activity_id": 3,
        "activity_name": "Get",
        "severity_id": 1,
        "severity": "Informational",
        "time": 1_795_000_000_000,
        "container": {"uid": "sandbox-123", "name": "private workload name"},
        "metadata": {
            "uid": "event-http-1",
            "version": "1.8.0",
            "product": {
                "name": "OpenShell Sandbox Supervisor",
                "vendor_name": "NVIDIA",
                "version": "0.1.2",
            },
        },
        "action": "Allowed",
        "status": "Success",
        "status_detail": PRIVATE_CANARY,
        "dst_endpoint": {"domain": "api.example.test", "port": 443},
        "actor": {
            "process": {
                "name": "/usr/bin/curl",
                "pid": 42,
                "cmd_line": f"curl --token {PRIVATE_CANARY}",
                "environment": {"TOKEN": PRIVATE_CANARY},
            }
        },
        "http_request": {
            "http_method": "GET",
            "url": {"path": f"/customer/{PRIVATE_CANARY}"},
            "headers": [{"name": "authorization", "value": f"Bearer {PRIVATE_CANARY}"}],
            "body": PRIVATE_CANARY,
        },
        "prompt": PRIVATE_CANARY,
        "tool_result": PRIVATE_CANARY,
    }
    (root / "events.jsonl").write_text(json.dumps(event) + "\n", encoding="utf-8")
    manifest = {
        "schema_version": 1,
        "gateway_uid": "gateway-prod-1",
        "sandbox_uid": "sandbox-123",
        "sandbox_name": "review-agent",
        "policy_revision": "v7",
        "capture": {
            "source": "sandbox_jsonl",
            "started_at": "2026-12-20T01:59:00Z",
            "ended_at": "2026-12-20T02:00:00Z",
            "complete": True,
            "loss_signals": [],
        },
        "required_prover_domains": [
            "filesystem",
            "network_l4",
            "network_rest",
            "process",
            "landlock",
        ],
        "artifacts": {
            "ocsf": "events.jsonl",
            "declared_policy": "declared-policy.yaml",
            "effective_policy": "effective-policy.yaml",
            "boundary_policy": "boundary-policy.yaml",
            "prover": "prover.json",
        },
        "ignored_private_extension": PRIVATE_CANARY,
    }
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return root


class ProtocolServer:
    def __init__(self, *, fail_initiations: int = 0):
        self.public_key: bytes | None = None
        self.fail_initiations = fail_initiations
        self.events: list[tuple[str, int, int]] = []
        self.uploaded: bytes | None = None
        self.control_bodies: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = request.read()
        if request.url.path == "/api/v1/runtime-evidence/sensors/enroll":
            assert request.headers["authorization"] == f"Denali-Enrollment-V1 {TOKEN}"
            value = json.loads(body)
            self.public_key = b64url_decode(value["public_key"])
            return httpx.Response(
                201,
                json={
                    "sensor_id": SENSOR_ID,
                    "key_id": KEY_ID,
                    "key_version": 1,
                    "public_key_fingerprint": hashlib.sha256(self.public_key).hexdigest(),
                    "environment": "denali-prod",
                    "source_contract": "openshell",
                    "sensor_epoch": 1,
                    "expected_cadence_seconds": 60,
                },
            )
        if request.url.host == "objects.test":
            self.uploaded = body
            return httpx.Response(200)
        value = json.loads(body)
        self.control_bodies.append(value)
        signed_path = request.url.path.removeprefix("/api")
        self._verify(request, body, signed_path, value)
        if signed_path == "/v1/runtime-evidence/uploads":
            self.events.append(
                ("evidence", value["sequence_start"], value["sequence_end"])
            )
            if self.fail_initiations:
                self.fail_initiations -= 1
                return httpx.Response(503, json={"code": "runtime_evidence_storage_unavailable"})
            checksum = base64.b64encode(bytes.fromhex(value["batch_digest"])).decode("ascii")
            return httpx.Response(
                201,
                json={
                    "state": "staging",
                    "intent_id": "33333333-3333-4333-8333-333333333333",
                    "expires_at": "2026-12-20T02:10:00Z",
                    "upload_url": "https://objects.test/upload/1",
                    "required_headers": {
                        "Content-Type": "application/zip",
                        "Content-Length": str(value["expected_bytes"]),
                        "Cache-Control": "no-store",
                        "x-amz-server-side-encryption": "AES256",
                        "x-amz-checksum-sha256": checksum,
                    },
                    "replayed": False,
                },
            )
        if signed_path.endswith("/complete"):
            return httpx.Response(
                202,
                json={
                    "state": "accepted",
                    "receipt_id": "44444444-4444-4444-8444-444444444444",
                    "job_id": "55555555-5555-4555-8555-555555555555",
                    "job_state": "queued",
                    "duplicate": False,
                    "replayed": False,
                },
            )
        if signed_path == "/v1/runtime-evidence/losses":
            self.events.append(("loss", value["sequence_start"], value["sequence_end"]))
            return httpx.Response(
                201,
                json={
                    "state": "recorded",
                    "receipt_id": "66666666-6666-4666-8666-666666666666",
                    "sensor_epoch": 1,
                    "replayed": False,
                },
            )
        raise AssertionError(f"unexpected request {request.method} {request.url}")

    def _verify(
        self,
        request: httpx.Request,
        body: bytes,
        signed_path: str,
        value: dict[str, Any],
    ) -> None:
        assert self.public_key is not None
        assert "tenant" not in json.dumps(value).casefold()
        claimed_digest = request.headers["x-denali-content-sha256"]
        assert claimed_digest == hashlib.sha256(body).hexdigest()
        scheme, encoded = request.headers["authorization"].split(" ", 1)
        assert scheme == "Denali-Sensor-V1"
        sensor_id, key_id, signed_at, expires_at, nonce, signature = encoded.split(".")
        UUID(sensor_id)
        UUID(key_id)
        authorization = SensorAuthorization(
            sensor_id=sensor_id,
            key_id=key_id,
            signed_at=datetime.fromtimestamp(int(signed_at), UTC),
            expires_at=datetime.fromtimestamp(int(expires_at), UTC),
            nonce=nonce,
            signature=b64url_decode(signature),
        )
        if signed_path.endswith("/key-rotations"):
            binding = CanonicalBinding(source_contract="-")
        else:
            binding = CanonicalBinding(
                source_contract="openshell",
                schema_version="1",
                sequence_start=str(value["sequence_start"]),
                sequence_end=str(value["sequence_end"]),
                object_sha256=value.get("batch_digest", "-"),
            )
        message = canonical_sensor_request(
            method="POST",
            path=signed_path,
            authorization=authorization,
            environment="denali-prod",
            body_sha256=claimed_digest,
            binding=binding,
        )
        Ed25519PublicKey.from_public_bytes(self.public_key).verify(
            authorization.signature, message
        )


def _enrolled_store(
    tmp_path: Path, server: ProtocolServer
) -> tuple[SenderStateStore, httpx.Client]:
    client = httpx.Client(transport=httpx.MockTransport(server))
    store = SenderStateStore(tmp_path / "state")
    identity = enroll_sender(
        store,
        api_origin="https://denali.example.test",
        enrollment_token=TOKEN,
        source_contract="openshell",
        client=client,
    )
    assert identity.sensor_id == SENSOR_ID
    return store, client


def test_enrollment_keeps_token_transient_and_state_private(tmp_path: Path) -> None:
    server = ProtocolServer()
    store, client = _enrolled_store(tmp_path, server)
    client.close()

    retained = b"".join(
        path.read_bytes() for path in store.root.rglob("*") if path.is_file()
    )
    assert TOKEN.encode() not in retained
    assert store.pending_key_path.exists() is False
    assert stat_mode(store.root) == 0o700
    assert stat_mode(store.key_path) == 0o600
    assert stat_mode(store.identity_path) == 0o600
    assert stat_mode(store.checkpoint_path) == 0o600


def test_archive_projects_metadata_and_excludes_raw_private_content(tmp_path: Path) -> None:
    server = ProtocolServer()
    store, client = _enrolled_store(tmp_path, server)
    prepared = prepare_openshell_archive(_write_bundle(tmp_path / "bundle"), store)
    client.close()

    with zipfile.ZipFile(prepared.path) as archive:
        assert set(archive.namelist()) == {
            "manifest.json",
            "events.jsonl",
            "declared-policy.yaml",
            "effective-policy.yaml",
            "boundary-policy.yaml",
            "prover.json",
        }
        retained = b"".join(archive.read(name) for name in archive.namelist())
        event = json.loads(archive.read("events.jsonl"))
        prover = json.loads(archive.read("prover.json"))
    assert PRIVATE_CANARY.encode() not in retained
    assert "headers" not in event["http_request"]
    assert "url" not in event["http_request"]
    assert "cmd_line" not in event["actor"]["process"]
    assert "reason" not in prover
    assert hashlib.sha256(prepared.path.read_bytes()).hexdigest() == prepared.sha256
    extracted = tmp_path / "extracted"
    with zipfile.ZipFile(prepared.path) as archive:
        archive.extractall(extracted)
    normalized = OpenShellConnector().collect(extracted)
    assert len(normalized.activity.activities) == 1
    assert normalized.activity.activities[0].attributes["destination_domain"] == (
        "api.example.test"
    )


def test_policy_with_private_material_is_rejected_before_spooling(tmp_path: Path) -> None:
    server = ProtocolServer()
    store, client = _enrolled_store(tmp_path, server)
    bundle = _write_bundle(tmp_path / "bundle", private_policy=True)

    with pytest.raises(OpenShellSenderError, match="private material"):
        prepare_openshell_archive(bundle, store)
    client.close()
    assert list(store.archives_path.iterdir()) == []


def test_bounded_spool_sends_evidence_then_explicit_overflow_loss(tmp_path: Path) -> None:
    server = ProtocolServer()
    store, client = _enrolled_store(tmp_path, server)
    bundle = _write_bundle(tmp_path / "bundle")
    spool = RuntimeEvidenceSpool(store, max_batches=1, max_bytes=100 * 1024 * 1024)

    first = spool.enqueue(prepare_openshell_archive(bundle, store))
    second = spool.enqueue(prepare_openshell_archive(bundle, store))
    result = spool.flush(max_items=10, client=client, now=NOW)
    client.close()

    assert first.state == "queued"
    assert second.state == "loss_recorded"
    assert server.events == [("evidence", 1, 1), ("loss", 2, 2)]
    assert server.uploaded is not None
    assert result.sent_evidence == 1
    assert result.sent_losses == 1
    assert result.remaining_evidence == 0
    assert result.remaining_losses == 0
    status = spool.status()
    assert status["highest_acknowledged_sequence"] == 2
    assert status["next_sequence"] == 3


def test_retry_checkpoint_survives_sender_replacement(tmp_path: Path) -> None:
    server = ProtocolServer(fail_initiations=1)
    store, client = _enrolled_store(tmp_path, server)
    bundle = _write_bundle(tmp_path / "bundle")
    RuntimeEvidenceSpool(store).enqueue(prepare_openshell_archive(bundle, store))

    first = RuntimeEvidenceSpool(SenderStateStore(store.root)).flush(
        client=client,
        now=NOW,
    )
    assert first.error_code == "runtime_evidence_storage_unavailable"
    assert first.retry_at is not None
    assert first.remaining_evidence == 1

    second = RuntimeEvidenceSpool(SenderStateStore(store.root)).flush(
        client=client,
        now=NOW + timedelta(minutes=10),
    )
    client.close()
    assert second.sent_evidence == 1
    assert second.error_code is None
    assert RuntimeEvidenceSpool(SenderStateStore(store.root)).status()[
        "queued_evidence"
    ] == 0


def test_missing_spooled_archive_becomes_local_storage_loss(tmp_path: Path) -> None:
    server = ProtocolServer()
    store, client = _enrolled_store(tmp_path, server)
    bundle = _write_bundle(tmp_path / "bundle")
    spool = RuntimeEvidenceSpool(store)
    spool.enqueue(prepare_openshell_archive(bundle, store))
    next(store.archives_path.glob("*.zip")).unlink()

    result = spool.flush(client=client, now=NOW)
    client.close()

    assert result.sent_losses == 1
    assert server.events == [("loss", 1, 1)]
    assert spool.status()["queued_evidence"] == 0


def test_partial_local_enrollment_commit_is_recovered_without_new_token(
    tmp_path: Path,
) -> None:
    server = ProtocolServer()
    store, client = _enrolled_store(tmp_path, server)
    client.close()
    os.replace(store.key_path, store.pending_key_path)
    store.checkpoint_path.unlink()

    status = RuntimeEvidenceSpool(SenderStateStore(store.root)).status()

    assert status["sensor_id"] == SENSOR_ID
    assert store.key_path.exists()
    assert not store.pending_key_path.exists()
    assert store.checkpoint_path.exists()


def test_flush_does_not_remove_an_in_progress_prepared_archive(tmp_path: Path) -> None:
    server = ProtocolServer()
    store, client = _enrolled_store(tmp_path, server)
    prepared = prepare_openshell_archive(_write_bundle(tmp_path / "bundle"), store)

    result = RuntimeEvidenceSpool(store).flush(client=client, now=NOW)
    client.close()

    assert result.sent_evidence == 0
    assert prepared.path.exists()
    assert prepared.path.parent == store.preparing_path


def test_canonical_json_is_stable_and_rejects_non_finite_values() -> None:
    assert canonical_json({"b": 2, "a": 1}) == b'{"a":1,"b":2}'
    with pytest.raises(ValueError):
        canonical_json({"not_finite": float("nan")})


def stat_mode(path: Path) -> int:
    return os.stat(path).st_mode & 0o777
