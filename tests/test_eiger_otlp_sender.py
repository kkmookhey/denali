from __future__ import annotations

import hashlib
import json
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization

from denali.eiger_otlp_sender import (
    EigerOtlpSenderError,
    EigerOtlpSpool,
    build_parser,
    load_recipe,
    prepare_recipe,
)
from denali.otlp_genai_decoder import decode_and_project_otlp_protobuf
from denali.otlp_genai_profile import OTEL_GENAI_SCHEMA_URL
from denali.runtime_evidence_protocol import (
    CanonicalBinding,
    SensorAuthorization,
    b64url_decode,
    b64url_encode,
    canonical_sensor_request,
)
from denali.runtime_evidence_sender import (
    RuntimeEvidenceSpool,
    SenderIdentity,
    SenderStateError,
    SenderStateStore,
    enroll_sender,
)

NOW = datetime(2027, 1, 5, 12, 0, tzinfo=UTC)
SENSOR_ID = "11111111-1111-4111-8111-111111111111"
KEY_ID = "22222222-2222-4222-8222-222222222222"


def _enrolled_store(root: Path) -> SenderStateStore:
    store = SenderStateStore(root)
    key = store.begin_enrollment()
    public_key = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    store.finish_enrollment(
        SenderIdentity(
            api_origin="https://denali.example",
            sensor_id=SENSOR_ID,
            key_id=KEY_ID,
            environment="eiger-isolated",
            source_contract="otlp_genai",
            sensor_epoch=1,
            expected_cadence_seconds=60,
            public_key_fingerprint=hashlib.sha256(public_key).hexdigest(),
        )
    )
    return store


def _trace_recipe(*, model: str = "claude-4") -> dict[str, Any]:
    return {
        "version": 1,
        "signal": "traces",
        "schema_url": OTEL_GENAI_SCHEMA_URL,
        "resource_attributes": {
            "service.name": "eiger-agent",
            "deployment.environment.name": "isolated-demo",
        },
        "resource_dropped_attributes_count": 0,
        "scope": {
            "name": "denali-eiger",
            "version": "1.0.0",
            "dropped_attributes_count": 0,
        },
        "records": [
            {
                "trace_id": "11" * 16,
                "span_id": "22" * 8,
                "parent_span_id": None,
                "start_time_unix_nano": 1_800_000_000_000_000_000,
                "end_time_unix_nano": 1_800_000_000_001_000_000,
                "span_kind": "CLIENT",
                "status_code": "OK",
                "attributes": {
                    "gen_ai.agent.id": "eiger-agent-1",
                    "gen_ai.operation.name": "chat",
                    "gen_ai.request.model": model,
                    "server.address": "bedrock-runtime.us-west-2.amazonaws.com",
                },
                "dropped_attributes_count": 0,
                "dropped_events_count": 0,
                "dropped_links_count": 0,
            }
        ],
    }


def _log_recipe() -> dict[str, Any]:
    return {
        "version": 1,
        "signal": "logs",
        "schema_url": OTEL_GENAI_SCHEMA_URL,
        "resource_attributes": {"service.name": "eiger-agent"},
        "resource_dropped_attributes_count": 1,
        "scope": {
            "name": "denali-eiger",
            "version": "1.0.0",
            "dropped_attributes_count": 2,
        },
        "records": [
            {
                "trace_id": "11" * 16,
                "span_id": "22" * 8,
                "time_unix_nano": 1_800_000_000_001_000_000,
                "observed_time_unix_nano": 1_800_000_000_002_000_000,
                "severity_number": 13,
                "attributes": {
                    "gen_ai.agent.id": "eiger-agent-1",
                    "gen_ai.tool.name": "catalog_lookup",
                    "error.type": "policy_denied",
                },
                "dropped_attributes_count": 3,
            }
        ],
    }


def _json_response(request: httpx.Request, status: int, value: dict[str, Any]) -> httpx.Response:
    return httpx.Response(status, request=request, json=value)


def _otlp_response(request: httpx.Request) -> httpx.Response:
    return httpx.Response(
        200,
        request=request,
        headers={
            "Content-Type": "application/x-protobuf",
            "X-Denali-Replayed": "false",
            "X-Denali-Receipt-Id": "33333333-3333-4333-8333-333333333333",
            "X-Denali-Job-Id": "44444444-4444-4444-8444-444444444444",
        },
        content=b"",
    )


def _verify_otlp_signature(store: SenderStateStore, request: httpx.Request) -> None:
    scheme, encoded = request.headers["authorization"].split(" ", 1)
    sensor_id, key_id, signed, expires, nonce, signature = encoded.split(".")
    assert scheme == "Denali-Sensor-V1"
    authorization = SensorAuthorization(
        sensor_id=sensor_id,
        key_id=key_id,
        signed_at=datetime.fromtimestamp(int(signed), UTC),
        expires_at=datetime.fromtimestamp(int(expires), UTC),
        nonce=nonce,
        signature=b64url_decode(signature),
    )
    path = request.url.path.removeprefix("/api")
    message = canonical_sensor_request(
        method="POST",
        path=path,
        authorization=authorization,
        environment="eiger-isolated",
        body_sha256=request.headers["x-denali-content-sha256"],
        binding=CanonicalBinding(
            source_contract="otlp_genai",
            schema_version="1",
            sequence_start=request.headers["x-denali-sequence-start"],
            sequence_end=request.headers["x-denali-sequence-end"],
            content_type="application/x-protobuf",
        ),
    )
    store.load_identity()[1].public_key().verify(authorization.signature, message)


def _verify_loss_signature(store: SenderStateStore, request: httpx.Request) -> None:
    scheme, encoded = request.headers["authorization"].split(" ", 1)
    sensor_id, key_id, signed, expires, nonce, signature = encoded.split(".")
    assert scheme == "Denali-Sensor-V1"
    authorization = SensorAuthorization(
        sensor_id=sensor_id,
        key_id=key_id,
        signed_at=datetime.fromtimestamp(int(signed), UTC),
        expires_at=datetime.fromtimestamp(int(expires), UTC),
        nonce=nonce,
        signature=b64url_decode(signature),
    )
    body = json.loads(request.content)
    message = canonical_sensor_request(
        method="POST",
        path=request.url.path.removeprefix("/api"),
        authorization=authorization,
        environment="eiger-isolated",
        body_sha256=request.headers["x-denali-content-sha256"],
        binding=CanonicalBinding(
            source_contract="otlp_genai",
            schema_version="1",
            sequence_start=str(body["sequence_start"]),
            sequence_end=str(body["sequence_end"]),
        ),
    )
    store.load_identity()[1].public_key().verify(authorization.signature, message)


def test_otlp_enrollment_reuses_private_sensor_identity_without_persisting_token(
    tmp_path: Path,
) -> None:
    store = SenderStateStore(tmp_path / "state")
    token = b64url_encode(b"t" * 32)

    def handler(request: httpx.Request) -> httpx.Response:
        public_key = b64url_decode(json.loads(request.content)["public_key"])
        return _json_response(
            request,
            201,
            {
                "sensor_id": SENSOR_ID,
                "key_id": KEY_ID,
                "key_version": 1,
                "public_key_fingerprint": hashlib.sha256(public_key).hexdigest(),
                "environment": "eiger-isolated",
                "source_contract": "otlp_genai",
                "sensor_epoch": 1,
                "expected_cadence_seconds": 60,
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        identity = enroll_sender(
            store,
            api_origin="https://denali.example",
            enrollment_token=token,
            source_contract="otlp_genai",
            client=client,
        )

    assert identity.source_contract == "otlp_genai"
    assert store.load_identity()[0] == identity
    persisted = b"".join(
        path.read_bytes() for path in store.root.rglob("*") if path.is_file()
    )
    assert token.encode() not in persisted


def test_packaged_cli_entry_point_and_documented_enrollment_command_are_exact() -> None:
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())
    assert project["project"]["scripts"]["denali-otlp-genai-sender"] == (
        "denali.eiger_otlp_sender:main"
    )
    parsed = build_parser().parse_args(
        [
            "--state-dir",
            "/var/lib/denali/otlp-genai-sender",
            "enroll",
            "--origin",
            "https://denali.transilience.cloud",
        ]
    )
    assert parsed.command == "enroll"
    assert parsed.state_dir == "/var/lib/denali/otlp-genai-sender"
    assert parsed.origin == "https://denali.transilience.cloud"


def test_trace_and_log_recipes_build_real_bounded_profile_protobuf() -> None:
    trace = prepare_recipe(_trace_recipe())
    log = prepare_recipe(_log_recipe())

    trace_projection = decode_and_project_otlp_protobuf(trace.payload, signal="traces")
    log_projection = decode_and_project_otlp_protobuf(log.payload, signal="logs")

    assert trace.signal == "traces"
    assert trace_projection.summary.record_count == 1
    assert trace_projection.summary.redacted_attribute_count == 0
    assert log.signal == "logs"
    assert log_projection.summary.record_count == 1
    assert log_projection.summary.upstream_dropped_attributes_count == 6


def test_recipe_rejects_content_unknown_fields_credentials_and_nonfinite_numbers(
    tmp_path: Path,
) -> None:
    store = _enrolled_store(tmp_path / "state")
    spool = EigerOtlpSpool(store)
    secret = "private-prompt-sentinel-must-never-persist"

    content = _trace_recipe()
    content["records"][0]["attributes"]["gen_ai.input.messages"] = secret
    with pytest.raises(EigerOtlpSenderError, match="attributes are invalid") as rejected:
        spool.enqueue(content)
    assert secret not in str(rejected.value)

    unknown = _trace_recipe()
    unknown["prompt"] = secret
    with pytest.raises(EigerOtlpSenderError, match="fields are invalid"):
        spool.enqueue(unknown)

    with pytest.raises(EigerOtlpSenderError, match="metadata profile"):
        spool.enqueue(_trace_recipe(model="sk_live_abcdefghijklmnopqrstuv"))

    nonfinite = _trace_recipe()
    nonfinite["records"][0]["attributes"]["gen_ai.response.time_to_first_chunk"] = float(
        "nan"
    )
    with pytest.raises(EigerOtlpSenderError, match="attribute value is invalid"):
        spool.enqueue(nonfinite)

    assert secret.encode() not in b"".join(
        path.read_bytes() for path in store.root.rglob("*") if path.is_file()
    )
    assert not (store.root / "otlp-checkpoint.json").exists()
    assert not (store.root / "otlp-recipes").exists()


def test_json_recipe_loader_is_bounded_and_rejects_nonstandard_numbers(tmp_path: Path) -> None:
    recipe = tmp_path / "recipe.json"
    recipe.write_text('{"value":NaN}')
    with pytest.raises(EigerOtlpSenderError, match="recipe is invalid"):
        load_recipe(recipe)

    recipe.write_bytes(b"{" + b" " * (4 * 1024 * 1024))
    with pytest.raises(EigerOtlpSenderError, match="byte bound"):
        load_recipe(recipe)

    target = tmp_path / "target.json"
    target.write_text(json.dumps(_trace_recipe()))
    link = tmp_path / "recipe-link.json"
    link.symlink_to(target)
    with pytest.raises(EigerOtlpSenderError, match="recipe is invalid"):
        load_recipe(link)


def test_spool_persists_only_canonical_recipe_and_survives_restart(tmp_path: Path) -> None:
    store = _enrolled_store(tmp_path / "state")
    prepared = prepare_recipe(_trace_recipe())
    result = EigerOtlpSpool(store).enqueue(_trace_recipe())

    assert result.state == "queued"
    assert result.sequence_start == 1
    assert result.payload_sha256 == prepared.payload_sha256
    checkpoint = (store.root / "otlp-checkpoint.json").read_bytes()
    recipes = list((store.root / "otlp-recipes").iterdir())
    assert len(recipes) == 1
    assert recipes[0].suffix == ".json"
    assert recipes[0].read_bytes() == prepared.raw
    assert prepared.payload not in recipes[0].read_bytes()
    assert b"trace_id" in recipes[0].read_bytes()
    assert b"Authorization" not in checkpoint + recipes[0].read_bytes()
    assert store.key_path.read_bytes() not in checkpoint + recipes[0].read_bytes()

    restarted = EigerOtlpSpool(SenderStateStore(store.root)).status()
    assert restarted["next_sequence"] == 2
    assert restarted["queued_requests"] == 1
    assert restarted["queued_recipe_bytes"] == len(prepared.raw)


def test_retry_rebuilds_identical_body_with_a_new_nonce_after_restart(
    tmp_path: Path,
) -> None:
    store = _enrolled_store(tmp_path / "state")
    EigerOtlpSpool(store).enqueue(_trace_recipe())
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return (
            httpx.Response(503, request=request)
            if len(requests) == 1
            else _otlp_response(request)
        )

    nonce_values = iter((b"a" * 32, b"b" * 32))
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        first = EigerOtlpSpool(SenderStateStore(store.root)).flush(
            client=client,
            now=NOW,
            nonce_factory=lambda: next(nonce_values),
        )
        second = EigerOtlpSpool(SenderStateStore(store.root)).flush(
            client=client,
            now=NOW + timedelta(minutes=10),
            nonce_factory=lambda: next(nonce_values),
        )

    assert first.error_code == "runtime_evidence_otlp_http_503"
    assert first.remaining_requests == 1
    assert second.sent_requests == 1
    assert second.remaining_requests == 0
    assert requests[0].content == requests[1].content
    assert requests[0].headers["x-denali-content-sha256"] == requests[1].headers[
        "x-denali-content-sha256"
    ]
    assert requests[0].headers["authorization"] != requests[1].headers["authorization"]
    first_nonce = requests[0].headers["authorization"].split(".")[-2]
    second_nonce = requests[1].headers["authorization"].split(".")[-2]
    assert first_nonce != second_nonce
    assert requests[0].url.path == "/api/v1/runtime-evidence/otlp/v1/traces"
    assert requests[0].headers["content-type"] == "application/x-protobuf"
    assert requests[0].headers["content-encoding"] == "identity"
    assert requests[0].headers["x-denali-schema-version"] == "1"
    assert requests[0].headers["x-denali-sequence-start"] == "1"
    assert requests[0].headers["x-denali-sequence-end"] == "1"
    assert not {
        "x-denali-tenant-id",
        "x-denali-organization-id",
        "x-denali-source-contract",
        "x-denali-sensor-epoch",
    }.intersection(requests[0].headers)
    _verify_otlp_signature(store, requests[0])
    _verify_otlp_signature(store, requests[1])
    assert decode_and_project_otlp_protobuf(
        requests[0].content, signal="traces"
    ).summary.record_count == 1


def test_log_uses_fixed_log_endpoint_and_permanent_failure_blocks(tmp_path: Path) -> None:
    store = _enrolled_store(tmp_path / "state")
    EigerOtlpSpool(store).enqueue(_log_recipe())
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(400, request=request)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = EigerOtlpSpool(store).flush(client=client, now=NOW)

    assert result.blocked is True
    assert result.error_code == "runtime_evidence_otlp_http_400"
    assert requests[0].url.path == "/api/v1/runtime-evidence/otlp/v1/logs"
    assert EigerOtlpSpool(SenderStateStore(store.root)).status()["blocked_items"] == 1


def test_success_status_without_exact_durable_ack_does_not_dequeue(tmp_path: Path) -> None:
    store = _enrolled_store(tmp_path / "state")
    EigerOtlpSpool(store).enqueue(_trace_recipe())

    with httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, request=request, content=b"")
        )
    ) as client:
        result = EigerOtlpSpool(store).flush(client=client, now=NOW)

    assert result.blocked is True
    assert result.error_code == "runtime_evidence_response_invalid"
    assert result.remaining_requests == 1


def test_buffer_overflow_creates_and_delivers_ordered_explicit_loss(tmp_path: Path) -> None:
    store = _enrolled_store(tmp_path / "state")
    spool = EigerOtlpSpool(store, max_recipes=1)
    first = spool.enqueue(_trace_recipe())
    second = spool.enqueue(_log_recipe())
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("/losses"):
            return _json_response(
                request,
                201,
                {
                    "state": "recorded",
                    "receipt_id": "33333333-3333-4333-8333-333333333333",
                },
            )
        return _otlp_response(request)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = EigerOtlpSpool(SenderStateStore(store.root)).flush(
            max_items=2,
            client=client,
            now=NOW,
            nonce_factory=iter((b"c" * 32, b"d" * 32)).__next__,
        )

    assert first.state == "queued"
    assert second == second.__class__("loss_recorded", 2, 2)
    assert result.sent_requests == 1
    assert result.sent_losses == 1
    assert result.remaining_requests == 0
    assert result.remaining_losses == 0
    loss = json.loads(requests[1].content)
    assert loss == {
        "loss_reason": "buffer_overflow",
        "schema_version": "1",
        "sequence_end": 2,
        "sequence_start": 2,
        "source_contract": "otlp_genai",
    }
    assert requests[1].headers["content-type"] == "application/json"
    _verify_loss_signature(store, requests[1])


def test_missing_recipe_is_converted_to_explicit_loss_without_sequence_gap(
    tmp_path: Path,
) -> None:
    store = _enrolled_store(tmp_path / "state")
    EigerOtlpSpool(store).enqueue(_trace_recipe())
    next((store.root / "otlp-recipes").iterdir()).unlink()
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return _json_response(
            request,
            201,
            {
                "state": "recorded",
                "receipt_id": "33333333-3333-4333-8333-333333333333",
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = EigerOtlpSpool(SenderStateStore(store.root)).flush(
            max_items=2, client=client, now=NOW, nonce_factory=lambda: b"e" * 32
        )

    assert result.sent_requests == 0
    assert result.sent_losses == 1
    assert json.loads(requests[0].content)["loss_reason"] == "local_storage_unavailable"
    status = EigerOtlpSpool(SenderStateStore(store.root)).status()
    assert status["highest_acknowledged_sequence"] == 1
    assert status["next_sequence"] == 2


def test_spool_rejects_broad_modes_and_symlinked_recipe_or_directory(
    tmp_path: Path,
) -> None:
    store = _enrolled_store(tmp_path / "state")
    spool = EigerOtlpSpool(store)
    spool.enqueue(_trace_recipe())

    store_state = store.root / "otlp-checkpoint.json"
    store_state.chmod(0o644)
    with pytest.raises(EigerOtlpSenderError, match="permissions are invalid"):
        EigerOtlpSpool(SenderStateStore(store.root)).status()
    store_state.chmod(0o600)

    queued = next((store.root / "otlp-recipes").iterdir())
    external = tmp_path / "external.json"
    external.write_text("never-read-external-content")
    queued.unlink()
    queued.symlink_to(external)
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return _json_response(
            request,
            201,
            {
                "state": "recorded",
                "receipt_id": "33333333-3333-4333-8333-333333333333",
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = EigerOtlpSpool(SenderStateStore(store.root)).flush(
            max_items=2, client=client, now=NOW, nonce_factory=lambda: b"f" * 32
        )
    assert result.sent_losses == 1
    assert external.read_text() == "never-read-external-content"
    assert json.loads(requests[0].content)["loss_reason"] == "local_storage_unavailable"

    recipes = store.root / "otlp-recipes"
    recipes.rmdir()
    external_directory = tmp_path / "external-directory"
    external_directory.mkdir(mode=0o700)
    recipes.symlink_to(external_directory, target_is_directory=True)
    with pytest.raises(EigerOtlpSenderError, match="may not use symlinks"):
        EigerOtlpSpool(SenderStateStore(store.root)).status()


def test_explicit_loss_survives_restart_and_coalesces(tmp_path: Path) -> None:
    store = _enrolled_store(tmp_path / "state")
    spool = EigerOtlpSpool(store)
    assert spool.record_loss(count=2, reason="telemetry_interrupted").sequence_end == 2
    assert spool.record_loss(count=3, reason="telemetry_interrupted").sequence_end == 5

    status = EigerOtlpSpool(SenderStateStore(store.root)).status()
    state = json.loads((store.root / "otlp-checkpoint.json").read_bytes())
    assert status["next_sequence"] == 6
    assert status["pending_loss_ranges"] == 1
    assert state["losses"][0]["sequence_start"] == 1
    assert state["losses"][0]["sequence_end"] == 5


def test_otlp_identity_cannot_use_legacy_raw_archive_spool(tmp_path: Path) -> None:
    store = _enrolled_store(tmp_path / "state")
    with pytest.raises(SenderStateError, match="archive sender contract"):
        RuntimeEvidenceSpool(store).status()
