from __future__ import annotations

import importlib.util
import json
import stat
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from test_runtime_evidence_api import (
    KEY_ID,
    PRIVATE_KEY,
    SENSOR_ID,
    RuntimeRepository,
    RuntimeStore,
    _client,
)

from denali.runtime_evidence_sender import SenderIdentity

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location(
    "runtime_evidence_negative_verifier_under_test",
    ROOT / "scripts/verify_runtime_evidence_negative.py",
)
assert SPEC and SPEC.loader
verifier = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = verifier
SPEC.loader.exec_module(verifier)


def _identity(
    *,
    api_origin: str = "http://localhost:8000",
    environment: str = "denali-dev",
    source_contract: str = "otlp_genai",
) -> SenderIdentity:
    return SenderIdentity(
        api_origin=api_origin,
        sensor_id=SENSOR_ID,
        key_id=KEY_ID,
        environment=environment,
        source_contract=source_contract,
        sensor_epoch=1,
        expected_cadence_seconds=60,
        public_key_fingerprint="a" * 64,
    )


class DevelopmentRuntimeRepository(RuntimeRepository):
    def _context(self) -> dict[str, Any]:
        value = super()._context()
        value["environment"] = "denali-dev"
        return value


def _forward_to_test_client(api: Any) -> httpx.MockTransport:
    def forward(request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api")
        if request.url.query:
            path += "?" + request.url.query.decode("ascii")
        response = api.request(
            request.method,
            path,
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(
            response.status_code,
            request=request,
            headers=dict(response.headers),
            content=response.content,
        )

    return httpx.MockTransport(forward)


def test_closed_negative_matrix_reaches_real_receiver_without_echo_or_projection() -> None:
    repository = DevelopmentRuntimeRepository(source_contract="otlp_genai")
    store = RuntimeStore()
    nonce_values = iter(bytes([value]) * 32 for value in range(1, 32))

    with _client(repository, store) as api, httpx.Client(
        transport=_forward_to_test_client(api)
    ) as client:
        evidence = verifier.run_verifier(
            _identity(),
            PRIVATE_KEY,
            expected_sensor_id=SENSOR_ID,
            acknowledgement=verifier.ACKNOWLEDGEMENT,
            client=client,
            values={},
            now=datetime.now(UTC),
            nonce_factory=lambda: next(nonce_values),
        )

    assert evidence["passed"] is True
    assert evidence["target_class"] == "local"
    assert evidence["acceptance_claim"] == "none"
    assert [case["name"] for case in evidence["cases"]] == [
        "valid_empty_baseline",
        "same_nonce_replay",
        "tampered_signature",
        "expired_signature",
        "wrong_environment_binding",
        "wrong_source_binding",
        "body_digest_mismatch",
        "tenant_selector_refused",
        "unsupported_schema",
        "unsupported_media_type",
        "malformed_protobuf_non_echo",
    ]
    assert all(case["outcome"] == "passed" for case in evidence["cases"])
    assert repository.otlp_wire_count == 3
    assert store.created == []
    assert store.projected == []
    serialized = json.dumps(evidence)
    assert verifier.MALFORMED_CANARY.decode("latin1") not in serialized
    for prohibited in (
        "Authorization",
        "Denali-Sensor-V1",
        '"signature":',
        '"nonce":',
        "private_key",
        "presigned",
    ):
        assert prohibited not in serialized


@pytest.mark.parametrize(
    ("identity", "values", "code"),
    [
        (
            _identity(api_origin="https://denali.transilience.cloud", environment="denali-prod"),
            {},
            "negative_verifier_target_refused",
        ),
        (
            _identity(
                api_origin="https://denali-dev.transilience.cloud",
                environment="eiger-isolated",
            ),
            {},
            "negative_verifier_target_refused",
        ),
        (
            _identity(),
            {"DENALI_DEPLOYMENT_ENVIRONMENT": "production"},
            "negative_verifier_production_refused",
        ),
        (
            _identity(source_contract="agent_beacon"),
            {},
            "negative_verifier_contract_refused",
        ),
        (
            _identity(api_origin="http://user:password@localhost:8000"),
            {},
            "negative_verifier_identity_refused",
        ),
    ],
)
def test_preflight_refuses_unsafe_identity_before_network(
    identity: SenderIdentity,
    values: dict[str, str],
    code: str,
) -> None:
    requests: list[httpx.Request] = []

    def receive(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(500, request=request)

    with httpx.Client(transport=httpx.MockTransport(receive)) as client:
        with pytest.raises(verifier.NegativeVerifierError, match=code):
            verifier.run_verifier(
                identity,
                PRIVATE_KEY,
                expected_sensor_id=SENSOR_ID,
                acknowledgement=verifier.ACKNOWLEDGEMENT,
                client=client,
                values=values,
            )
    assert requests == []


@pytest.mark.parametrize(
    ("expected_sensor_id", "acknowledgement", "code"),
    [
        (
            "33333333-3333-4333-8333-333333333333",
            verifier.ACKNOWLEDGEMENT,
            "negative_verifier_sensor_refused",
        ),
        (SENSOR_ID, "not-the-required-phrase", "negative_verifier_acknowledgement_required"),
    ],
)
def test_preflight_requires_exact_sensor_and_acknowledgement(
    expected_sensor_id: str,
    acknowledgement: str,
    code: str,
) -> None:
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(500, request=request)
        )
    ) as client:
        with pytest.raises(verifier.NegativeVerifierError, match=code):
            verifier.run_verifier(
                _identity(),
                PRIVATE_KEY,
                expected_sensor_id=expected_sensor_id,
                acknowledgement=acknowledgement,
                client=client,
                values={},
            )


def test_owner_only_evidence_is_new_redacted_and_never_overwritten(tmp_path: Path) -> None:
    evidence_path = tmp_path / "negative-evidence.json"
    evidence = {
        "version": 1,
        "passed": False,
        "cases": [{"name": "safe_case", "outcome": "failed"}],
    }
    verifier.write_evidence(evidence_path, evidence)

    assert stat.S_IMODE(evidence_path.stat().st_mode) == 0o600
    assert json.loads(evidence_path.read_text()) == evidence
    with pytest.raises(
        verifier.NegativeVerifierError,
        match="negative_verifier_evidence_file_refused",
    ):
        verifier.write_evidence(evidence_path, evidence)


def test_first_discrepancy_stops_and_returns_only_redacted_partial_evidence() -> None:
    requests: list[httpx.Request] = []

    def invalid_success(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, request=request, content=b"unexpected")

    with httpx.Client(transport=httpx.MockTransport(invalid_success)) as client:
        with pytest.raises(verifier.NegativeVerifierRunError) as caught:
            verifier.run_verifier(
                _identity(),
                PRIVATE_KEY,
                expected_sensor_id=SENSOR_ID,
                acknowledgement=verifier.ACKNOWLEDGEMENT,
                client=client,
                values={},
            )

    assert len(requests) == 1
    assert caught.value.case == "valid_empty_baseline"
    assert caught.value.evidence["passed"] is False
    assert caught.value.evidence["cases"] == [
        {
            "name": "valid_empty_baseline",
            "expected_statuses": (200,),
            "observed_statuses": (200,),
            "outcome": "failed",
        }
    ]
    serialized = json.dumps(caught.value.evidence)
    assert "unexpected" not in serialized
    assert "Denali-Sensor-V1" not in serialized


def test_cli_missing_private_state_fails_with_one_bounded_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    result = verifier.main(
        [
            "--state-dir",
            str(tmp_path / "missing-state"),
            "--expected-sensor-id",
            SENSOR_ID,
            "--evidence-out",
            str(tmp_path / "evidence.json"),
            "--acknowledge",
            verifier.ACKNOWLEDGEMENT,
        ]
    )

    captured = capsys.readouterr()
    assert result == 2
    assert captured.out == ""
    assert captured.err == "preflight: negative_verifier_state_refused\n"
    assert not (tmp_path / "evidence.json").exists()
