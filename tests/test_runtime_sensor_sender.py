import hashlib
import json
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from denali.connectors.runtime_sensor import RuntimeSensorConnector
from denali.domain import ActivityCorrelation, ActivityEntityRole, CoverageState
from denali.runtime_evidence_sender import SenderIdentity, SenderStateError, SenderStateStore
from denali.runtime_sensor_sender import (
    RuntimeSensorSenderError,
    _require_runtime_sensor_identity,
    prepare_runtime_sensor_archive,
)


def _write_bundle(
    root: Path,
    events: list[dict],
    *,
    complete: bool = True,
    loss_signals: list[str] | None = None,
    bindings: list[dict] | None = None,
) -> Path:
    root.mkdir()
    manifest = {
        "schema_version": 1,
        "sensor": {
            "uid": "raw-sensor-must-never-leave-host",
            "name": "Raw sensor must-never-leave-host",
            "type": "hybrid",
            "product_name": "Private product must-never-leave-host",
            "product_version": "1.2.3",
        },
        "capture": {
            "source": "private-source-must-never-leave-host",
            "started_at": "2026-12-20T02:00:00Z",
            "ended_at": "2026-12-20T02:00:05Z",
            "complete": complete,
            "loss_signals": loss_signals or [],
            "planes": ["process", "network"],
        },
        "events": "events.jsonl",
        "workload_bindings": bindings or [],
        "private_extension": "must-never-leave-host",
    }
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "events.jsonl").write_text(
        "\n".join(json.dumps(event) for event in events) + "\n",
        encoding="utf-8",
    )
    return root


def _process_event(*, include_workload: bool = True) -> dict:
    event = {
        "class_uid": 1007,
        "class_name": "Private class label must-never-leave-host",
        "activity_id": 1,
        "activity_name": "Private activity label must-never-leave-host",
        "time_dt": "2026-12-20T02:00:01Z",
        "metadata": {
            "uid": "process-event-must-never-leave-host",
            "version": "1.5.0",
            "product": {"name": "must-never-leave-host"},
        },
        "actor": {
            "process": {
                "uid": "process-must-never-leave-host",
                "name": "/usr/bin/python3",
                "pid": 4242,
                "arguments": "--api-key must-never-leave-host",
                "env": {"TOKEN": "must-never-leave-host"},
            }
        },
        "action": "observed",
        "prompt": "must-never-leave-host",
    }
    if include_workload:
        event["container"] = {"uid": "container-123", "name": "must-never-leave-host"}
        event["kubernetes_pod"] = {
            "uid": "pod-123",
            "name": "must-never-leave-host",
        }
    return event


def _network_event(domain: str = "api.openai.com") -> dict:
    return {
        "class_uid": 4001,
        "class_name": "Network Activity",
        "activity_id": 4,
        "activity_name": "Open",
        "time_dt": "2026-12-20T02:00:02Z",
        "metadata": {
            "uid": "network-event-must-never-leave-host",
            "version": "1.5.0",
        },
        "container": {"uid": "container-123"},
        "kubernetes_pod": {"uid": "pod-123"},
        "actor": {
            "process": {
                "uid": "process-must-never-leave-host",
                "name": "/usr/bin/python3",
                "pid": 4242,
                "arguments": "must-never-leave-host",
            }
        },
        "dst_endpoint": {
            "domain": domain,
            "ip": "203.0.113.8",
            "port": 443,
            "name": "must-never-leave-host",
        },
        "protocol_name": "TCP",
        "action": "allowed",
        "http_request": {
            "http_method": "post",
            "url": {"path": "/must-never-leave-host", "query_string": "token=secret"},
            "headers": [{"name": "authorization", "value": "Bearer secret"}],
            "body": "must-never-leave-host",
        },
        "response": "must-never-leave-host",
    }


def _extract(prepared, destination: Path) -> tuple[dict, list[dict], bytes]:
    with zipfile.ZipFile(prepared.archive.path) as archive:
        assert archive.namelist() == ["manifest.json", "events.jsonl"]
        manifest_raw = archive.read("manifest.json")
        events_raw = archive.read("events.jsonl")
        archive.extractall(destination)
    return (
        json.loads(manifest_raw),
        [json.loads(line) for line in events_raw.splitlines()],
        manifest_raw + events_raw,
    )


def test_sender_projects_private_fields_and_preserves_exact_binding(tmp_path: Path) -> None:
    bundle = _write_bundle(
        tmp_path / "bundle",
        [_process_event(), _network_event()],
        bindings=[
            {
                "selector": {"container_uid": "container-123", "pod_uid": "pod-123"},
                "asset": {"kind": "ai_workload", "natural_key": "k8s:eiger:agent"},
                "display_name": "must-never-leave-host",
            }
        ],
    )
    prepared = prepare_runtime_sensor_archive(bundle, SenderStateStore(tmp_path / "state"))

    manifest, events, projected = _extract(prepared, tmp_path / "projected")

    assert b"must-never-leave-host" not in projected
    assert b"authorization" not in projected
    assert b"arguments" not in projected
    assert b"headers" not in projected
    assert b"prompt" not in projected
    assert b"response" not in projected
    assert manifest["sensor"] == {
        "name": "Runtime evidence sensor",
        "type": "hybrid",
        "uid": "server-bound-runtime-sensor",
    }
    assert manifest["capture"]["source"] == "denali-runtime-sensor-sender"
    assert set(events[1]["http_request"]) == {"http_method"}
    assert events[1]["http_request"]["http_method"] == "POST"
    assert prepared.declared_exact_binding_events == 2
    assert prepared.unresolved_binding_events == 0
    assert prepared.identity_unavailable_events == 0

    evidence = RuntimeSensorConnector().collect(tmp_path / "projected")
    for activity in evidence.activity.activities:
        [workload] = [
            entity
            for entity in activity.entities
            if entity.role is ActivityEntityRole.WORKLOAD
        ]
        assert workload.correlation is ActivityCorrelation.EXPLICIT_CONTEXT
        assert workload.asset is not None
        assert workload.asset.natural_key == "k8s:eiger:agent"


def test_sender_preserves_explicit_unresolved_workload_state(tmp_path: Path) -> None:
    bundle = _write_bundle(tmp_path / "bundle", [_network_event()], bindings=[])

    prepared = prepare_runtime_sensor_archive(bundle, SenderStateStore(tmp_path / "state"))
    _manifest, _events, _raw = _extract(prepared, tmp_path / "projected")

    assert prepared.declared_exact_binding_events == 0
    assert prepared.unresolved_binding_events == 1
    assert prepared.identity_unavailable_events == 0
    evidence = RuntimeSensorConnector().collect(tmp_path / "projected")
    [activity] = evidence.activity.activities
    [workload] = [
        entity for entity in activity.entities if entity.role is ActivityEntityRole.WORKLOAD
    ]
    assert workload.correlation is ActivityCorrelation.UNRESOLVED
    assert workload.asset is None


def test_sender_counts_missing_supported_workload_identity_without_inventing_one(
    tmp_path: Path,
) -> None:
    bundle = _write_bundle(
        tmp_path / "bundle",
        [_process_event(include_workload=False)],
    )

    prepared = prepare_runtime_sensor_archive(bundle, SenderStateStore(tmp_path / "state"))
    _manifest, _events, _raw = _extract(prepared, tmp_path / "projected")

    assert prepared.identity_unavailable_events == 1
    evidence = RuntimeSensorConnector().collect(tmp_path / "projected")
    [activity] = evidence.activity.activities
    assert not any(
        entity.role is ActivityEntityRole.WORKLOAD for entity in activity.entities
    )


def test_sender_maps_free_form_source_loss_to_closed_coverage_reason(tmp_path: Path) -> None:
    bundle = _write_bundle(
        tmp_path / "bundle",
        [_process_event()],
        complete=False,
        loss_signals=["ring_buffer_lost_events=7", "source_unavailable"],
    )

    prepared = prepare_runtime_sensor_archive(bundle, SenderStateStore(tmp_path / "state"))
    manifest, _events, projected = _extract(prepared, tmp_path / "projected")

    assert b"ring_buffer_lost_events" not in projected
    assert manifest["capture"]["loss_signals"] == [
        "source_unavailable",
        "telemetry_interrupted",
    ]
    evidence = RuntimeSensorConnector().collect(tmp_path / "projected")
    assert {item.state for item in evidence.activity.coverage} == {CoverageState.PARTIAL}


def test_sender_rejects_ambiguous_workload_binding_before_spool(tmp_path: Path) -> None:
    bundle = _write_bundle(
        tmp_path / "bundle",
        [_network_event()],
        bindings=[
            {
                "selector": {"container_uid": "container-123"},
                "asset": {"kind": "ai_workload", "natural_key": "k8s:eiger:first"},
            },
            {
                "selector": {"pod_uid": "pod-123"},
                "asset": {"kind": "ai_workload", "natural_key": "k8s:eiger:second"},
            },
        ],
    )
    store = SenderStateStore(tmp_path / "state")

    with pytest.raises(RuntimeSensorSenderError, match="multiple workload bindings"):
        prepare_runtime_sensor_archive(bundle, store)

    store.prepare()
    assert not list(store.preparing_path.iterdir())


def test_sender_archive_is_deterministic(tmp_path: Path) -> None:
    bundle = _write_bundle(tmp_path / "bundle", [_process_event(), _network_event()])
    store = SenderStateStore(tmp_path / "state")

    first = prepare_runtime_sensor_archive(bundle, store)
    second = prepare_runtime_sensor_archive(bundle, store)

    assert first.archive.sha256 == second.archive.sha256
    assert first.archive.path.read_bytes() == second.archive.path.read_bytes()


def test_runtime_sensor_cli_rejects_an_openshell_identity(tmp_path: Path) -> None:
    store = SenderStateStore(tmp_path / "state")
    key = store.begin_enrollment()
    public_key = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    store.finish_enrollment(
        SenderIdentity(
            api_origin="https://denali.example",
            sensor_id="11111111-1111-4111-8111-111111111111",
            key_id="22222222-2222-4222-8222-222222222222",
            environment="denali-prod",
            source_contract="openshell",
            sensor_epoch=1,
            expected_cadence_seconds=60,
            public_key_fingerprint=hashlib.sha256(public_key).hexdigest(),
        )
    )

    with pytest.raises(SenderStateError, match="source contract differs"):
        _require_runtime_sensor_identity(store)
