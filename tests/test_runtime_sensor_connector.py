import json
from pathlib import Path

import pytest

from denali.connectors.runtime_sensor import (
    NETWORK_PLANE,
    PROCESS_PLANE,
    RuntimeSensorConnector,
    RuntimeSensorImportError,
)
from denali.domain import (
    ActivityCategory,
    ActivityCorrelation,
    ActivityEntityRole,
    AssetKind,
    CoverageState,
)


def _write_bundle(
    root: Path,
    events: list[dict],
    *,
    complete: bool = True,
    loss_signals: list[str] | None = None,
    bindings: list[dict] | None = None,
    planes: list[str] | None = None,
) -> Path:
    root.mkdir()
    manifest = {
        "schema_version": 1,
        "sensor": {
            "uid": "sensor-prod-01",
            "name": "Production eBPF sensor",
            "type": "hybrid",
            "product_name": "OCSF bridge",
            "product_version": "1.2.3",
        },
        "capture": {
            "source": "ebpf-and-flow-export",
            "started_at": "2026-12-18T12:00:00Z",
            "ended_at": "2026-12-18T12:05:00Z",
            "complete": complete,
            "loss_signals": loss_signals or [],
            "planes": planes or ["process", "network"],
        },
        "events": "events.jsonl",
        "workload_bindings": bindings or [],
    }
    (root / "manifest.json").write_text(json.dumps(manifest))
    (root / "events.jsonl").write_text(
        "\n".join(json.dumps(event) for event in events) + "\n"
    )
    return root


def _process_event() -> dict:
    return {
        "class_uid": 1007,
        "class_name": "Process Activity",
        "activity_id": 1,
        "activity_name": "Launch",
        "time_dt": "2026-12-18T12:01:00Z",
        "metadata": {
            "uid": "process-1",
            "version": "1.5.0",
            "product": {"name": "Tetragon bridge", "version": "1.4.0"},
        },
        "container": {"uid": "container-123"},
        "kubernetes_pod": {"uid": "pod-123"},
        "actor": {
            "process": {
                "uid": "exec-123",
                "name": "/usr/bin/python3",
                "pid": 4242,
                "arguments": "--api-key must-never-be-retained",
            }
        },
        "action": "observed",
    }


def _network_event(domain: str = "api.openai.com") -> dict:
    return {
        "class_uid": 4001,
        "class_name": "Network Activity",
        "activity_id": 4,
        "activity_name": "Open",
        "time_dt": "2026-12-18T12:01:02Z",
        "metadata": {
            "uid": "network-1",
            "version": "1.5.0",
            "product": {"name": "Hubble bridge", "version": "1.18.0"},
        },
        "container": {"uid": "container-123"},
        "kubernetes_pod": {"uid": "pod-123"},
        "actor": {"process": {"uid": "exec-123", "name": "/usr/bin/python3", "pid": 4242}},
        "dst_endpoint": {"domain": domain, "ip": "203.0.113.8", "port": 443},
        "protocol_name": "tcp",
        "action": "allowed",
        "http_request": {
            "http_method": "POST",
            "url": {"query_string": "token=must-never-be-retained"},
            "headers": [{"name": "authorization", "value": "Bearer secret"}],
        },
        "prompt": "must-never-be-retained",
    }


def test_runtime_sensor_retains_metadata_with_exact_workload_binding(tmp_path: Path) -> None:
    bundle = _write_bundle(
        tmp_path / "bundle",
        [_process_event(), _network_event()],
        bindings=[
            {
                "selector": {"container_uid": "container-123", "pod_uid": "pod-123"},
                "asset": {"kind": "ai_workload", "natural_key": "k8s:prod:anna"},
                "display_name": "Anna production workload",
            }
        ],
    )

    evidence = RuntimeSensorConnector().collect(bundle)

    [sensor] = evidence.inventory.assets
    assert sensor.asset.kind is AssetKind.RUNTIME_SENSOR
    assert sensor.attributes["content_policy"] == "metadata_only"
    assert {item.state for item in evidence.activity.coverage} == {CoverageState.COMPLETE}
    assert {item.category for item in evidence.activity.activities} == {
        ActivityCategory.OTHER,
        ActivityCategory.DATA_ACCESS,
    }
    network = next(
        item
        for item in evidence.activity.activities
        if item.category is ActivityCategory.DATA_ACCESS
    )
    workload = next(
        item for item in network.entities if item.role is ActivityEntityRole.WORKLOAD
    )
    assert workload.asset is not None
    assert workload.asset.kind is AssetKind.AI_WORKLOAD
    assert workload.asset.natural_key == "k8s:prod:anna"
    assert workload.correlation is ActivityCorrelation.EXPLICIT_CONTEXT
    assert network.attributes["ai_endpoint_observed"] is True
    assert network.attributes["ai_endpoint_provider"] == "openai"
    assert network.attributes["ai_attribution_basis"] == "provider_api_endpoint"
    assert network.attributes["ai_operation_observed"] is False
    assert network.content_policy == "metadata_only"
    assert "must-never-be-retained" not in str(evidence)
    assert "authorization" not in str(evidence)


def test_runtime_sensor_does_not_classify_lookalike_domain_or_invent_workload(
    tmp_path: Path,
) -> None:
    bundle = _write_bundle(
        tmp_path / "bundle",
        [_network_event("api.openai.com.evil.example")],
        planes=["network"],
    )

    evidence = RuntimeSensorConnector().collect(bundle)

    [activity] = evidence.activity.activities
    assert activity.attributes["ai_endpoint_observed"] is False
    assert "ai_endpoint_provider" not in activity.attributes
    workload = next(
        item for item in activity.entities if item.role is ActivityEntityRole.WORKLOAD
    )
    assert workload.asset is None
    assert workload.correlation is ActivityCorrelation.UNRESOLVED
    coverage = {item.plane: item for item in evidence.activity.coverage}
    assert coverage[NETWORK_PLANE].state is CoverageState.COMPLETE
    assert coverage[PROCESS_PLANE].state is CoverageState.NOT_SUPPORTED


def test_runtime_sensor_loss_attestation_makes_enabled_planes_partial(tmp_path: Path) -> None:
    bundle = _write_bundle(
        tmp_path / "bundle",
        [_process_event()],
        complete=False,
        loss_signals=["ring_buffer_lost_events=7"],
    )

    evidence = RuntimeSensorConnector().collect(bundle)

    assert {item.state for item in evidence.activity.coverage} == {CoverageState.PARTIAL}
    assert all("loss signals" in (item.detail or "") for item in evidence.activity.coverage)


def test_runtime_sensor_rejects_artifact_path_escape(tmp_path: Path) -> None:
    bundle = _write_bundle(tmp_path / "bundle", [])
    manifest = json.loads((bundle / "manifest.json").read_text())
    manifest["events"] = "../events.jsonl"
    (bundle / "manifest.json").write_text(json.dumps(manifest))

    with pytest.raises(RuntimeSensorImportError, match="remain inside"):
        RuntimeSensorConnector().collect(bundle)


def test_runtime_sensor_unsupported_records_fail_coverage_without_echoing_payload(
    tmp_path: Path,
) -> None:
    bundle = _write_bundle(
        tmp_path / "bundle",
        [
            {
                "class_uid": 9999,
                "time_dt": "2026-12-18T12:01:00Z",
                "metadata": {"uid": "unsupported"},
                "secret": "do-not-echo",
            }
        ],
    )

    evidence = RuntimeSensorConnector().collect(bundle)

    assert not evidence.activity.activities
    assert {item.state for item in evidence.activity.coverage} == {CoverageState.FAILED}
    assert "do-not-echo" not in str(evidence)


def test_runtime_sensor_duplicate_event_identity_is_partial_and_deduplicated(
    tmp_path: Path,
) -> None:
    event = _network_event()
    bundle = _write_bundle(tmp_path / "bundle", [event, event])

    evidence = RuntimeSensorConnector().collect(bundle)

    assert len(evidence.activity.activities) == 1
    assert {item.state for item in evidence.activity.coverage} == {CoverageState.PARTIAL}
    assert all(
        "duplicate metadata.uid" in (item.detail or "")
        for item in evidence.activity.coverage
    )
