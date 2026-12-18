"""Bounded OCSF ingestion for eBPF process and network-flow sensors.

The connector accepts metadata-only exports from a sensor pipeline. It does not
deploy a kernel program, capture packet payloads, or infer a model invocation from
encrypted traffic. Provider API endpoint matches are retained as endpoint
observations. AI workload links require an exact, manifest-declared binding.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from denali.domain import (
    ActivityBatch,
    ActivityCategory,
    ActivityCorrelation,
    ActivityEntity,
    ActivityEntityRole,
    ActivityOutcome,
    ActivityRecord,
    AssertionType,
    AssetAssertion,
    AssetKind,
    AssetRef,
    ConnectorCapabilities,
    Coverage,
    CoverageState,
    Evidence,
    InventoryBatch,
)
from denali.store.db import migrate
from denali.store.repository import PostgresInventoryRepository

CONNECTOR_ID = "denali.runtime_sensor"
CAPABILITIES = ConnectorCapabilities(inventory=True, activity=True)
MANIFEST_NAME = "manifest.json"
MANIFEST_SCHEMA_VERSION = 1
SENSOR_PLANE = "runtime_sensor_identity"
PROCESS_PLANE = "runtime_process"
NETWORK_PLANE = "runtime_network"
MAX_MANIFEST_BYTES = 512 * 1024
MAX_EVENTS_BYTES = 250 * 1024 * 1024
MAX_EVENTS = 500_000
MAX_BINDINGS = 10_000
SUPPORTED_CLASSES = frozenset({1007, 4001, 4002})
NETWORK_CLASSES = frozenset({4001, 4002})
SENSOR_TYPES = frozenset({"ebpf", "network_flow", "hybrid"})
CAPTURE_PLANES = frozenset({"process", "network"})

_AI_ENDPOINTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai", re.compile(r"^(?:[a-z0-9-]+\.)*api\.openai\.com$")),
    ("anthropic", re.compile(r"^(?:[a-z0-9-]+\.)*api\.anthropic\.com$")),
    ("azure_openai", re.compile(r"^[a-z0-9-]+\.openai\.azure\.com$")),
    (
        "aws_bedrock",
        re.compile(
            r"^bedrock-runtime(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?$"
        ),
    ),
    (
        "google_vertex_ai",
        re.compile(r"^(?:[a-z0-9-]+-)?aiplatform\.googleapis\.com$"),
    ),
    ("google_gemini", re.compile(r"^generativelanguage\.googleapis\.com$")),
    ("mistral", re.compile(r"^api\.mistral\.ai$")),
    ("cohere", re.compile(r"^api\.cohere\.com$")),
    ("groq", re.compile(r"^api\.groq\.com$")),
    ("together_ai", re.compile(r"^api\.together\.xyz$")),
)


class RuntimeSensorImportError(ValueError):
    """A bounded import error that never echoes arbitrary event content."""


@dataclass(frozen=True, slots=True)
class RuntimeSensorEvidence:
    inventory: InventoryBatch
    activity: ActivityBatch


@dataclass(frozen=True, slots=True)
class _Artifact:
    path: Path
    uri: str
    raw: bytes
    sha256: str


@dataclass(frozen=True, slots=True)
class _WorkloadBinding:
    container_uid: str | None
    pod_uid: str | None
    asset: AssetRef
    display_name: str | None

    def matches(self, *, container_uid: str | None, pod_uid: str | None) -> bool:
        return (
            (self.container_uid is None or self.container_uid == container_uid)
            and (self.pod_uid is None or self.pod_uid == pod_uid)
        )


@dataclass(frozen=True, slots=True)
class _LoadedBundle:
    manifest: dict[str, Any]
    manifest_artifact: _Artifact
    events_artifact: _Artifact
    events: tuple[tuple[int, dict[str, Any]], ...]
    bindings: tuple[_WorkloadBinding, ...]


class RuntimeSensorConnector:
    connector_id = CONNECTOR_ID
    capabilities = CAPABILITIES

    def collect(
        self,
        bundle_path: Path,
        *,
        connection_id: str | None = None,
        run_id: str | None = None,
    ) -> RuntimeSensorEvidence:
        loaded = load_bundle(bundle_path)
        collected_at = datetime.now(UTC)
        sensor = loaded.manifest["sensor"]
        capture = loaded.manifest["capture"]
        sensor_uid = _required_text(sensor.get("uid"), "sensor.uid", 512)
        sensor_name = _required_text(sensor.get("name"), "sensor.name", 512)
        sensor_type = _required_text(sensor.get("type"), "sensor.type", 64)
        scope_key = f"runtime-sensor:{sensor_uid}"
        connection = connection_id or f"runtime-sensor:{sensor_uid}"
        identity = run_id or f"runtime-sensor-{loaded.manifest_artifact.sha256[:20]}"
        sensor_ref = AssetRef(AssetKind.RUNTIME_SENSOR, f"runtime-sensor:{sensor_uid}")

        inventory = InventoryBatch(
            connector_id=f"{CONNECTOR_ID}.inventory",
            connection_id=connection,
            run_id=identity,
            scope_key=scope_key,
            collected_at=collected_at,
            coverage=(Coverage(SENSOR_PLANE, CoverageState.COMPLETE, scope_key),),
            assets=(
                AssetAssertion(
                    asset=sensor_ref,
                    coverage_plane=SENSOR_PLANE,
                    display_name=sensor_name,
                    assertion_type=AssertionType.OBSERVED,
                    confidence=1.0,
                    evidence=Evidence(
                        source_type="runtime_sensor_manifest",
                        locator=loaded.manifest_artifact.uri,
                        observed_at=collected_at,
                        payload={
                            "sha256": loaded.manifest_artifact.sha256,
                            "schema_version": MANIFEST_SCHEMA_VERSION,
                            "sensor_uid": sensor_uid,
                        },
                    ),
                    attributes={
                        "sensor_type": sensor_type,
                        "product_name": _optional_text(sensor.get("product_name"), 256),
                        "product_version": _optional_text(sensor.get("product_version"), 128),
                        "capture_source": capture["source"],
                        "capture_started_at": capture["started_at"],
                        "capture_ended_at": capture["ended_at"],
                        "capture_complete": capture["complete"],
                        "capture_planes": capture["planes"],
                        "loss_signals": capture["loss_signals"],
                        "content_policy": "metadata_only",
                    },
                ),
            ),
        )

        activities: dict[str, ActivityRecord] = {}
        warnings: list[str] = []
        for line_number, record in loaded.events:
            try:
                activity = _activity_record(
                    record,
                    line_number=line_number,
                    source=loaded.events_artifact,
                    observed_at=collected_at,
                    sensor_ref=sensor_ref,
                    sensor_uid=sensor_uid,
                    bindings=loaded.bindings,
                )
                if activity.source_uid in activities:
                    warnings.append(f"line {line_number}: duplicate metadata.uid")
                    continue
                activities[activity.source_uid] = activity
            except RuntimeSensorImportError as error:
                warnings.append(f"line {line_number}: {error}")

        capture_state, capture_detail = _capture_coverage(capture)
        if loaded.events and not activities:
            capture_state = CoverageState.FAILED
        elif warnings and capture_state is CoverageState.COMPLETE:
            capture_state = CoverageState.PARTIAL
        detail = _join_detail(capture_detail, "; ".join(warnings[:20]))
        declared_planes = set(capture["planes"])
        coverage = tuple(
            Coverage(
                plane,
                capture_state if name in declared_planes else CoverageState.NOT_SUPPORTED,
                scope_key,
                detail if name in declared_planes else f"{name} capture was not enabled",
            )
            for name, plane in (("process", PROCESS_PLANE), ("network", NETWORK_PLANE))
        )
        activity = ActivityBatch(
            connector_id=f"{CONNECTOR_ID}.ocsf",
            connection_id=connection,
            run_id=identity,
            scope_key=scope_key,
            collected_at=collected_at,
            coverage=coverage,
            activities=tuple(activities.values()),
        )
        return RuntimeSensorEvidence(inventory=inventory, activity=activity)


def load_bundle(path: Path) -> _LoadedBundle:
    try:
        root = path.expanduser().resolve(strict=True)
    except OSError as error:
        raise RuntimeSensorImportError("cannot read bundle directory") from error
    if not root.is_dir():
        raise RuntimeSensorImportError("bundle path must be a directory")
    manifest_artifact = _read_artifact(root, MANIFEST_NAME, MAX_MANIFEST_BYTES)
    manifest = _json_object(manifest_artifact.raw, "manifest")
    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise RuntimeSensorImportError("unsupported manifest schema_version")
    sensor = manifest.get("sensor")
    capture = manifest.get("capture")
    if not isinstance(sensor, dict) or not isinstance(capture, dict):
        raise RuntimeSensorImportError("manifest sensor and capture must be objects")
    sensor_type = _required_text(sensor.get("type"), "sensor.type", 64)
    if sensor_type not in SENSOR_TYPES:
        raise RuntimeSensorImportError("manifest sensor.type is unsupported")
    _required_text(sensor.get("uid"), "sensor.uid", 512)
    _required_text(sensor.get("name"), "sensor.name", 512)
    source = _required_text(capture.get("source"), "capture.source", 512)
    capture["source"] = source
    started = _parse_time(capture.get("started_at"), "capture.started_at")
    ended = _parse_time(capture.get("ended_at"), "capture.ended_at")
    if ended < started:
        raise RuntimeSensorImportError("capture.ended_at precedes capture.started_at")
    if not isinstance(capture.get("complete"), bool):
        raise RuntimeSensorImportError("capture.complete must be a boolean")
    planes = capture.get("planes")
    if (
        not isinstance(planes, list)
        or not planes
        or any(item not in CAPTURE_PLANES for item in planes)
        or len(set(planes)) != len(planes)
    ):
        raise RuntimeSensorImportError("capture.planes must contain unique supported planes")
    capture["planes"] = planes
    loss_signals = capture.get("loss_signals", [])
    if (
        not isinstance(loss_signals, list)
        or len(loss_signals) > 100
        or any(_optional_text(item, 512) is None for item in loss_signals)
    ):
        raise RuntimeSensorImportError("capture.loss_signals must be a bounded string array")
    capture["loss_signals"] = [str(item).strip() for item in loss_signals]
    events_name = _required_text(manifest.get("events"), "events", 512)
    events_artifact = _read_artifact(root, events_name, MAX_EVENTS_BYTES)
    events = _jsonl(events_artifact)
    bindings = _bindings(manifest.get("workload_bindings", []))
    return _LoadedBundle(
        manifest=manifest,
        manifest_artifact=manifest_artifact,
        events_artifact=events_artifact,
        events=events,
        bindings=bindings,
    )


def _activity_record(
    record: dict[str, Any],
    *,
    line_number: int,
    source: _Artifact,
    observed_at: datetime,
    sensor_ref: AssetRef,
    sensor_uid: str,
    bindings: tuple[_WorkloadBinding, ...],
) -> ActivityRecord:
    class_uid = record.get("class_uid")
    if class_uid not in SUPPORTED_CLASSES:
        raise RuntimeSensorImportError("record is not a supported process or network class")
    metadata = record.get("metadata") if isinstance(record.get("metadata"), dict) else {}
    source_uid = _identity_text(metadata.get("uid"), "record metadata.uid", 2_048)
    if not source_uid:
        raise RuntimeSensorImportError("record is missing metadata.uid")
    occurred_at = _event_time(record)
    container = record.get("container") if isinstance(record.get("container"), dict) else {}
    pod = record.get("kubernetes_pod")
    pod = pod if isinstance(pod, dict) else record.get("pod")
    pod = pod if isinstance(pod, dict) else {}
    container_uid = _identity_text(container.get("uid"), "container.uid", 512)
    pod_uid = _identity_text(pod.get("uid"), "pod.uid", 512)
    process = record.get("actor") if isinstance(record.get("actor"), dict) else {}
    process = process.get("process") if isinstance(process.get("process"), dict) else {}
    if not process and isinstance(record.get("process"), dict):
        process = record["process"]
    process_name = _optional_text(process.get("name") or process.get("binary"), 1_024)
    process_uid = _identity_text(
        process.get("uid") or process.get("exec_uid"), "process uid", 1_024
    )
    pid = process.get("pid") if type(process.get("pid")) is int else None
    action = (_optional_text(record.get("action"), 128) or "").casefold()
    disposition = (_optional_text(record.get("disposition"), 128) or "").casefold()
    status = (_optional_text(record.get("status"), 128) or "").casefold()
    outcome = (
        ActivityOutcome.FAILURE
        if action in {"denied", "blocked"}
        or disposition in {"denied", "blocked"}
        or status in {"failure", "error"}
        else ActivityOutcome.SUCCESS
        if action == "allowed" or status == "success"
        else ActivityOutcome.UNKNOWN
    )
    entities: list[ActivityEntity] = [
        ActivityEntity(
            role=ActivityEntityRole.RESOURCE,
            external_uid=sensor_uid,
            display_name=sensor_uid,
            asset=sensor_ref,
            correlation=ActivityCorrelation.EXACT_IDENTIFIER,
            confidence=1.0,
            attributes={"resource_type": "runtime_sensor"},
        )
    ]
    workload_uid = container_uid or pod_uid
    if workload_uid:
        matches = [
            item
            for item in bindings
            if item.matches(container_uid=container_uid, pod_uid=pod_uid)
        ]
        if len(matches) > 1:
            raise RuntimeSensorImportError("event matches multiple workload bindings")
        binding = matches[0] if matches else None
        entities.append(
            ActivityEntity(
                role=ActivityEntityRole.WORKLOAD,
                external_uid=workload_uid,
                display_name=binding.display_name if binding else workload_uid,
                asset=binding.asset if binding else None,
                correlation=(
                    ActivityCorrelation.EXPLICIT_CONTEXT
                    if binding
                    else ActivityCorrelation.UNRESOLVED
                ),
                confidence=1.0 if binding else 0.0,
                attributes={
                    **({"container_uid": container_uid} if container_uid else {}),
                    **({"pod_uid": pod_uid} if pod_uid else {}),
                },
            )
        )
    if process_name:
        entities.append(
            ActivityEntity(
                role=ActivityEntityRole.ACTOR,
                external_uid=(
                    process_uid
                    or f"{workload_uid or sensor_uid}:pid:{pid}:{process_name}"
                ),
                display_name=process_name,
                attributes={"pid": pid} if pid is not None else {},
            )
        )

    dst = record.get("dst_endpoint") if isinstance(record.get("dst_endpoint"), dict) else {}
    domain = _identity_text(
        dst.get("domain") or dst.get("hostname"), "destination domain", 512
    )
    ip = _identity_text(dst.get("ip"), "destination IP", 128)
    port_value = dst.get("port")
    if port_value is not None and (
        type(port_value) is not int or not 1 <= port_value <= 65_535
    ):
        raise RuntimeSensorImportError("destination port is invalid")
    port = port_value
    protocol = _optional_text(record.get("protocol_name") or dst.get("svc_name"), 64)
    category = ActivityCategory.OTHER
    activity_name = "runtime_sensor.ocsf.process"
    title = "Process execution observed by runtime sensor"
    endpoint_provider: str | None = None
    if class_uid in NETWORK_CLASSES:
        if not domain and not ip:
            raise RuntimeSensorImportError("network record is missing a destination")
        destination_uid = f"{domain or ip}:{port}" if port is not None else str(domain or ip)
        entities.append(
            ActivityEntity(
                role=ActivityEntityRole.RESOURCE,
                external_uid=destination_uid,
                display_name=destination_uid,
                attributes={"resource_type": "network_destination"},
            )
        )
        endpoint_provider = _ai_endpoint_provider(domain)
        category = ActivityCategory.DATA_ACCESS
        activity_name = "runtime_sensor.ocsf.network"
        title = "Network connection observed by runtime sensor"
    elif not process_name:
        raise RuntimeSensorImportError("process record is missing process identity")

    request = record.get("http_request") if isinstance(record.get("http_request"), dict) else {}
    digest = hashlib.sha256(
        json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    product = metadata.get("product") if isinstance(metadata.get("product"), dict) else {}
    schema_version = _optional_text(metadata.get("version"), 64)
    attributes = {
        "ocsf_class_uid": class_uid,
        "ocsf_class_name": _optional_text(record.get("class_name"), 256),
        "ocsf_activity_id": record.get("activity_id")
        if type(record.get("activity_id")) is int
        else None,
        "ocsf_activity_name": _optional_text(record.get("activity_name"), 256),
        "action": _optional_text(record.get("action"), 128),
        "disposition": _optional_text(record.get("disposition"), 128),
        "status": _optional_text(record.get("status"), 128),
        "destination_domain": domain,
        "destination_ip": ip,
        "destination_port": port,
        "network_protocol": protocol,
        "process_name": process_name,
        "process_pid": pid,
        "container_uid": container_uid,
        "pod_uid": pod_uid,
        "http_method": _optional_text(request.get("http_method"), 64),
        "ai_endpoint_observed": endpoint_provider is not None,
        "ai_endpoint_provider": endpoint_provider,
        "ai_attribution_basis": "provider_api_endpoint" if endpoint_provider else None,
        "ai_operation_observed": False if endpoint_provider else None,
    }
    return ActivityRecord(
        source_uid=source_uid,
        category=category,
        activity_name=activity_name,
        title=title,
        occurred_at=occurred_at,
        observed_at=observed_at,
        outcome=outcome,
        provider="runtime_sensor",
        telemetry_convention=f"ocsf/{schema_version or 'unknown'}",
        content_policy="metadata_only",
        entities=tuple(entities),
        evidence=Evidence(
            source_type="runtime_sensor_ocsf_jsonl",
            locator=f"{source.uri}#line={line_number}",
            observed_at=observed_at,
            payload={
                "record_sha256": digest,
                "file_sha256": source.sha256,
                "metadata_uid": source_uid,
                "class_uid": class_uid,
                "schema_version": schema_version,
                "product_name": _optional_text(product.get("name"), 256),
                "product_version": _optional_text(product.get("version"), 128),
            },
        ),
        attributes={key: value for key, value in attributes.items() if value is not None},
    )


def _bindings(value: Any) -> tuple[_WorkloadBinding, ...]:
    if not isinstance(value, list) or len(value) > MAX_BINDINGS:
        raise RuntimeSensorImportError("workload_bindings must be a bounded array")
    output: list[_WorkloadBinding] = []
    selectors: set[tuple[str | None, str | None]] = set()
    for item in value:
        if not isinstance(item, dict):
            raise RuntimeSensorImportError("workload binding must be an object")
        selector = item.get("selector")
        asset = item.get("asset")
        if not isinstance(selector, dict) or not isinstance(asset, dict):
            raise RuntimeSensorImportError("workload binding selector and asset are required")
        if set(selector) - {"container_uid", "pod_uid"} or not selector:
            raise RuntimeSensorImportError("workload binding selector fields are unsupported")
        container_uid = _identity_text(
            selector.get("container_uid"), "workload binding container_uid", 512
        )
        pod_uid = _identity_text(
            selector.get("pod_uid"), "workload binding pod_uid", 512
        )
        if not container_uid and not pod_uid:
            raise RuntimeSensorImportError("workload binding selector is empty")
        selector_key = (container_uid, pod_uid)
        if selector_key in selectors:
            raise RuntimeSensorImportError("workload binding selector is duplicated")
        selectors.add(selector_key)
        if asset.get("kind") != AssetKind.AI_WORKLOAD.value:
            raise RuntimeSensorImportError("workload binding asset kind must be ai_workload")
        natural_key = _required_text(
            asset.get("natural_key"), "workload binding asset.natural_key", 2_048
        )
        output.append(
            _WorkloadBinding(
                container_uid=container_uid,
                pod_uid=pod_uid,
                asset=AssetRef(AssetKind.AI_WORKLOAD, natural_key),
                display_name=_optional_text(item.get("display_name"), 512),
            )
        )
    return tuple(output)


def _capture_coverage(capture: dict[str, Any]) -> tuple[CoverageState, str | None]:
    loss_signals = capture["loss_signals"]
    if capture["complete"] and not loss_signals:
        return CoverageState.COMPLETE, None
    detail: list[str] = []
    if not capture["complete"]:
        detail.append("capture manifest reports an incomplete interval")
    if loss_signals:
        detail.append("loss signals=" + ",".join(loss_signals[:20]))
    return CoverageState.PARTIAL, "; ".join(detail)


def _ai_endpoint_provider(domain: str | None) -> str | None:
    if not domain:
        return None
    normalized = domain.casefold().rstrip(".")
    return next(
        (provider for provider, pattern in _AI_ENDPOINTS if pattern.fullmatch(normalized)),
        None,
    )


def _read_artifact(root: Path, name: str, limit: int) -> _Artifact:
    candidate = Path(name)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise RuntimeSensorImportError("artifact path must remain inside the bundle")
    unresolved = root / candidate
    if unresolved.is_symlink():
        raise RuntimeSensorImportError("bundle artifact must not be a symbolic link")
    try:
        resolved = unresolved.resolve(strict=True)
        resolved.relative_to(root)
        size = resolved.stat().st_size
    except (OSError, ValueError) as error:
        raise RuntimeSensorImportError("cannot read bundle artifact") from error
    if not resolved.is_file():
        raise RuntimeSensorImportError("bundle artifact must be a regular file")
    if size > limit:
        raise RuntimeSensorImportError("bundle artifact exceeds its safety limit")
    try:
        raw = resolved.read_bytes()
    except OSError as error:
        raise RuntimeSensorImportError("cannot read bundle artifact") from error
    return _Artifact(resolved, resolved.as_uri(), raw, hashlib.sha256(raw).hexdigest())


def _json_object(raw: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            raw,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RuntimeSensorImportError) as error:
        raise RuntimeSensorImportError(f"{label} is not valid strict JSON") from error
    if not isinstance(value, dict):
        raise RuntimeSensorImportError(f"{label} root must be an object")
    return value


def _jsonl(artifact: _Artifact) -> tuple[tuple[int, dict[str, Any]], ...]:
    try:
        lines = artifact.raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise RuntimeSensorImportError("events JSONL is not UTF-8") from error
    output: list[tuple[int, dict[str, Any]]] = []
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if len(output) >= MAX_EVENTS:
            raise RuntimeSensorImportError("events JSONL exceeds the record safety limit")
        try:
            value = json.loads(
                line,
                object_pairs_hook=_unique_json_object,
                parse_constant=_reject_json_constant,
            )
        except (json.JSONDecodeError, RuntimeSensorImportError) as error:
            raise RuntimeSensorImportError(
                f"events line {line_number} is not valid strict JSON"
            ) from error
        if not isinstance(value, dict):
            raise RuntimeSensorImportError(f"events line {line_number} is not an object")
        output.append((line_number, value))
    return tuple(output)


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    output: dict[str, Any] = {}
    for key, value in pairs:
        if key in output:
            raise RuntimeSensorImportError("JSON contains a duplicate key")
        output[key] = value
    return output


def _reject_json_constant(value: str) -> None:
    raise RuntimeSensorImportError("JSON contains a non-finite number")


def _event_time(record: dict[str, Any]) -> datetime:
    value = record.get("time")
    if isinstance(value, int | float) and not isinstance(value, bool):
        seconds = value / 1_000 if value > 10_000_000_000 else value
        try:
            return datetime.fromtimestamp(seconds, UTC)
        except (OverflowError, OSError, ValueError):
            pass
    return _parse_time(record.get("time_dt"), "event time")


def _parse_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise RuntimeSensorImportError(f"{label} must be an ISO-8601 timestamp")
    try:
        output = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise RuntimeSensorImportError(f"{label} must be an ISO-8601 timestamp") from error
    if output.tzinfo is None:
        raise RuntimeSensorImportError(f"{label} must include a timezone")
    return output


def _required_text(value: Any, label: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit:
        raise RuntimeSensorImportError(f"manifest {label} is missing or invalid")
    return value.strip()


def _identity_text(value: Any, label: str, limit: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > limit:
        raise RuntimeSensorImportError(f"{label} is invalid")
    return value.strip()


def _optional_text(value: Any, limit: int) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    output = value.strip()
    return output if len(output) <= limit else output[:limit]


def _join_detail(*parts: str | None) -> str | None:
    output = "; ".join(part for part in parts if part)
    return output[:4_000] or None


def import_main() -> None:
    parser = argparse.ArgumentParser(
        description="Import metadata-only OCSF eBPF/process and network sensor evidence"
    )
    parser.add_argument("bundle", type=Path, help="directory containing manifest.json")
    parser.add_argument("--connection-id", help="stable runtime sensor connection id")
    parser.add_argument(
        "--tenant-id",
        default=os.environ.get("DENALI_TENANT_ID", "00000000-0000-4000-8000-000000000001"),
    )
    parser.add_argument("--dsn", default=os.environ.get("DENALI_DSN"))
    args = parser.parse_args()
    if not args.dsn:
        raise SystemExit("--dsn or DENALI_DSN is required")
    try:
        evidence = RuntimeSensorConnector().collect(
            args.bundle, connection_id=args.connection_id
        )
    except RuntimeSensorImportError as error:
        raise SystemExit(str(error)) from error
    migrate(args.dsn)
    repository = PostgresInventoryRepository(args.dsn)
    inventory = repository.ingest(args.tenant_id, evidence.inventory)
    activity = repository.ingest_activity(args.tenant_id, evidence.activity)
    states = {item.state.value for item in evidence.activity.coverage}
    print(
        f"Imported {inventory['assets']} runtime sensor assets and "
        f"{activity['activities']} activities; coverage={','.join(sorted(states))}"
    )
    if CoverageState.FAILED.value in states:
        raise SystemExit(2)


if __name__ == "__main__":
    import_main()
