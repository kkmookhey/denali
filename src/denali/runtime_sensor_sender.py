"""Privacy-bounded runtime-sensor reference sender for hosted evidence."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import ipaddress
import json
import os
import re
import sys
import zipfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from denali.connectors.runtime_sensor import (
    CAPTURE_PLANES,
    MAX_BINDINGS,
    SUPPORTED_CLASSES,
    RuntimeSensorImportError,
    load_bundle,
)
from denali.runtime_evidence_protocol import RUNTIME_EVIDENCE_LOSS_REASONS
from denali.runtime_evidence_sender import (
    PreparedEvidenceArchive,
    RuntimeEvidenceSenderError,
    RuntimeEvidenceSpool,
    SenderStateError,
    SenderStateStore,
    canonical_json,
    enroll_sender,
)

MAX_HOSTED_ARCHIVE_BYTES = 262_144_000
MAX_HOSTED_EVENT_LINE_BYTES = 1024 * 1024

_EVENTS_NAME = "events.jsonl"
_CANONICAL_SENSOR_UID = "server-bound-runtime-sensor"
_CANONICAL_SENSOR_NAME = "Runtime evidence sensor"
_CANONICAL_CAPTURE_SOURCE = "denali-runtime-sensor-sender"
_CLASS_NAMES = {
    1007: "Process Activity",
    4001: "Network Activity",
    4002: "HTTP Activity",
}
_NETWORK_CLASSES = frozenset({4001, 4002})
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_SAFE_PROCESS_NAME = re.compile(r"^[A-Za-z0-9_./:@+\-]{1,1024}$")
_SAFE_PROTOCOL = re.compile(r"^[A-Za-z0-9_.:+\-]{1,64}$")
_SAFE_HTTP_METHOD = re.compile(r"^[A-Z][A-Z0-9_-]{0,31}$")
_SAFE_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SAFE_IDENTITY = re.compile(r"^[A-Za-z0-9/_.:@+=%#~,\-]+$")


class RuntimeSensorSenderError(RuntimeEvidenceSenderError):
    """A bounded runtime-sensor sender failure."""


@dataclass(frozen=True, slots=True)
class PreparedRuntimeSensorArchive:
    """A prepared archive plus metadata-only workload-resolution counts."""

    archive: PreparedEvidenceArchive
    declared_exact_binding_events: int
    unresolved_binding_events: int
    identity_unavailable_events: int


def prepare_runtime_sensor_archive(
    bundle_path: Path,
    store: SenderStateStore,
) -> PreparedRuntimeSensorArchive:
    """Validate, privacy-project, and deterministically archive one sensor bundle."""

    try:
        loaded = load_bundle(bundle_path)
    except RuntimeSensorImportError as error:
        raise RuntimeSensorSenderError(str(error)) from error

    manifest, bindings = _hosted_manifest(loaded.manifest)
    binding_index = _binding_index(bindings)
    exact = 0
    unresolved = 0
    unavailable = 0
    started = _parse_time(manifest["capture"]["started_at"], "capture.started_at")
    ended = _parse_time(manifest["capture"]["ended_at"], "capture.ended_at")
    manifest["capture"]["started_at"] = _format_time(started)
    manifest["capture"]["ended_at"] = _format_time(ended)
    output = store.staging_path()
    try:
        with zipfile.ZipFile(
            output,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=6,
            allowZip64=False,
        ) as archive:
            _write_member(archive, "manifest.json", canonical_json(manifest))
            with archive.open(_member_info(_EVENTS_NAME), mode="w") as stream:
                for _line_number, record in loaded.events:
                    projected = _hosted_ocsf_record(record)
                    matches = _matching_bindings(binding_index, projected)
                    if len(matches) > 1:
                        raise RuntimeSensorSenderError(
                            "runtime sensor event matches multiple workload bindings"
                        )
                    container_uid, pod_uid = _event_workload_identity(projected)
                    if matches:
                        exact += 1
                    elif container_uid or pod_uid:
                        unresolved += 1
                    else:
                        unavailable += 1
                    line = canonical_json(projected) + b"\n"
                    if len(line) > MAX_HOSTED_EVENT_LINE_BYTES:
                        raise RuntimeSensorSenderError(
                            "runtime sensor hosted event exceeds its byte bound"
                        )
                    stream.write(line)
        os.chmod(output, 0o600)
        size = output.stat().st_size
        if not 1 <= size <= MAX_HOSTED_ARCHIVE_BYTES:
            raise RuntimeSensorSenderError(
                "runtime sensor hosted archive exceeds its compressed bound"
            )
        prepared = PreparedEvidenceArchive(
            path=output,
            sha256=_file_sha256(output),
            size_bytes=size,
            observed_started_at=started,
            observed_ended_at=ended,
        )
        return PreparedRuntimeSensorArchive(
            archive=prepared,
            declared_exact_binding_events=exact,
            unresolved_binding_events=unresolved,
            identity_unavailable_events=unavailable,
        )
    except RuntimeEvidenceSenderError:
        output.unlink(missing_ok=True)
        raise
    except (OSError, ValueError, zipfile.BadZipFile, zipfile.LargeZipFile) as error:
        output.unlink(missing_ok=True)
        raise RuntimeSensorSenderError(
            "cannot prepare hosted runtime sensor archive"
        ) from error


def _hosted_manifest(
    value: dict[str, Any],
) -> tuple[dict[str, Any], tuple[dict[str, Any], ...]]:
    capture = value.get("capture")
    sensor = value.get("sensor")
    if not isinstance(capture, dict) or not isinstance(sensor, dict):
        raise RuntimeSensorSenderError("runtime sensor manifest is invalid")
    sensor_type = _safe_token(sensor.get("type"), "sensor.type")
    planes = capture.get("planes")
    if (
        not isinstance(planes, list)
        or not planes
        or len(planes) > len(CAPTURE_PLANES)
        or any(item not in CAPTURE_PLANES for item in planes)
        or len(set(planes)) != len(planes)
    ):
        raise RuntimeSensorSenderError("runtime sensor capture planes are invalid")
    complete = capture.get("complete")
    if not isinstance(complete, bool):
        raise RuntimeSensorSenderError("runtime sensor capture completeness is invalid")
    bindings = _hosted_bindings(value.get("workload_bindings", []))
    return (
        {
            "schema_version": 1,
            "sensor": {
                "uid": _CANONICAL_SENSOR_UID,
                "name": _CANONICAL_SENSOR_NAME,
                "type": sensor_type,
            },
            "capture": {
                "source": _CANONICAL_CAPTURE_SOURCE,
                "started_at": capture.get("started_at"),
                "ended_at": capture.get("ended_at"),
                "complete": complete,
                "loss_signals": _hosted_loss_signals(
                    capture.get("loss_signals", []), complete=complete
                ),
                "planes": list(planes),
            },
            "events": _EVENTS_NAME,
            "workload_bindings": list(bindings),
        },
        bindings,
    )


def _hosted_loss_signals(value: Any, *, complete: bool) -> list[str]:
    if not isinstance(value, list) or len(value) > 100:
        raise RuntimeSensorSenderError("runtime sensor loss signals are invalid")
    output: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > 512:
            raise RuntimeSensorSenderError("runtime sensor loss signals are invalid")
        normalized = item.strip()
        output.add(
            normalized
            if normalized in RUNTIME_EVIDENCE_LOSS_REASONS
            else "telemetry_interrupted"
        )
    if not complete:
        output.add("telemetry_interrupted")
    return sorted(output)


def _hosted_bindings(value: Any) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, list) or len(value) > MAX_BINDINGS:
        raise RuntimeSensorSenderError("runtime sensor workload bindings are invalid")
    output: list[dict[str, Any]] = []
    seen: set[tuple[str | None, str | None]] = set()
    for item in value:
        if not isinstance(item, dict):
            raise RuntimeSensorSenderError("runtime sensor workload binding is invalid")
        selector = item.get("selector")
        asset = item.get("asset")
        if not isinstance(selector, dict) or not isinstance(asset, dict):
            raise RuntimeSensorSenderError("runtime sensor workload binding is invalid")
        if set(selector) - {"container_uid", "pod_uid"} or not selector:
            raise RuntimeSensorSenderError(
                "runtime sensor workload binding selector is invalid"
            )
        container_uid = _optional_identity(
            selector.get("container_uid"), 512, "workload binding container_uid"
        )
        pod_uid = _optional_identity(
            selector.get("pod_uid"), 512, "workload binding pod_uid"
        )
        if not container_uid and not pod_uid:
            raise RuntimeSensorSenderError(
                "runtime sensor workload binding selector is empty"
            )
        key = (container_uid, pod_uid)
        if key in seen:
            raise RuntimeSensorSenderError(
                "runtime sensor workload binding selector is duplicated"
            )
        seen.add(key)
        if asset.get("kind") != "ai_workload":
            raise RuntimeSensorSenderError(
                "runtime sensor workload binding asset kind is invalid"
            )
        natural_key = _required_identity(
            asset.get("natural_key"), 2_048, "workload binding asset.natural_key"
        )
        output.append(
            {
                "selector": {
                    **({"container_uid": container_uid} if container_uid else {}),
                    **({"pod_uid": pod_uid} if pod_uid else {}),
                },
                "asset": {"kind": "ai_workload", "natural_key": natural_key},
            }
        )
    return tuple(output)


def _hosted_ocsf_record(value: dict[str, Any]) -> dict[str, Any]:
    class_uid = value.get("class_uid")
    if type(class_uid) is not int or class_uid not in SUPPORTED_CLASSES:
        raise RuntimeSensorSenderError("runtime sensor OCSF class is unsupported")
    metadata = value.get("metadata") if isinstance(value.get("metadata"), dict) else {}
    metadata_uid = _required_opaque_identity(
        "event",
        metadata.get("uid"), 2_048, "event metadata.uid"
    )
    output: dict[str, Any] = {
        "class_uid": class_uid,
        "class_name": _CLASS_NAMES[class_uid],
        "time_dt": _format_time(_event_time(value)),
        "metadata": {"uid": metadata_uid},
    }
    metadata_version = _optional_token(metadata.get("version"), 64, "metadata.version")
    if metadata_version:
        output["metadata"]["version"] = metadata_version
    activity_id = value.get("activity_id")
    if activity_id is not None:
        if type(activity_id) is not int or not 0 <= activity_id <= 2_147_483_647:
            raise RuntimeSensorSenderError("runtime sensor activity_id is invalid")
        output["activity_id"] = activity_id

    container = value.get("container") if isinstance(value.get("container"), dict) else {}
    pod = value.get("kubernetes_pod")
    pod = pod if isinstance(pod, dict) else value.get("pod")
    pod = pod if isinstance(pod, dict) else {}
    container_uid = _optional_identity(container.get("uid"), 512, "container.uid")
    pod_uid = _optional_identity(pod.get("uid"), 512, "pod.uid")
    if container_uid:
        output["container"] = {"uid": container_uid}
    if pod_uid:
        output["kubernetes_pod"] = {"uid": pod_uid}

    actor = value.get("actor") if isinstance(value.get("actor"), dict) else {}
    process = actor.get("process") if isinstance(actor.get("process"), dict) else {}
    if not process and isinstance(value.get("process"), dict):
        process = value["process"]
    hosted_process: dict[str, Any] = {}
    process_uid = _optional_opaque_identity(
        "process",
        process.get("uid") or process.get("exec_uid"), 1_024, "process uid"
    )
    if process_uid:
        hosted_process["uid"] = process_uid
    process_name = process.get("name") or process.get("binary")
    if process_name is not None:
        if not isinstance(process_name, str) or _SAFE_PROCESS_NAME.fullmatch(process_name) is None:
            raise RuntimeSensorSenderError("runtime sensor process name is invalid")
        hosted_process["name"] = process_name
    pid = process.get("pid")
    if pid is not None:
        if type(pid) is not int or not 0 <= pid <= 4_294_967_295:
            raise RuntimeSensorSenderError("runtime sensor process pid is invalid")
        hosted_process["pid"] = pid
    if hosted_process:
        output["actor"] = {"process": hosted_process}
    elif class_uid == 1007:
        raise RuntimeSensorSenderError("runtime sensor process event lacks process identity")

    for field in ("action", "disposition", "status"):
        token = _optional_token(value.get(field), 128, field)
        if token:
            output[field] = token

    if class_uid in _NETWORK_CLASSES:
        endpoint = (
            value.get("dst_endpoint")
            if isinstance(value.get("dst_endpoint"), dict)
            else {}
        )
        hosted_endpoint: dict[str, Any] = {}
        raw_domain = endpoint.get("domain") or endpoint.get("hostname")
        if raw_domain is not None:
            hosted_endpoint["domain"] = _domain(raw_domain)
        raw_ip = endpoint.get("ip")
        if raw_ip is not None:
            hosted_endpoint["ip"] = _ip(raw_ip)
        if "domain" not in hosted_endpoint and "ip" not in hosted_endpoint:
            raise RuntimeSensorSenderError(
                "runtime sensor network event lacks destination identity"
            )
        port = endpoint.get("port")
        if port is not None:
            if type(port) is not int or not 1 <= port <= 65_535:
                raise RuntimeSensorSenderError("runtime sensor destination port is invalid")
            hosted_endpoint["port"] = port
        service = endpoint.get("svc_name")
        if service is not None:
            hosted_endpoint["svc_name"] = _protocol(service, "destination service")
        output["dst_endpoint"] = hosted_endpoint

        protocol = value.get("protocol_name")
        if protocol is not None:
            output["protocol_name"] = _protocol(protocol, "network protocol")
        request = (
            value.get("http_request")
            if isinstance(value.get("http_request"), dict)
            else {}
        )
        method = request.get("http_method")
        if method is not None:
            if not isinstance(method, str):
                raise RuntimeSensorSenderError("runtime sensor HTTP method is invalid")
            normalized_method = method.strip().upper()
            if _SAFE_HTTP_METHOD.fullmatch(normalized_method) is None:
                raise RuntimeSensorSenderError("runtime sensor HTTP method is invalid")
            output["http_request"] = {"http_method": normalized_method}
    return output


def _binding_index(
    bindings: tuple[dict[str, Any], ...],
) -> dict[tuple[str | None, str | None], dict[str, Any]]:
    return {
        (
            binding["selector"].get("container_uid"),
            binding["selector"].get("pod_uid"),
        ): binding
        for binding in bindings
    }


def _matching_bindings(
    index: dict[tuple[str | None, str | None], dict[str, Any]],
    event: dict[str, Any],
) -> tuple[dict[str, Any], ...]:
    container_uid, pod_uid = _event_workload_identity(event)
    keys = tuple(
        key
        for key in (
            (container_uid, pod_uid) if container_uid and pod_uid else None,
            (container_uid, None) if container_uid else None,
            (None, pod_uid) if pod_uid else None,
        )
        if key is not None
    )
    return tuple(index[key] for key in keys if key in index)


def _event_workload_identity(event: dict[str, Any]) -> tuple[str | None, str | None]:
    container = event.get("container")
    pod = event.get("kubernetes_pod")
    return (
        container.get("uid") if isinstance(container, dict) else None,
        pod.get("uid") if isinstance(pod, dict) else None,
    )


def _event_time(value: dict[str, Any]) -> datetime:
    raw = value.get("time")
    if isinstance(raw, int | float) and not isinstance(raw, bool):
        seconds = raw / 1_000 if raw > 10_000_000_000 else raw
        try:
            return datetime.fromtimestamp(seconds, UTC)
        except (OverflowError, OSError, ValueError):
            pass
    return _parse_time(value.get("time_dt"), "event time")


def _parse_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        raise RuntimeSensorSenderError(f"runtime sensor {label} is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise RuntimeSensorSenderError(f"runtime sensor {label} is invalid") from error
    if parsed.tzinfo is None:
        raise RuntimeSensorSenderError(f"runtime sensor {label} lacks a timezone")
    return parsed.astimezone(UTC)


def _required_identity(value: Any, limit: int, label: str) -> str:
    output = _optional_identity(value, limit, label)
    if output is None:
        raise RuntimeSensorSenderError(f"runtime sensor {label} is missing")
    return output


def _required_opaque_identity(label_prefix: str, value: Any, limit: int, label: str) -> str:
    value_text = _required_identity(value, limit, label)
    return f"{label_prefix}:{hashlib.sha256(value_text.encode()).hexdigest()}"


def _optional_opaque_identity(
    label_prefix: str, value: Any, limit: int, label: str
) -> str | None:
    value_text = _optional_identity(value, limit, label)
    if value_text is None:
        return None
    return f"{label_prefix}:{hashlib.sha256(value_text.encode()).hexdigest()}"


def _optional_identity(value: Any, limit: int, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise RuntimeSensorSenderError(f"runtime sensor {label} is invalid")
    output = value.strip()
    if (
        not output
        or len(output.encode("utf-8")) > limit
        or any(ord(character) < 32 or ord(character) == 127 for character in output)
        or _SAFE_IDENTITY.fullmatch(output) is None
    ):
        raise RuntimeSensorSenderError(f"runtime sensor {label} is invalid")
    return output


def _safe_token(value: Any, label: str) -> str:
    output = _optional_token(value, 128, label)
    if output is None:
        raise RuntimeSensorSenderError(f"runtime sensor {label} is missing")
    return output


def _optional_token(value: Any, limit: int, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise RuntimeSensorSenderError(f"runtime sensor {label} is invalid")
    output = value.strip()
    if not output or len(output) > limit or _SAFE_TOKEN.fullmatch(output) is None:
        raise RuntimeSensorSenderError(f"runtime sensor {label} is invalid")
    return output


def _domain(value: Any) -> str:
    if not isinstance(value, str):
        raise RuntimeSensorSenderError("runtime sensor destination domain is invalid")
    output = value.strip().casefold().rstrip(".")
    labels = output.split(".")
    if (
        not output
        or len(output) > 253
        or any(_SAFE_DOMAIN_LABEL.fullmatch(label) is None for label in labels)
    ):
        raise RuntimeSensorSenderError("runtime sensor destination domain is invalid")
    return output


def _ip(value: Any) -> str:
    if not isinstance(value, str):
        raise RuntimeSensorSenderError("runtime sensor destination IP is invalid")
    try:
        return ipaddress.ip_address(value.strip()).compressed
    except ValueError as error:
        raise RuntimeSensorSenderError("runtime sensor destination IP is invalid") from error


def _protocol(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise RuntimeSensorSenderError(f"runtime sensor {label} is invalid")
    output = value.strip().casefold()
    if _SAFE_PROTOCOL.fullmatch(output) is None:
        raise RuntimeSensorSenderError(f"runtime sensor {label} is invalid")
    return output


def _write_member(archive: zipfile.ZipFile, name: str, raw: bytes) -> None:
    archive.writestr(_member_info(name), raw)


def _member_info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100600 << 16
    info.create_system = 3
    return info


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _format_time(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _state_store(value: str | None) -> SenderStateStore:
    raw = value or os.environ.get("DENALI_RUNTIME_SENDER_STATE_DIR")
    if not raw:
        raise SenderStateError(
            "--state-dir or DENALI_RUNTIME_SENDER_STATE_DIR is required"
        )
    return SenderStateStore(Path(raw))


def _require_runtime_sensor_identity(store: SenderStateStore) -> None:
    identity, _private_key = store.load_identity()
    if identity.source_contract != "runtime_sensor":
        raise SenderStateError("runtime evidence sender source contract differs")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Send bounded metadata-only process/network evidence to Denali"
    )
    parser.add_argument(
        "--state-dir",
        help="private sender identity and bounded spool directory",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    enroll = commands.add_parser("enroll", help="consume a one-time Denali enrollment token")
    enroll.add_argument("--origin", required=True, help="Denali same-origin HTTPS origin")

    enqueue = commands.add_parser(
        "enqueue", help="sanitize and queue one runtime-sensor bundle"
    )
    enqueue.add_argument("bundle", type=Path)
    enqueue.add_argument("--max-buffer-batches", type=int, default=128)
    enqueue.add_argument("--max-buffer-bytes", type=int, default=512 * 1024 * 1024)

    loss = commands.add_parser("record-loss", help="durably record missing source sequences")
    loss.add_argument("--count", type=int, required=True)
    loss.add_argument(
        "--reason",
        required=True,
        choices=sorted(RUNTIME_EVIDENCE_LOSS_REASONS),
    )

    flush = commands.add_parser("flush", help="send due evidence and loss receipts")
    flush.add_argument("--max-items", type=int, default=128)

    commands.add_parser("status", help="show metadata-only local spool health")
    return parser


def cli(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    store = _state_store(args.state_dir)
    if args.command == "enroll":
        token = getpass.getpass("One-time Denali enrollment token: ").strip()
        try:
            identity = enroll_sender(
                store,
                api_origin=args.origin,
                enrollment_token=token,
                source_contract="runtime_sensor",
            )
        finally:
            token = ""
        print(
            json.dumps(
                {
                    "state": "enrolled",
                    "sensor_id": identity.sensor_id,
                    "environment": identity.environment,
                    "source_contract": identity.source_contract,
                },
                sort_keys=True,
            )
        )
        return 0

    _require_runtime_sensor_identity(store)
    spool = RuntimeEvidenceSpool(
        store,
        max_batches=getattr(args, "max_buffer_batches", 128),
        max_bytes=getattr(args, "max_buffer_bytes", 512 * 1024 * 1024),
    )
    if args.command == "enqueue":
        prepared = prepare_runtime_sensor_archive(args.bundle, store)
        result = spool.enqueue(prepared.archive)
        output = asdict(result)
        output.update(
            {
                "declared_exact_binding_events": prepared.declared_exact_binding_events,
                "unresolved_binding_events": prepared.unresolved_binding_events,
                "identity_unavailable_events": prepared.identity_unavailable_events,
            }
        )
        print(json.dumps(output, sort_keys=True))
        return 0 if result.state == "queued" else 2
    if args.command == "record-loss":
        if not 1 <= args.count <= 1_000_000:
            raise SenderStateError("runtime evidence loss count is invalid")
        status = spool.status()
        start = status["next_sequence"]
        result = spool.record_loss(
            sequence_start=start,
            sequence_end=start + args.count - 1,
            loss_reason=args.reason,
        )
        print(json.dumps(asdict(result), sort_keys=True))
        return 0
    if args.command == "flush":
        result = spool.flush(max_items=args.max_items)
        safe = {
            "sent_evidence": result.sent_evidence,
            "sent_losses": result.sent_losses,
            "remaining_evidence": result.remaining_evidence,
            "remaining_losses": result.remaining_losses,
            "blocked": result.blocked,
            "retry_at": _format_time(result.retry_at) if result.retry_at else None,
            "error_code": result.error_code,
        }
        print(json.dumps(safe, sort_keys=True))
        return 2 if result.blocked else 75 if result.error_code else 0
    if args.command == "status":
        print(json.dumps(spool.status(), sort_keys=True))
        return 0
    raise SenderStateError("runtime evidence sender command is invalid")


def main() -> None:
    try:
        raise SystemExit(cli())
    except RuntimeEvidenceSenderError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(2) from error
    except (EOFError, OSError) as error:
        print("runtime evidence sender local operation failed", file=sys.stderr)
        raise SystemExit(2) from error


if __name__ == "__main__":
    main()
