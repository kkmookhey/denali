"""Privacy-bounded OpenShell reference sender for hosted runtime evidence."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import re
import sys
import zipfile
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from denali.connectors.openshell import OpenShellImportError, load_bundle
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
MAX_HOSTED_OCSF_LINE_BYTES = 1024 * 1024
MAX_SAFE_TEXT_BYTES = 4_096

_FORBIDDEN_POLICY_KEYS = frozenset(
    {
        "api_key",
        "authorization",
        "chain_of_thought",
        "command_argument",
        "command_arguments",
        "cookie",
        "credential_value",
        "environment_variable",
        "environment_variables",
        "header",
        "headers",
        "password",
        "private_key",
        "prompt",
        "request_body",
        "response",
        "response_body",
        "secret",
        "token",
        "tool_argument",
        "tool_arguments",
        "tool_result",
        "tool_results",
    }
)
_PRIVATE_MATERIAL = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:Bearer|Basic)\s+[A-Za-z0-9+/=_-]{12,}|"
    r"\bAKIA[0-9A-Z]{16}\b|\b(?:ghp|github_pat)_[A-Za-z0-9_]{20,}\b",
    re.IGNORECASE,
)
_COUNTEREXAMPLE_KEYS = frozenset(
    {
        "domain",
        "field",
        "boundary",
        "candidate",
        "access",
        "path",
        "binary",
        "ancestor_binary",
        "binary_identity_required",
        "host",
        "destination_ip",
        "trusted_gateway",
        "port",
        "protocol",
        "method",
    }
)
_HOSTED_ARTIFACTS = {
    "ocsf": "events.jsonl",
    "declared_policy": "declared-policy.yaml",
    "effective_policy": "effective-policy.yaml",
    "boundary_policy": "boundary-policy.yaml",
    "prover": "prover.json",
}
_REASON_CODE = re.compile(r"^[a-z0-9_.:-]{1,256}$")
_COMMENT_PRIVATE_MARKER = re.compile(
    r"\b(?:prompt|response|tool[_ -]?result|tool[_ -]?argument|secret|token|password|"
    r"private[_ -]?key|authorization|cookie)\b",
    re.IGNORECASE,
)
_CREDENTIAL_BINDING_KEYS = frozenset(
    {
        "id",
        "kind",
        "location",
        "mode",
        "name",
        "provider",
        "ref",
        "reference",
        "required",
        "scheme",
        "source",
        "type",
    }
)


class OpenShellSenderError(RuntimeEvidenceSenderError):
    """A bounded OpenShell sender failure."""


def prepare_openshell_archive(
    bundle_path: Path,
    store: SenderStateStore,
) -> PreparedEvidenceArchive:
    """Validate, privacy-project, and deterministically archive one OpenShell bundle."""

    try:
        loaded = load_bundle(bundle_path)
    except OpenShellImportError as error:
        raise OpenShellSenderError(str(error)) from error
    manifest = _hosted_manifest(loaded.manifest)
    for role, policy in loaded.policies.items():
        _assert_no_private_policy_material(policy)
        _assert_no_private_policy_source(loaded.artifacts[role].raw)
    events = tuple(
        _hosted_ocsf_record(record, sandbox_uid=manifest["sandbox_uid"])
        for record in loaded.events
    )
    prover = _hosted_prover(loaded.prover)
    started = _parse_time(manifest["capture"]["started_at"])
    ended = _parse_time(manifest["capture"]["ended_at"])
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
            for role in ("declared_policy", "effective_policy", "boundary_policy"):
                _write_member(
                    archive,
                    _HOSTED_ARTIFACTS[role],
                    loaded.artifacts[role].raw,
                )
            _write_member(
                archive,
                _HOSTED_ARTIFACTS["prover"],
                canonical_json(prover),
            )
            event_bytes = b"".join(canonical_json(record) + b"\n" for record in events)
            _write_member(archive, _HOSTED_ARTIFACTS["ocsf"], event_bytes)
        os.chmod(output, 0o600)
        size = output.stat().st_size
        if not 1 <= size <= MAX_HOSTED_ARCHIVE_BYTES:
            raise OpenShellSenderError("hosted OpenShell archive exceeds its compressed bound")
        digest = _file_sha256(output)
        return PreparedEvidenceArchive(
            path=output,
            sha256=digest,
            size_bytes=size,
            observed_started_at=started,
            observed_ended_at=ended,
        )
    except RuntimeEvidenceSenderError:
        output.unlink(missing_ok=True)
        raise
    except (OSError, ValueError, zipfile.BadZipFile, zipfile.LargeZipFile) as error:
        output.unlink(missing_ok=True)
        raise OpenShellSenderError("cannot prepare hosted OpenShell archive") from error


def _hosted_manifest(value: dict[str, Any]) -> dict[str, Any]:
    capture = value.get("capture")
    if not isinstance(capture, dict):
        raise OpenShellSenderError("OpenShell capture manifest is invalid")
    loss_signals = capture.get("loss_signals")
    if (
        not isinstance(loss_signals, list)
        or len(loss_signals) > 20
        or any(item not in RUNTIME_EVIDENCE_LOSS_REASONS for item in loss_signals)
    ):
        raise OpenShellSenderError("OpenShell capture uses an unsupported hosted loss reason")
    artifacts = value.get("artifacts")
    if not isinstance(artifacts, dict):
        raise OpenShellSenderError("OpenShell artifact manifest is invalid")
    required_domains = value.get("required_prover_domains")
    if (
        not isinstance(required_domains, list)
        or not required_domains
        or len(required_domains) > 100
    ):
        raise OpenShellSenderError("OpenShell required prover domains are invalid")
    return {
        "schema_version": 1,
        "gateway_uid": _safe_text(value.get("gateway_uid"), 512, "gateway_uid"),
        "sandbox_uid": _safe_text(value.get("sandbox_uid"), 512, "sandbox_uid"),
        "sandbox_name": _safe_text(value.get("sandbox_name"), 512, "sandbox_name"),
        "policy_revision": _optional_text(value.get("policy_revision"), 512),
        "capture": {
            "source": capture.get("source"),
            "started_at": capture.get("started_at"),
            "ended_at": capture.get("ended_at"),
            "complete": capture.get("complete"),
            "loss_signals": list(loss_signals),
        },
        "required_prover_domains": [
            _safe_text(item, 128, "required_prover_domains") for item in required_domains
        ],
        "artifacts": dict(_HOSTED_ARTIFACTS),
    }


def _hosted_ocsf_record(
    record: dict[str, Any], *, sandbox_uid: str
) -> dict[str, Any]:
    """Project one event to fields reviewed for hosted metadata-only transport."""

    output: dict[str, Any] = {}
    class_uid = record.get("class_uid")
    if type(class_uid) is not int:
        raise OpenShellSenderError("OpenShell OCSF class identity is invalid")
    _copy_scalars(
        record,
        output,
        {
            "category_uid": int,
            "category_name": str,
            "class_uid": int,
            "class_name": str,
            "activity_id": int,
            "activity_name": str,
            "severity_id": int,
            "severity": str,
            "time": (int, float),
            "time_dt": str,
            "action": str,
            "disposition": str,
            "status": str,
            "status_code": str,
            "state": str,
            "state_id": int,
        },
    )
    metadata = record.get("metadata")
    if not isinstance(metadata, dict):
        raise OpenShellSenderError("OpenShell OCSF metadata is invalid")
    _safe_text(metadata.get("uid"), 2_048, "metadata.uid")
    safe_metadata: dict[str, Any] = {}
    _copy_scalars(metadata, safe_metadata, {"uid": str, "version": str, "event_code": str})
    product = metadata.get("product")
    if isinstance(product, dict):
        safe_product: dict[str, Any] = {}
        _copy_scalars(
            product,
            safe_product,
            {"uid": str, "name": str, "vendor_name": str, "version": str},
        )
        if safe_product:
            safe_metadata["product"] = safe_product
    output["metadata"] = safe_metadata
    container = record.get("container")
    if (
        not isinstance(container, dict)
        or _safe_text(container.get("uid"), 512, "container.uid") != sandbox_uid
    ):
        raise OpenShellSenderError("OpenShell OCSF container identity is invalid")
    _copy_object(record, output, "container", {"uid": str})
    _copy_object(record, output, "dst_endpoint", {"domain": str, "ip": str, "port": int})
    actor = record.get("actor")
    if isinstance(actor, dict) and isinstance(actor.get("process"), dict):
        safe_process: dict[str, Any] = {}
        _copy_scalars(actor["process"], safe_process, {"name": str, "pid": int})
        if safe_process:
            output["actor"] = {"process": safe_process}
    firewall = record.get("firewall_rule")
    if isinstance(firewall, dict):
        safe_firewall: dict[str, Any] = {}
        _copy_scalars(firewall, safe_firewall, {"name": str, "type": str})
        if safe_firewall:
            output["firewall_rule"] = safe_firewall
    request = record.get("http_request")
    if isinstance(request, dict) and isinstance(request.get("http_method"), str):
        output["http_request"] = {
            "http_method": _bounded_text(request["http_method"], 64)
        }
    response = record.get("http_response")
    if isinstance(response, dict) and type(response.get("code")) is int:
        output["http_response"] = {"code": response["code"]}
    unmapped = record.get("unmapped")
    if isinstance(unmapped, dict):
        safe_unmapped: dict[str, Any] = {}
        _copy_scalars(
            unmapped,
            safe_unmapped,
            {
                "downgraded_from": str,
                "policy_generation": int,
                "mapping_generation": int,
                "chunk_id": str,
            },
        )
        if safe_unmapped:
            output["unmapped"] = safe_unmapped
    if record.get("class_uid") == 2004:
        finding = record.get("finding_info")
        if not isinstance(finding, dict):
            raise OpenShellSenderError("OpenShell OCSF finding metadata is invalid")
        safe_finding: dict[str, Any] = {
            "uid": _safe_text(finding.get("uid"), 2_048, "finding_info.uid")
        }
        analytic = finding.get("analytic")
        if isinstance(analytic, dict) and isinstance(analytic.get("uid"), str):
            safe_finding["analytic"] = {"uid": _bounded_text(analytic["uid"], 1_000)}
        output["finding_info"] = safe_finding
    else:
        _validate_event_time(output)
    encoded = canonical_json(output)
    if len(encoded) > MAX_HOSTED_OCSF_LINE_BYTES:
        raise OpenShellSenderError("OpenShell OCSF metadata record exceeds its hosted bound")
    return output


def _hosted_prover(value: dict[str, Any]) -> dict[str, Any]:
    coverage = value.get("coverage")
    inputs = value.get("inputs")
    if not isinstance(coverage, dict) or not isinstance(inputs, dict):
        raise OpenShellSenderError("OpenShell prover provenance is invalid")
    domains = coverage.get("domains")
    if not isinstance(domains, list) or len(domains) > 100:
        raise OpenShellSenderError("OpenShell prover coverage is invalid")
    output: dict[str, Any] = {
        "schema_version": value.get("schema_version"),
        "prover_version": _safe_text(value.get("prover_version"), 128, "prover_version"),
        "check": value.get("check"),
        "coverage": {
            "domains": [_safe_text(item, 128, "coverage.domains") for item in domains]
        },
        "result": value.get("result"),
        "inputs": {
            "candidate": _HOSTED_ARTIFACTS["effective_policy"],
            "boundary": _HOSTED_ARTIFACTS["boundary_policy"],
        },
    }
    if type(value.get("exit_code")) is int:
        output["exit_code"] = value["exit_code"]
    reason_code = _optional_text(value.get("reason_code"), 256)
    if reason_code:
        if _REASON_CODE.fullmatch(reason_code) is None:
            raise OpenShellSenderError("OpenShell prover reason code is invalid")
        output["reason_code"] = reason_code
    counterexample = value.get("counterexample")
    if counterexample is None:
        output["counterexample"] = None
    elif isinstance(counterexample, dict):
        safe_counterexample: dict[str, Any] = {}
        for key, item in counterexample.items():
            if key not in _COUNTEREXAMPLE_KEYS:
                continue
            if isinstance(item, str):
                safe_counterexample[key] = _bounded_text(item, 2_048)
            elif item is None or type(item) in {bool, int, float}:
                safe_counterexample[key] = item
        output["counterexample"] = safe_counterexample
    return output


def _assert_no_private_policy_material(
    value: Any,
    *,
    depth: int = 0,
    credential_binding: bool = False,
) -> None:
    if depth > 32:
        raise OpenShellSenderError("OpenShell policy nesting exceeds its hosted bound")
    if isinstance(value, dict):
        if len(value) > 10_000:
            raise OpenShellSenderError("OpenShell policy mapping exceeds its hosted bound")
        for key, item in value.items():
            normalized = str(key).strip().casefold().replace("-", "_")
            if normalized in _FORBIDDEN_POLICY_KEYS:
                raise OpenShellSenderError("OpenShell policy contains private material")
            if credential_binding and normalized not in _CREDENTIAL_BINDING_KEYS:
                raise OpenShellSenderError("OpenShell credential binding contains private material")
            _assert_no_private_policy_material(
                item,
                depth=depth + 1,
                credential_binding=credential_binding or normalized == "credential_binding",
            )
        return
    if isinstance(value, list):
        if len(value) > 10_000:
            raise OpenShellSenderError("OpenShell policy list exceeds its hosted bound")
        for item in value:
            _assert_no_private_policy_material(
                item,
                depth=depth + 1,
                credential_binding=credential_binding,
            )
        return
    if isinstance(value, str):
        if len(value.encode("utf-8")) > MAX_SAFE_TEXT_BYTES or _PRIVATE_MATERIAL.search(value):
            raise OpenShellSenderError("OpenShell policy contains private material")


def _assert_no_private_policy_source(raw: bytes) -> None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise OpenShellSenderError("OpenShell policy is not UTF-8") from error
    if _PRIVATE_MATERIAL.search(text):
        raise OpenShellSenderError("OpenShell policy contains private material")
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#") and _COMMENT_PRIVATE_MARKER.search(stripped):
            raise OpenShellSenderError("OpenShell policy comment contains private material")


def _validate_event_time(record: dict[str, Any]) -> None:
    value = record.get("time")
    if isinstance(value, int | float) and not isinstance(value, bool):
        seconds = value / 1_000 if value > 10_000_000_000 else value
        try:
            datetime.fromtimestamp(seconds, UTC)
            return
        except (OverflowError, OSError, ValueError):
            pass
    if "time_dt" in record:
        _parse_time(record["time_dt"])
        return
    raise OpenShellSenderError("OpenShell OCSF event timestamp is invalid")


def _copy_object(
    source: dict[str, Any],
    target: dict[str, Any],
    field: str,
    fields: dict[str, type | tuple[type, ...]],
) -> None:
    value = source.get(field)
    if not isinstance(value, dict):
        return
    safe: dict[str, Any] = {}
    _copy_scalars(value, safe, fields)
    if safe:
        target[field] = safe


def _copy_scalars(
    source: dict[str, Any],
    target: dict[str, Any],
    fields: dict[str, type | tuple[type, ...]],
) -> None:
    for key, expected in fields.items():
        value = source.get(key)
        if value is None or isinstance(value, bool) and expected is not bool:
            continue
        if isinstance(value, expected):
            target[key] = (
                _bounded_text(value, MAX_SAFE_TEXT_BYTES)
                if isinstance(value, str)
                else value
            )


def _write_member(archive: zipfile.ZipFile, name: str, raw: bytes) -> None:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100600 << 16
    archive.writestr(info, raw)


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_text(value: Any, limit: int, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise OpenShellSenderError(f"OpenShell {label} is invalid")
    return _bounded_text(value.strip(), limit)


def _optional_text(value: Any, limit: int) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    return _bounded_text(value.strip(), limit)


def _bounded_text(value: str, limit: int) -> str:
    if len(value.encode("utf-8")) > limit:
        raise OpenShellSenderError("OpenShell metadata text exceeds its hosted bound")
    return value


def _parse_time(value: Any) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise OpenShellSenderError("OpenShell capture timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise OpenShellSenderError("OpenShell capture timestamp is invalid") from error
    if parsed.tzinfo is None:
        raise OpenShellSenderError("OpenShell capture timestamp lacks a timezone")
    return parsed.astimezone(UTC)


def _format_time(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _state_store(value: str | None) -> SenderStateStore:
    raw = value or os.environ.get("DENALI_RUNTIME_SENDER_STATE_DIR")
    if not raw:
        raise SenderStateError(
            "--state-dir or DENALI_RUNTIME_SENDER_STATE_DIR is required"
        )
    return SenderStateStore(Path(raw))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Send bounded NVIDIA OpenShell evidence to Denali"
    )
    parser.add_argument(
        "--state-dir",
        help="private sender identity and bounded spool directory",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    enroll = commands.add_parser("enroll", help="consume a one-time Denali enrollment token")
    enroll.add_argument("--origin", required=True, help="Denali same-origin HTTPS origin")

    enqueue = commands.add_parser("enqueue", help="sanitize and queue one OpenShell bundle")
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
                source_contract="openshell",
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
    spool = RuntimeEvidenceSpool(
        store,
        max_batches=getattr(args, "max_buffer_batches", 128),
        max_bytes=getattr(args, "max_buffer_bytes", 512 * 1024 * 1024),
    )
    if args.command == "enqueue":
        prepared = prepare_openshell_archive(args.bundle, store)
        result = spool.enqueue(prepared)
        print(json.dumps(asdict(result), sort_keys=True))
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
