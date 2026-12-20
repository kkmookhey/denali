"""Normalize Denali's sanitized OTLP GenAI projection into runtime activity."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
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
    Coverage,
    CoverageState,
    Evidence,
    InventoryBatch,
)
from denali.otlp_genai_bundle import (
    OTLP_BUNDLE_SCHEMA_VERSION,
    OTLP_CAPTURE_SOURCE,
    OTLP_MANIFEST_NAME,
    OTLP_PROJECTION_NAME,
)
from denali.otlp_genai_decoder import MAX_OTLP_CANONICAL_PROJECTION_BYTES, MAX_OTLP_RECORDS
from denali.otlp_genai_profile import (
    PROFILE_SCHEMA,
    RESOURCE_ATTRIBUTE_RULES,
    SPAN_ATTRIBUTE_RULES,
    OtlpGenAiProfileError,
    project_attributes,
)

CONNECTOR_ID = "denali.otlp_genai"
ACTIVITY_PLANE = "otlp_genai_runtime_activity"
INVENTORY_PLANE = "otlp_genai_inventory"
MAX_MANIFEST_BYTES = 64 * 1024
_SUMMARY_KEYS = frozenset(
    {
        "resource_group_count",
        "scope_group_count",
        "record_count",
        "otel_genai_record_count",
        "openinference_record_count",
        "redacted_attribute_count",
        "redacted_families",
        "unmapped_attribute_count",
        "upstream_dropped_attributes_count",
        "upstream_dropped_events_count",
        "upstream_dropped_links_count",
        "source_started_unix_nano",
        "source_ended_unix_nano",
    }
)
_PROJECTION_KEYS = frozenset(
    {"profile_schema", "schema_version", "signal", "summary", "records"}
)
_REDACTION_FAMILIES = frozenset(
    {
        "arbitrary_metadata",
        "document_content",
        "embedding_content",
        "evaluation_content",
        "event_name",
        "invocation_parameters",
        "log_body",
        "message_content",
        "model_input",
        "model_output",
        "multimodal_content",
        "prompt_content",
        "prompt_templates",
        "retrieval_documents",
        "retrieval_queries",
        "severity_text",
        "span_name",
        "status_message",
        "system_instructions",
        "tool_arguments",
        "tool_definitions",
        "tool_descriptions",
        "tool_results",
    }
)


class OtlpGenAiImportError(ValueError):
    """A stable normalization failure without projected identifier reflection."""


@dataclass(frozen=True, slots=True)
class OtlpGenAiEvidence:
    inventory: InventoryBatch
    activity: ActivityBatch


class OtlpGenAiConnector:
    connector_id = CONNECTOR_ID

    def collect(
        self,
        bundle_path: Path,
        *,
        connection_id: str | None = None,
        run_id: str | None = None,
    ) -> OtlpGenAiEvidence:
        root = bundle_path.expanduser().resolve(strict=True)
        manifest_raw = _read(root / OTLP_MANIFEST_NAME, MAX_MANIFEST_BYTES)
        projection_raw = _read(
            root / OTLP_PROJECTION_NAME, MAX_OTLP_CANONICAL_PROJECTION_BYTES
        )
        manifest = _strict_json(manifest_raw)
        projection = _strict_json(projection_raw)
        _validate_documents(manifest, projection, projection_raw)

        summary = manifest["summary"]
        collected_at = datetime.now(UTC)
        connection = connection_id or "otlp-genai:unbound"
        identity = run_id or f"otlp-genai-{hashlib.sha256(projection_raw).hexdigest()[:20]}"
        identity_sha256 = hashlib.sha256(identity.encode("utf-8")).hexdigest()
        projection_sha256 = hashlib.sha256(projection_raw).hexdigest()
        scope = connection
        partial = any(
            _count(summary, key)
            for key in (
                "unmapped_attribute_count",
                "upstream_dropped_attributes_count",
                "upstream_dropped_events_count",
                "upstream_dropped_links_count",
            )
        )
        coverage_state = CoverageState.PARTIAL if partial else CoverageState.COMPLETE
        coverage_detail = (
            "Metadata-only OTLP GenAI/OpenInference activity. Content-bearing and unknown "
            "attributes are excluded before persistence."
        )
        if partial:
            coverage_detail += " Upstream loss or unmapped metadata makes coverage partial."

        inventory = InventoryBatch(
            connector_id=f"{CONNECTOR_ID}.inventory",
            connection_id=connection,
            run_id=identity,
            scope_key=scope,
            collected_at=collected_at,
            coverage=(
                Coverage(
                    INVENTORY_PLANE,
                    CoverageState.NOT_SUPPORTED,
                    scope,
                    "OTLP runtime metadata does not assert durable inventory identity.",
                ),
            ),
        )
        activities: list[ActivityRecord] = []
        record_occurrences: dict[str, int] = {}
        for index, item in enumerate(projection["records"], start=1):
            record_sha256 = _record_sha256(item)
            duplicate_ordinal = record_occurrences.get(record_sha256, 0) + 1
            record_occurrences[record_sha256] = duplicate_ordinal
            activities.append(
                _activity(
                    item,
                    index=index,
                    signal=manifest["signal"],
                    projection_sha256=projection_sha256,
                    record_sha256=record_sha256,
                    identity_sha256=identity_sha256,
                    duplicate_ordinal=duplicate_ordinal,
                    projection_path=root / OTLP_PROJECTION_NAME,
                    observed_at=collected_at,
                )
            )
        activity = ActivityBatch(
            connector_id=f"{CONNECTOR_ID}.activity",
            connection_id=connection,
            run_id=identity,
            scope_key=scope,
            collected_at=collected_at,
            coverage=(Coverage(ACTIVITY_PLANE, coverage_state, scope, coverage_detail),),
            activities=tuple(activities),
        )
        return OtlpGenAiEvidence(inventory=inventory, activity=activity)


def _validate_documents(
    manifest: dict[str, Any], projection: dict[str, Any], projection_raw: bytes
) -> None:
    if set(manifest) != {
        "capture",
        "profile_schema",
        "projection",
        "schema_version",
        "signal",
        "summary",
    }:
        raise OtlpGenAiImportError("OTLP manifest fields are invalid")
    if (
        manifest.get("schema_version") != OTLP_BUNDLE_SCHEMA_VERSION
        or manifest.get("profile_schema") != PROFILE_SCHEMA
        or manifest.get("projection") != OTLP_PROJECTION_NAME
        or manifest.get("signal") not in {"traces", "logs"}
    ):
        raise OtlpGenAiImportError("OTLP manifest contract is unsupported")
    capture = manifest.get("capture")
    if not isinstance(capture, dict) or set(capture) != {
        "complete",
        "ended_at",
        "loss_signals",
        "source",
        "started_at",
    }:
        raise OtlpGenAiImportError("OTLP capture metadata is invalid")
    if (
        capture.get("source") != OTLP_CAPTURE_SOURCE
        or type(capture.get("complete")) is not bool
        or capture.get("loss_signals") not in ([], ["telemetry_interrupted"])
    ):
        raise OtlpGenAiImportError("OTLP capture contract is invalid")
    started = _timestamp(capture.get("started_at"))
    ended = _timestamp(capture.get("ended_at"))
    if ended < started:
        raise OtlpGenAiImportError("OTLP capture interval is invalid")

    if set(projection) != _PROJECTION_KEYS:
        raise OtlpGenAiImportError("OTLP projection fields are invalid")
    if (
        projection.get("profile_schema") != PROFILE_SCHEMA
        or projection.get("schema_version") != OTLP_BUNDLE_SCHEMA_VERSION
        or projection.get("signal") != manifest["signal"]
        or projection.get("summary") != manifest.get("summary")
    ):
        raise OtlpGenAiImportError("OTLP projection provenance is invalid")
    summary = manifest.get("summary")
    records = projection.get("records")
    if (
        not isinstance(summary, dict)
        or set(summary) != _SUMMARY_KEYS
        or not isinstance(records, list)
        or not 1 <= len(records) <= MAX_OTLP_RECORDS
        or _count(summary, "record_count") != len(records)
        or _count(summary, "otel_genai_record_count")
        + _count(summary, "openinference_record_count")
        != len(records)
    ):
        raise OtlpGenAiImportError("OTLP projection summary is invalid")
    families = summary.get("redacted_families")
    if (
        not isinstance(families, list)
        or families != sorted(set(families))
        or any(item not in _REDACTION_FAMILIES for item in families)
    ):
        raise OtlpGenAiImportError("OTLP redaction summary is invalid")
    canonical = json.dumps(
        projection,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    if canonical != projection_raw:
        raise OtlpGenAiImportError("OTLP projection is not canonical")


def _activity(
    record: object,
    *,
    index: int,
    signal: str,
    projection_sha256: str,
    record_sha256: str,
    identity_sha256: str,
    duplicate_ordinal: int,
    projection_path: Path,
    observed_at: datetime,
) -> ActivityRecord:
    if not isinstance(record, dict):
        raise OtlpGenAiImportError("OTLP projection record is invalid")
    attributes = _attributes(record.get("attributes"), SPAN_ATTRIBUTE_RULES)
    resource_attributes = _attributes(
        record.get("resource_attributes"), RESOURCE_ATTRIBUTE_RULES
    )
    combined = {**resource_attributes, **attributes}
    trace_id = _optional_identifier(record.get("trace_id"), 32)
    span_id = _optional_identifier(record.get("span_id"), 16)
    if signal == "traces" and (trace_id is None or span_id is None):
        raise OtlpGenAiImportError("OTLP trace identity is invalid")
    category = _category(combined)
    occurred_nanos = _positive_int(
        record.get("start_time_unix_nano")
        if signal == "traces"
        else record.get("time_unix_nano"),
        "record timestamp",
    )
    occurred_at = _nanos_to_datetime(occurred_nanos)
    completed_at = None
    duration_ms = None
    if signal == "traces":
        completed_at = _nanos_to_datetime(
            _positive_int(record.get("end_time_unix_nano"), "record end timestamp")
        )
        if completed_at < occurred_at:
            raise OtlpGenAiImportError("OTLP trace interval is invalid")
        value = record.get("duration_ms")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            raise OtlpGenAiImportError("OTLP duration is invalid")
        duration_ms = float(value)
    convention = record.get("convention")
    if convention not in {"opentelemetry_genai", "openinference"}:
        raise OtlpGenAiImportError("OTLP convention is invalid")
    source_uid = (
        f"otlp-span:{trace_id}:{span_id}"
        if signal == "traces"
        else f"otlp-log:{identity_sha256}:{record_sha256}:{duplicate_ordinal}"
    )
    dropped_events_count = (
        _count(record, "dropped_events_count") if signal == "traces" else 0
    )
    dropped_links_count = (
        _count(record, "dropped_links_count") if signal == "traces" else 0
    )
    return ActivityRecord(
        source_uid=source_uid,
        category=category,
        activity_name=f"otlp_genai.{category.value}",
        title=_title(category),
        occurred_at=occurred_at,
        observed_at=observed_at,
        completed_at=completed_at,
        duration_ms=duration_ms,
        outcome=_outcome(record, signal),
        provider="otlp_genai",
        account_uid=_string(combined.get("cloud.account.id")),
        region=_string(combined.get("cloud.region")),
        session_uid=_first(
            combined,
            "gen_ai.conversation.id",
            "session.id",
        ),
        trace_uid=trace_id,
        span_uid=span_id,
        parent_span_uid=_optional_identifier(record.get("parent_span_id"), 16),
        telemetry_convention=convention,
        content_policy=(
            "redacted" if _count(record, "redacted_attribute_count") else "metadata_only"
        ),
        entities=_entities(combined),
        evidence=Evidence(
            source_type="otlp_genai_projection",
            locator=projection_path.as_uri() + f"#item={index}",
            observed_at=observed_at,
            payload={
                "record_sha256": record_sha256,
                "projection_sha256": projection_sha256,
                "profile_schema": PROFILE_SCHEMA,
                "signal": signal,
                "convention": convention,
            },
        ),
        attributes={
            **combined,
            "otlp_signal": signal,
            "otlp_redacted_attribute_count": _count(
                record, "redacted_attribute_count"
            ),
            "otlp_unmapped_attribute_count": _count(
                record, "unmapped_attribute_count"
            ),
            "otlp_dropped_attributes_count": _count(
                record, "dropped_attributes_count"
            ),
            "otlp_dropped_events_count": dropped_events_count,
            "otlp_dropped_links_count": dropped_links_count,
        },
    )


def _record_sha256(record: object) -> str:
    if not isinstance(record, dict):
        raise OtlpGenAiImportError("OTLP projection record is invalid")
    return hashlib.sha256(
        json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    ).hexdigest()


def _attributes(value: object, rules: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - set(rules):
        raise OtlpGenAiImportError("OTLP projected attributes are invalid")
    try:
        projected = project_attributes(
            tuple(value.items()), rules=rules, field="projected_attributes"
        )
    except OtlpGenAiProfileError as error:
        raise OtlpGenAiImportError("OTLP projected attributes are invalid") from error
    if projected.redacted_attribute_count or projected.unmapped_attribute_count:
        raise OtlpGenAiImportError("OTLP projected attributes are invalid")
    return projected.as_dict()


def _entities(attributes: dict[str, Any]) -> tuple[ActivityEntity, ...]:
    candidates: list[tuple[ActivityEntityRole, str | None, str]] = [
        (
            ActivityEntityRole.WORKLOAD,
            _first(attributes, "service.instance.id", "service.name"),
            "service",
        ),
        (
            ActivityEntityRole.AGENT,
            _first(attributes, "gen_ai.agent.id", "agent.name"),
            "agent",
        ),
        (
            ActivityEntityRole.MODEL,
            _first(
                attributes,
                "gen_ai.response.model",
                "gen_ai.request.model",
                "llm.response.model_name",
                "llm.request.model_name",
                "llm.model_name",
            ),
            "model",
        ),
        (
            ActivityEntityRole.TOOL,
            _first(
                attributes,
                "gen_ai.tool.call.id",
                "gen_ai.tool.name",
                "tool.id",
                "tool.name",
            ),
            "tool",
        ),
    ]
    address = _first(attributes, "server.address", "cloud.resource_id")
    if address is not None:
        port = attributes.get("server.port")
        destination = f"{address}:{port}" if isinstance(port, int) else address
        candidates.append((ActivityEntityRole.RESOURCE, destination, "destination"))
    return tuple(
        ActivityEntity(
            role=role,
            external_uid=value,
            display_name=value,
            correlation=ActivityCorrelation.UNRESOLVED,
            confidence=0.0,
            attributes={"identity_basis": basis},
        )
        for role, value, basis in candidates
        if value is not None
    )


def _category(attributes: dict[str, Any]) -> ActivityCategory:
    kind = _string(attributes.get("openinference.span.kind"))
    if kind in {"TOOL"} or any(
        key in attributes
        for key in ("gen_ai.tool.name", "gen_ai.tool.call.id", "tool.name", "tool.id")
    ):
        return ActivityCategory.TOOL_INVOCATION
    if kind in {"RETRIEVER", "RERANKER"}:
        return ActivityCategory.RETRIEVAL
    if kind == "AGENT" or any(
        key in attributes for key in ("gen_ai.agent.id", "gen_ai.agent.name", "agent.name")
    ):
        return ActivityCategory.AGENT_INVOCATION
    if kind in {"LLM", "EMBEDDING", "DECISION"} or any(
        key in attributes
        for key in (
            "gen_ai.request.model",
            "gen_ai.response.model",
            "llm.model_name",
            "decision.model_name",
        )
    ):
        return ActivityCategory.MODEL_INVOCATION
    return ActivityCategory.OTHER


def _outcome(record: dict[str, Any], signal: str) -> ActivityOutcome:
    if signal == "traces":
        status = record.get("status_code")
        if status == "ERROR":
            return ActivityOutcome.FAILURE
        if status == "OK":
            return ActivityOutcome.SUCCESS
        return ActivityOutcome.UNKNOWN
    severity = record.get("severity_number")
    if type(severity) is not int or not 0 <= severity <= 24:
        raise OtlpGenAiImportError("OTLP log severity is invalid")
    return ActivityOutcome.FAILURE if severity >= 17 else ActivityOutcome.UNKNOWN


def _title(category: ActivityCategory) -> str:
    return {
        ActivityCategory.AGENT_INVOCATION: "Agent execution observed via OTLP",
        ActivityCategory.MODEL_INVOCATION: "Model invocation observed via OTLP",
        ActivityCategory.RETRIEVAL: "Retrieval operation observed via OTLP",
        ActivityCategory.TOOL_INVOCATION: "Tool invocation observed via OTLP",
    }.get(category, "AI runtime activity observed via OTLP")


def _read(path: Path, maximum: int) -> bytes:
    try:
        if not path.is_file() or path.stat().st_size > maximum:
            raise OtlpGenAiImportError("OTLP projection artifact is unavailable")
        return path.read_bytes()
    except OSError as error:
        raise OtlpGenAiImportError("OTLP projection artifact is unavailable") from error


def _strict_json(raw: bytes) -> dict[str, Any]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        output: dict[str, Any] = {}
        for key, value in pairs:
            if key in output:
                raise OtlpGenAiImportError("OTLP projection JSON is invalid")
            output[key] = value
        return output

    try:
        value = json.loads(
            raw,
            object_pairs_hook=unique,
            parse_constant=lambda _value: (_ for _ in ()).throw(
                OtlpGenAiImportError("OTLP projection JSON is invalid")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise OtlpGenAiImportError("OTLP projection JSON is invalid") from error
    if not isinstance(value, dict):
        raise OtlpGenAiImportError("OTLP projection JSON is invalid")
    return value


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise OtlpGenAiImportError("OTLP capture time is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise OtlpGenAiImportError("OTLP capture time is invalid") from error
    if parsed.tzinfo is None:
        raise OtlpGenAiImportError("OTLP capture time is invalid")
    return parsed.astimezone(UTC)


def _nanos_to_datetime(value: int) -> datetime:
    seconds, nanos = divmod(value, 1_000_000_000)
    try:
        return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(
            seconds=seconds, microseconds=nanos // 1_000
        )
    except OverflowError as error:
        raise OtlpGenAiImportError("OTLP record time is outside the retained range") from error


def _positive_int(value: object, field: str) -> int:
    if type(value) is not int or value < 1:
        raise OtlpGenAiImportError(f"OTLP {field} is invalid")
    return value


def _count(row: dict[str, Any], key: str) -> int:
    value = row.get(key)
    if type(value) is not int or value < 0:
        raise OtlpGenAiImportError("OTLP projection count is invalid")
    return value


def _optional_identifier(value: object, width: int) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or len(value) != width
        or any(character not in "0123456789abcdef" for character in value)
        or not value.strip("0")
    ):
        raise OtlpGenAiImportError("OTLP projection identity is invalid")
    return value


def _string(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _first(attributes: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = _string(attributes.get(key))
        if value is not None:
            return value
    return None
