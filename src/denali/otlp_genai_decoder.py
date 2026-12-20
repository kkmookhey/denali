"""Bounded OTLP/HTTP Protobuf decoding for the metadata-only GenAI profile.

This module is deliberately transport- and tenant-agnostic.  It never authenticates a
sender, chooses a tenant, writes storage, or creates a receipt.  The hosted receiver
must apply those controls around this pure in-memory projection boundary.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal

from google.protobuf.message import DecodeError, Message
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import (
    ExportLogsServiceRequest,
)
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
)
from opentelemetry.proto.common.v1.common_pb2 import AnyValue, KeyValue
from opentelemetry.proto.logs.v1.logs_pb2 import LogRecord
from opentelemetry.proto.resource.v1.resource_pb2 import Resource
from opentelemetry.proto.trace.v1.trace_pb2 import Span, Status

from denali.otlp_genai_profile import (
    CONVENTION_OPENINFERENCE,
    CONVENTION_OTEL_GENAI,
    OPENINFERENCE_SCHEMA_URL,
    OTEL_GENAI_SCHEMA_URL,
    PROFILE_SCHEMA,
    RESOURCE_ATTRIBUTE_RULES,
    SPAN_ATTRIBUTE_RULES,
    OtlpGenAiLogProjection,
    OtlpGenAiProfileError,
    OtlpGenAiSpanProjection,
    project_attributes,
    project_log,
    project_span,
)

OtlpSignal = Literal["traces", "logs"]
OtlpProjection = OtlpGenAiSpanProjection | OtlpGenAiLogProjection

MAX_OTLP_REQUEST_BYTES = 4 * 1024 * 1024
MAX_OTLP_RESOURCE_GROUPS = 128
MAX_OTLP_SCOPE_GROUPS = 256
MAX_OTLP_RECORDS = 5_000
MAX_OTLP_CANONICAL_PROJECTION_BYTES = 16 * 1024 * 1024

_SCHEMA_CONVENTION = {
    OTEL_GENAI_SCHEMA_URL: CONVENTION_OTEL_GENAI,
    OPENINFERENCE_SCHEMA_URL: CONVENTION_OPENINFERENCE,
}
_ERROR_CODES = frozenset(
    {
        "capacity_exceeded",
        "invalid_payload",
        "profile_rejected",
        "request_too_large",
        "unsupported_scope_schema",
        "unsupported_signal",
    }
)
_ERROR_REASONS = frozenset(
    {
        "attribute_value",
        "empty_group",
        "group_limit",
        "invalid_protobuf",
        "invalid_signal",
        "profile_rule",
        "projection_bytes",
        "record_limit",
        "request_bytes",
        "scope_schema",
        "unsupported_feature",
    }
)


class OtlpGenAiDecodeError(ValueError):
    """Stable receiver rejection that never reflects source keys or values."""

    def __init__(
        self,
        code: str,
        reason: str,
        *,
        record_index: int | None = None,
    ) -> None:
        if code not in _ERROR_CODES or reason not in _ERROR_REASONS:
            raise ValueError("OTLP decoder error classification is invalid")
        self.code = code
        self.reason = reason
        self.record_index = record_index
        suffix = "" if record_index is None else f" at record {record_index}"
        super().__init__(f"OTLP GenAI request rejected: {code}/{reason}{suffix}")


@dataclass(frozen=True, slots=True)
class OtlpGenAiBatchSummary:
    profile_schema: str
    signal: OtlpSignal
    resource_group_count: int
    scope_group_count: int
    record_count: int
    otel_genai_record_count: int
    openinference_record_count: int
    redacted_attribute_count: int
    redacted_families: tuple[str, ...]
    unmapped_attribute_count: int
    upstream_dropped_attributes_count: int
    upstream_dropped_events_count: int
    upstream_dropped_links_count: int
    source_started_unix_nano: int | None
    source_ended_unix_nano: int | None


@dataclass(frozen=True, slots=True)
class OtlpGenAiBatchProjection:
    summary: OtlpGenAiBatchSummary
    records: tuple[OtlpProjection, ...]


@dataclass(slots=True)
class _Aggregate:
    otel_records: int = 0
    openinference_records: int = 0
    redacted: int = 0
    unmapped: int = 0
    dropped_attributes: int = 0
    dropped_events: int = 0
    dropped_links: int = 0
    started: int | None = None
    ended: int | None = None

    def observe_interval(self, started: int, ended: int) -> None:
        self.started = started if self.started is None else min(self.started, started)
        self.ended = ended if self.ended is None else max(self.ended, ended)


def decode_and_project_otlp_protobuf(
    payload: bytes, *, signal: OtlpSignal
) -> OtlpGenAiBatchProjection:
    """Decode one bounded OTLP export request and return only reviewed metadata."""

    if signal not in {"traces", "logs"}:
        raise OtlpGenAiDecodeError("unsupported_signal", "invalid_signal")
    if not isinstance(payload, bytes):
        raise OtlpGenAiDecodeError("invalid_payload", "invalid_protobuf")
    if len(payload) > MAX_OTLP_REQUEST_BYTES:
        raise OtlpGenAiDecodeError("request_too_large", "request_bytes")

    request: ExportTraceServiceRequest | ExportLogsServiceRequest
    request = (
        ExportTraceServiceRequest()
        if signal == "traces"
        else ExportLogsServiceRequest()
    )
    try:
        request.ParseFromString(payload)
    except DecodeError as error:
        raise OtlpGenAiDecodeError("invalid_payload", "invalid_protobuf") from error
    # Protobuf forward compatibility permits unknown wire fields.  They cannot cross
    # Denali's reviewed projection, so release their values before traversal.
    request.DiscardUnknownFields()

    resources = request.resource_spans if signal == "traces" else request.resource_logs
    resource_count = len(resources)
    if resource_count > MAX_OTLP_RESOURCE_GROUPS:
        raise OtlpGenAiDecodeError("capacity_exceeded", "group_limit")

    scope_count = sum(
        len(resource.scope_spans if signal == "traces" else resource.scope_logs)
        for resource in resources
    )
    if scope_count > MAX_OTLP_SCOPE_GROUPS:
        raise OtlpGenAiDecodeError("capacity_exceeded", "group_limit")
    record_count = sum(
        len(scope.spans if signal == "traces" else scope.log_records)
        for resource in resources
        for scope in (
            resource.scope_spans if signal == "traces" else resource.scope_logs
        )
    )
    if record_count > MAX_OTLP_RECORDS:
        raise OtlpGenAiDecodeError("capacity_exceeded", "record_limit")
    if resources and (
        scope_count == 0
        or record_count == 0
        or any(
            not (resource.scope_spans if signal == "traces" else resource.scope_logs)
            for resource in resources
        )
    ):
        raise OtlpGenAiDecodeError("invalid_payload", "empty_group")

    aggregate = _Aggregate()
    families: set[str] = set()
    projections: list[OtlpProjection] = []
    record_index = 0
    for resource_group in resources:
        resource = resource_group.resource
        _reject_resource_features(resource)
        resource_pairs = _attribute_pairs(
            resource.attributes,
            rules=RESOURCE_ATTRIBUTE_RULES,
            record_index=record_index,
        )
        resource_projection = _project_attribute_set(
            resource_pairs,
            rules=RESOURCE_ATTRIBUTE_RULES,
            field="resource_attributes",
            record_index=record_index,
        )
        aggregate.redacted += resource_projection.redacted_attribute_count
        aggregate.unmapped += resource_projection.unmapped_attribute_count
        aggregate.dropped_attributes += int(resource.dropped_attributes_count)
        families.update(resource_projection.redacted_families)

        scopes = (
            resource_group.scope_spans
            if signal == "traces"
            else resource_group.scope_logs
        )
        for scope_group in scopes:
            records = scope_group.spans if signal == "traces" else scope_group.log_records
            if not records:
                raise OtlpGenAiDecodeError("invalid_payload", "empty_group")
            if scope_group.scope.attributes:
                raise OtlpGenAiDecodeError(
                    "profile_rejected", "unsupported_feature"
                )
            convention = _convention(scope_group.schema_url)
            aggregate.dropped_attributes += int(
                scope_group.scope.dropped_attributes_count
            )
            for record in records:
                try:
                    if signal == "traces":
                        projection, record_families = _project_trace(
                            record,
                            convention=convention,
                            schema_url=scope_group.schema_url,
                            resource_pairs=resource_pairs,
                            scope=scope_group.scope,
                            resource_dropped=int(resource.dropped_attributes_count),
                            record_index=record_index,
                        )
                        aggregate.dropped_events += int(record.dropped_events_count)
                        aggregate.dropped_links += int(record.dropped_links_count)
                        aggregate.observe_interval(
                            int(record.start_time_unix_nano),
                            int(record.end_time_unix_nano),
                        )
                    else:
                        projection, record_families = _project_log_record(
                            record,
                            convention=convention,
                            schema_url=scope_group.schema_url,
                            resource_pairs=resource_pairs,
                            scope_dropped=int(
                                scope_group.scope.dropped_attributes_count
                            ),
                            resource_dropped=int(resource.dropped_attributes_count),
                            record_index=record_index,
                        )
                        timestamp = int(record.time_unix_nano)
                        aggregate.observe_interval(timestamp, timestamp)
                except OtlpGenAiDecodeError:
                    raise
                except OtlpGenAiProfileError as error:
                    raise OtlpGenAiDecodeError(
                        "profile_rejected",
                        "profile_rule",
                        record_index=record_index,
                    ) from error
                projections.append(projection)
                families.update(record_families)
                record_dict = projection.as_dict()
                # Resource-level counts were added once above, not once per record.
                aggregate.redacted += (
                    int(record_dict["redacted_attribute_count"])
                    - resource_projection.redacted_attribute_count
                )
                aggregate.unmapped += (
                    int(record_dict["unmapped_attribute_count"])
                    - resource_projection.unmapped_attribute_count
                )
                aggregate.dropped_attributes += int(record.dropped_attributes_count)
                if convention == CONVENTION_OTEL_GENAI:
                    aggregate.otel_records += 1
                else:
                    aggregate.openinference_records += 1
                record_index += 1

    summary = OtlpGenAiBatchSummary(
        profile_schema=PROFILE_SCHEMA,
        signal=signal,
        resource_group_count=resource_count,
        scope_group_count=scope_count,
        record_count=record_count,
        otel_genai_record_count=aggregate.otel_records,
        openinference_record_count=aggregate.openinference_records,
        redacted_attribute_count=aggregate.redacted,
        redacted_families=tuple(sorted(families)),
        unmapped_attribute_count=aggregate.unmapped,
        upstream_dropped_attributes_count=aggregate.dropped_attributes,
        upstream_dropped_events_count=aggregate.dropped_events,
        upstream_dropped_links_count=aggregate.dropped_links,
        source_started_unix_nano=aggregate.started,
        source_ended_unix_nano=aggregate.ended,
    )
    return OtlpGenAiBatchProjection(summary=summary, records=tuple(projections))


def canonical_otlp_genai_projection(batch: OtlpGenAiBatchProjection) -> bytes:
    """Serialize the safe projection deterministically without raw OTLP bytes."""

    if not isinstance(batch, OtlpGenAiBatchProjection):
        raise TypeError("OTLP projection batch is invalid")
    summary = batch.summary
    if (
        summary.profile_schema != PROFILE_SCHEMA
        or summary.signal not in {"traces", "logs"}
        or summary.record_count != len(batch.records)
        or summary.otel_genai_record_count + summary.openinference_record_count
        != summary.record_count
    ):
        raise ValueError("OTLP projection summary is inconsistent")
    records = [item.as_dict() for item in batch.records]
    records.sort(key=_canonical_json)
    document = {
        "profile_schema": summary.profile_schema,
        "schema_version": 1,
        "signal": summary.signal,
        "summary": {
            "resource_group_count": summary.resource_group_count,
            "scope_group_count": summary.scope_group_count,
            "record_count": summary.record_count,
            "otel_genai_record_count": summary.otel_genai_record_count,
            "openinference_record_count": summary.openinference_record_count,
            "redacted_attribute_count": summary.redacted_attribute_count,
            "redacted_families": list(summary.redacted_families),
            "unmapped_attribute_count": summary.unmapped_attribute_count,
            "upstream_dropped_attributes_count": (
                summary.upstream_dropped_attributes_count
            ),
            "upstream_dropped_events_count": summary.upstream_dropped_events_count,
            "upstream_dropped_links_count": summary.upstream_dropped_links_count,
            "source_started_unix_nano": summary.source_started_unix_nano,
            "source_ended_unix_nano": summary.source_ended_unix_nano,
        },
        "records": records,
    }
    encoded = _canonical_json(document)
    if len(encoded) > MAX_OTLP_CANONICAL_PROJECTION_BYTES:
        raise OtlpGenAiDecodeError("capacity_exceeded", "projection_bytes")
    return encoded


def _project_trace(
    span: Span,
    *,
    convention: str,
    schema_url: str,
    resource_pairs: tuple[tuple[str, Any], ...],
    scope: Message,
    resource_dropped: int,
    record_index: int,
) -> tuple[OtlpGenAiSpanProjection, tuple[str, ...]]:
    if span.events or span.links or span.trace_state:
        raise OtlpGenAiDecodeError(
            "profile_rejected", "unsupported_feature", record_index=record_index
        )
    pairs = _attribute_pairs(
        span.attributes,
        rules=SPAN_ATTRIBUTE_RULES,
        record_index=record_index,
    )
    attributes = _project_attribute_set(
        pairs,
        rules=SPAN_ATTRIBUTE_RULES,
        field="attributes",
        record_index=record_index,
    )
    try:
        span_kind = Span.SpanKind.Name(int(span.kind)).removeprefix("SPAN_KIND_")
        status_code = Status.StatusCode.Name(int(span.status.code)).removeprefix(
            "STATUS_CODE_"
        )
    except ValueError as error:
        raise OtlpGenAiDecodeError(
            "profile_rejected", "profile_rule", record_index=record_index
        ) from error
    projected = project_span(
        convention=convention,
        scope_schema_url=schema_url,
        trace_id=bytes(span.trace_id).hex(),
        span_id=bytes(span.span_id).hex(),
        parent_span_id=bytes(span.parent_span_id).hex() or None,
        start_time_unix_nano=int(span.start_time_unix_nano),
        end_time_unix_nano=int(span.end_time_unix_nano),
        span_kind=span_kind,
        status_code=status_code,
        attributes=pairs,
        resource_attributes=resource_pairs,
        scope_name=scope.name or None,
        scope_version=scope.version or None,
        dropped_attributes_count=int(span.dropped_attributes_count),
        dropped_events_count=int(span.dropped_events_count),
        dropped_links_count=int(span.dropped_links_count),
        resource_dropped_attributes_count=resource_dropped,
        scope_dropped_attributes_count=int(scope.dropped_attributes_count),
        span_name_present=bool(span.name),
        status_message_present=bool(span.status.message),
    )
    families = set(attributes.redacted_families)
    if span.name:
        families.add("span_name")
    if span.status.message:
        families.add("status_message")
    return projected, tuple(sorted(families))


def _project_log_record(
    record: LogRecord,
    *,
    convention: str,
    schema_url: str,
    resource_pairs: tuple[tuple[str, Any], ...],
    scope_dropped: int,
    resource_dropped: int,
    record_index: int,
) -> tuple[OtlpGenAiLogProjection, tuple[str, ...]]:
    pairs = _attribute_pairs(
        record.attributes,
        rules=SPAN_ATTRIBUTE_RULES,
        record_index=record_index,
    )
    attributes = _project_attribute_set(
        pairs,
        rules=SPAN_ATTRIBUTE_RULES,
        field="attributes",
        record_index=record_index,
    )
    body_present = record.body.WhichOneof("value") is not None
    projected = project_log(
        convention=convention,
        scope_schema_url=schema_url,
        time_unix_nano=int(record.time_unix_nano),
        observed_time_unix_nano=int(record.observed_time_unix_nano) or None,
        severity_number=int(record.severity_number),
        attributes=pairs,
        resource_attributes=resource_pairs,
        trace_id=bytes(record.trace_id).hex() or None,
        span_id=bytes(record.span_id).hex() or None,
        dropped_attributes_count=int(record.dropped_attributes_count),
        resource_dropped_attributes_count=resource_dropped,
        scope_dropped_attributes_count=scope_dropped,
        body_present=body_present,
        severity_text_present=bool(record.severity_text),
        event_name_present=bool(record.event_name),
    )
    families = set(attributes.redacted_families)
    if body_present:
        families.add("log_body")
    if record.severity_text:
        families.add("severity_text")
    if record.event_name:
        families.add("event_name")
    return projected, tuple(sorted(families))


def _attribute_pairs(
    attributes: Any,
    *,
    rules: dict[str, Any],
    record_index: int,
) -> tuple[tuple[str, Any], ...]:
    output: list[tuple[str, Any]] = []
    for item in attributes:
        key = item.key
        value: Any = None
        if key in rules:
            value = _any_value(item, record_index=record_index)
        output.append((key, value))
    return tuple(output)


def _any_value(attribute: KeyValue, *, record_index: int) -> Any:
    value: AnyValue = attribute.value
    arm = value.WhichOneof("value")
    if arm == "string_value":
        return value.string_value
    if arm == "bool_value":
        return value.bool_value
    if arm == "int_value":
        return value.int_value
    if arm == "double_value":
        return value.double_value
    if arm == "array_value":
        values = value.array_value.values
        if len(values) > 32 or any(
            item.WhichOneof("value") != "string_value" for item in values
        ):
            raise OtlpGenAiDecodeError(
                "profile_rejected", "attribute_value", record_index=record_index
            )
        return [item.string_value for item in values]
    raise OtlpGenAiDecodeError(
        "profile_rejected", "attribute_value", record_index=record_index
    )


def _project_attribute_set(
    pairs: tuple[tuple[str, Any], ...],
    *,
    rules: dict[str, Any],
    field: str,
    record_index: int,
):
    try:
        return project_attributes(pairs, rules=rules, field=field)
    except OtlpGenAiProfileError as error:
        raise OtlpGenAiDecodeError(
            "profile_rejected", "profile_rule", record_index=record_index
        ) from error


def _convention(schema_url: str) -> str:
    convention = _SCHEMA_CONVENTION.get(schema_url)
    if convention is None:
        raise OtlpGenAiDecodeError(
            "unsupported_scope_schema", "scope_schema"
        )
    return convention


def _reject_resource_features(resource: Resource) -> None:
    if resource.entity_refs:
        raise OtlpGenAiDecodeError("profile_rejected", "unsupported_feature")


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
