from __future__ import annotations

import hashlib
import io
import json
import zipfile

import pytest
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import (
    ExportLogsServiceRequest,
)
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
)
from opentelemetry.proto.common.v1.common_pb2 import AnyValue
from opentelemetry.proto.logs.v1.logs_pb2 import LogRecord
from opentelemetry.proto.trace.v1.trace_pb2 import Span, Status

from denali import otlp_genai_decoder as decoder_module
from denali.connectors.otlp_genai import OtlpGenAiConnector
from denali.otlp_genai_bundle import build_otlp_genai_projection_bundle
from denali.otlp_genai_decoder import (
    MAX_OTLP_RECORDS,
    MAX_OTLP_REQUEST_BYTES,
    MAX_OTLP_RESOURCE_GROUPS,
    OtlpGenAiDecodeError,
    canonical_otlp_genai_projection,
    decode_and_project_otlp_protobuf,
)
from denali.otlp_genai_profile import (
    OPENINFERENCE_SCHEMA_URL,
    OTEL_GENAI_SCHEMA_URL,
    PROFILE_SCHEMA,
)

TRACE_ID = bytes.fromhex("11" * 16)
SPAN_ID = bytes.fromhex("22" * 8)


def _set_value(target: AnyValue, value: object) -> None:
    if isinstance(value, str):
        target.string_value = value
    elif isinstance(value, bool):
        target.bool_value = value
    elif isinstance(value, int):
        target.int_value = value
    elif isinstance(value, float):
        target.double_value = value
    elif isinstance(value, list):
        for item in value:
            target.array_value.values.add().string_value = str(item)
    else:
        raise TypeError("unsupported test value")


def _attribute(container, key: str, value: object):
    item = container.add()
    item.key = key
    _set_value(item.value, value)
    return item


def _trace_request(
    *,
    schema_url: str = OTEL_GENAI_SCHEMA_URL,
    attributes: list[tuple[str, object]] | None = None,
    resource_attributes: list[tuple[str, object]] | None = None,
) -> tuple[ExportTraceServiceRequest, Span]:
    request = ExportTraceServiceRequest()
    resource_group = request.resource_spans.add()
    for key, value in (
        [("service.name", "eiger-agent")]
        if resource_attributes is None
        else resource_attributes
    ):
        _attribute(resource_group.resource.attributes, key, value)
    scope_group = resource_group.scope_spans.add(schema_url=schema_url)
    scope_group.scope.name = "denali-eiger"
    scope_group.scope.version = "1.0.0"
    span = scope_group.spans.add(
        trace_id=TRACE_ID,
        span_id=SPAN_ID,
        name="private prompt title",
        kind=Span.SPAN_KIND_CLIENT,
        start_time_unix_nano=1_800_000_000_000_000_000,
        end_time_unix_nano=1_800_000_000_001_000_000,
    )
    span.status.code = Status.STATUS_CODE_OK
    for key, value in (
        [
            ("gen_ai.operation.name", "chat"),
            ("gen_ai.request.model", "claude-4"),
            ("gen_ai.input.messages", "must-not-persist"),
        ]
        if attributes is None
        else attributes
    ):
        _attribute(span.attributes, key, value)
    return request, span


def _log_request(
    *, schema_url: str = OPENINFERENCE_SCHEMA_URL
) -> tuple[ExportLogsServiceRequest, LogRecord]:
    request = ExportLogsServiceRequest()
    resource_group = request.resource_logs.add()
    _attribute(resource_group.resource.attributes, "service.name", "eiger-agent")
    scope_group = resource_group.scope_logs.add(schema_url=schema_url)
    scope_group.scope.name = "openinference"
    record = scope_group.log_records.add(
        time_unix_nano=1_800_000_000_000_000_000,
        observed_time_unix_nano=1_800_000_000_000_000_100,
        severity_number=9,
        severity_text="private severity",
        trace_id=TRACE_ID,
        span_id=SPAN_ID,
        event_name="private event",
    )
    record.body.string_value = "must-not-persist"
    _attribute(record.attributes, "llm.model_name", "claude-4")
    return request, record


def _decode_trace(request: ExportTraceServiceRequest):
    return decode_and_project_otlp_protobuf(
        request.SerializeToString(), signal="traces"
    )


def _collect_projection(batch, directory, *, run_id: str):
    bundle = build_otlp_genai_projection_bundle(batch)
    directory.mkdir()
    with zipfile.ZipFile(io.BytesIO(bundle.body)) as archive:
        archive.extractall(directory)
    return OtlpGenAiConnector().collect(
        directory,
        connection_id="runtime-evidence:sensor:epoch:1",
        run_id=run_id,
    )


def test_decodes_binary_trace_request_and_projects_both_conventions() -> None:
    request, _ = _trace_request()
    second_resource = request.resource_spans.add()
    _attribute(second_resource.resource.attributes, "service.name", "eiger-agent-2")
    second_scope = second_resource.scope_spans.add(schema_url=OPENINFERENCE_SCHEMA_URL)
    second_scope.scope.name = "openinference"
    second = second_scope.spans.add(
        trace_id=bytes.fromhex("33" * 16),
        span_id=bytes.fromhex("44" * 8),
        kind=Span.SPAN_KIND_INTERNAL,
        start_time_unix_nano=1_800_000_000_002_000_000,
        end_time_unix_nano=1_800_000_000_003_000_000,
    )
    _attribute(second.attributes, "openinference.span.kind", "AGENT")

    batch = _decode_trace(request)

    assert batch.summary.profile_schema == PROFILE_SCHEMA
    assert batch.summary.record_count == 2
    assert batch.summary.otel_genai_record_count == 1
    assert batch.summary.openinference_record_count == 1
    assert batch.records[0].trace_id == TRACE_ID.hex()
    assert "must-not-persist" not in repr(batch)


def test_decodes_binary_log_request_without_materializing_body() -> None:
    request, _ = _log_request()

    batch = decode_and_project_otlp_protobuf(
        request.SerializeToString(), signal="logs"
    )

    [record] = batch.records
    assert record.trace_id == TRACE_ID.hex()
    assert record.span_id == SPAN_ID.hex()
    assert set(batch.summary.redacted_families) >= {
        "event_name",
        "log_body",
        "severity_text",
    }
    assert "must-not-persist" not in canonical_otlp_genai_projection(batch).decode()


@pytest.mark.parametrize("signal", ["traces", "logs"])
def test_empty_export_request_returns_zero_record_batch(signal: str) -> None:
    batch = decode_and_project_otlp_protobuf(b"", signal=signal)  # type: ignore[arg-type]

    assert batch.summary.record_count == 0
    assert batch.records == ()
    assert json.loads(canonical_otlp_genai_projection(batch))["records"] == []


def test_scope_schema_is_authoritative_and_resource_schema_never_substitutes() -> None:
    request, _ = _trace_request(schema_url="")
    request.resource_spans[0].schema_url = OTEL_GENAI_SCHEMA_URL

    with pytest.raises(OtlpGenAiDecodeError) as rejected:
        _decode_trace(request)

    assert rejected.value.code == "unsupported_scope_schema"
    assert rejected.value.reason == "scope_schema"


@pytest.mark.parametrize("signal", ["traces", "logs"])
def test_nonempty_empty_groups_are_invalid(signal: str) -> None:
    if signal == "traces":
        request = ExportTraceServiceRequest()
        request.resource_spans.add()
    else:
        request = ExportLogsServiceRequest()
        request.resource_logs.add()

    with pytest.raises(OtlpGenAiDecodeError) as rejected:
        decode_and_project_otlp_protobuf(
            request.SerializeToString(), signal=signal  # type: ignore[arg-type]
        )

    assert (rejected.value.code, rejected.value.reason) == (
        "invalid_payload",
        "empty_group",
    )


def test_corrupt_and_oversized_requests_reject_without_source_echo() -> None:
    secret = b"CANARY_SECRET_DO_NOT_ECHO"
    with pytest.raises(OtlpGenAiDecodeError) as corrupt:
        decode_and_project_otlp_protobuf(b"\x0a\xff" + secret, signal="traces")
    with pytest.raises(OtlpGenAiDecodeError) as oversized:
        decode_and_project_otlp_protobuf(
            b"x" * (MAX_OTLP_REQUEST_BYTES + 1), signal="traces"
        )

    assert corrupt.value.code == "invalid_payload"
    assert oversized.value.code == "request_too_large"
    assert secret.decode() not in str(corrupt.value)


def test_group_and_record_bounds_fail_before_projection() -> None:
    too_many_groups = ExportTraceServiceRequest()
    for _ in range(MAX_OTLP_RESOURCE_GROUPS + 1):
        too_many_groups.resource_spans.add()
    with pytest.raises(OtlpGenAiDecodeError, match="capacity_exceeded/group_limit"):
        _decode_trace(too_many_groups)

    request, _ = _trace_request(attributes=[])
    scope = request.resource_spans[0].scope_spans[0]
    prototype = scope.spans[0]
    for index in range(MAX_OTLP_RECORDS):
        added = scope.spans.add()
        added.CopyFrom(prototype)
        added.span_id = (index + 3).to_bytes(8, "big")
    with pytest.raises(OtlpGenAiDecodeError, match="capacity_exceeded/record_limit"):
        _decode_trace(request)


def test_ordered_duplicate_key_rejects_before_map_collapse() -> None:
    request, span = _trace_request(attributes=[])
    _attribute(span.attributes, "gen_ai.request.model", "first")
    _attribute(span.attributes, "gen_ai.request.model", "second")

    with pytest.raises(OtlpGenAiDecodeError) as rejected:
        _decode_trace(request)

    assert rejected.value.code == "profile_rejected"
    assert rejected.value.record_index == 0


def test_anyvalue_primitives_and_flat_string_array_map_exactly() -> None:
    request, _ = _trace_request(
        attributes=[
            ("gen_ai.request.model", "claude-4"),
            ("gen_ai.request.stream", True),
            ("gen_ai.request.max_tokens", 512),
            ("gen_ai.response.time_to_first_chunk", 0.25),
            ("gen_ai.response.finish_reasons", ["stop", "end_turn"]),
        ]
    )

    [projection] = _decode_trace(request).records
    attributes = projection.attributes.as_dict()
    assert attributes == {
        "gen_ai.request.max_tokens": 512,
        "gen_ai.request.model": "claude-4",
        "gen_ai.request.stream": True,
        "gen_ai.response.finish_reasons": ("stop", "end_turn"),
        "gen_ai.response.time_to_first_chunk": 0.25,
    }


@pytest.mark.parametrize(
    "arm",
    ["bytes_value", "kvlist_value", "nested_array", "unset", "string_value_strindex"],
)
def test_unsupported_retained_anyvalue_types_fail_closed(arm: str) -> None:
    request, span = _trace_request(attributes=[])
    item = span.attributes.add(key="gen_ai.request.model")
    if arm == "bytes_value":
        item.value.bytes_value = b"private"
    elif arm == "kvlist_value":
        item.value.kvlist_value.values.add(key="private").value.string_value = "private"
    elif arm == "nested_array":
        item.value.array_value.values.add().array_value.values.add().string_value = "private"
    elif arm == "string_value_strindex":
        item.value.string_value_strindex = 1

    with pytest.raises(OtlpGenAiDecodeError) as rejected:
        _decode_trace(request)

    assert (rejected.value.code, rejected.value.reason) == (
        "profile_rejected",
        "attribute_value",
    )
    assert "private" not in str(rejected.value)


def test_unknown_and_content_anyvalues_are_not_walked_or_retained() -> None:
    secret = "CANARY_SECRET_DO_NOT_PERSIST"
    request, span = _trace_request(attributes=[])
    content = span.attributes.add(key="gen_ai.input.messages")
    content.value.kvlist_value.values.add(key="nested.secret").value.string_value = secret
    unknown = span.attributes.add(key="custom.unreviewed")
    unknown.value.bytes_value = secret.encode()

    batch = _decode_trace(request)
    canonical = canonical_otlp_genai_projection(batch)

    assert batch.summary.redacted_attribute_count == 2  # span name plus content
    assert batch.summary.unmapped_attribute_count == 1
    assert secret.encode() not in canonical
    assert secret not in repr(batch)


@pytest.mark.parametrize(
    "feature", ["events", "links", "trace_state", "scope_attributes", "entity_refs"]
)
def test_unsupported_structural_features_are_explicit(feature: str) -> None:
    request, span = _trace_request(attributes=[])
    group = request.resource_spans[0]
    scope = group.scope_spans[0]
    if feature == "events":
        span.events.add(name="private")
    elif feature == "links":
        span.links.add(trace_id=TRACE_ID, span_id=SPAN_ID)
    elif feature == "trace_state":
        span.trace_state = "private=value"
    elif feature == "scope_attributes":
        _attribute(scope.scope.attributes, "private.key", "private")
    else:
        group.resource.entity_refs.add(type="service", schema_url="private")

    with pytest.raises(OtlpGenAiDecodeError) as rejected:
        _decode_trace(request)

    assert (rejected.value.code, rejected.value.reason) == (
        "profile_rejected",
        "unsupported_feature",
    )
    assert "private" not in str(rejected.value)


def test_explicit_empty_log_body_is_still_redacted() -> None:
    request, record = _log_request()
    record.body.string_value = ""

    batch = decode_and_project_otlp_protobuf(
        request.SerializeToString(), signal="logs"
    )

    assert "log_body" in batch.summary.redacted_families


def test_canonical_projection_is_stable_across_attribute_and_record_order() -> None:
    first, first_span = _trace_request(
        attributes=[
            ("gen_ai.request.model", "claude-4"),
            ("gen_ai.operation.name", "chat"),
        ],
        resource_attributes=[
            ("service.name", "eiger-agent"),
            ("cloud.region", "us-west-2"),
        ],
    )
    second_span = first.resource_spans[0].scope_spans[0].spans.add()
    second_span.CopyFrom(first_span)
    second_span.span_id = bytes.fromhex("33" * 8)

    reversed_request, reversed_first = _trace_request(
        attributes=[
            ("gen_ai.operation.name", "chat"),
            ("gen_ai.request.model", "claude-4"),
        ],
        resource_attributes=[
            ("cloud.region", "us-west-2"),
            ("service.name", "eiger-agent"),
        ],
    )
    reversed_first.span_id = bytes.fromhex("33" * 8)
    reversed_second = reversed_request.resource_spans[0].scope_spans[0].spans.add()
    reversed_second.CopyFrom(reversed_first)
    reversed_second.span_id = SPAN_ID

    first_bytes = canonical_otlp_genai_projection(_decode_trace(first))
    reversed_bytes = canonical_otlp_genai_projection(_decode_trace(reversed_request))

    assert first_bytes == reversed_bytes
    assert hashlib.sha256(first_bytes).digest() == hashlib.sha256(reversed_bytes).digest()


def test_canonical_projection_preserves_duplicate_records() -> None:
    request, span = _trace_request()
    request.resource_spans[0].scope_spans[0].spans.add().CopyFrom(span)

    batch = _decode_trace(request)
    document = json.loads(canonical_otlp_genai_projection(batch))

    assert batch.summary.record_count == 2
    assert len(document["records"]) == 2
    assert document["records"][0] == document["records"][1]


def test_batch_summary_does_not_multiply_shared_resource_counts() -> None:
    request, span = _trace_request(
        attributes=[("gen_ai.input.messages", "private")],
        resource_attributes=[("service.name", "eiger-agent"), ("metadata", "private")],
    )
    resource = request.resource_spans[0].resource
    resource.dropped_attributes_count = 3
    scope = request.resource_spans[0].scope_spans[0]
    scope.scope.dropped_attributes_count = 4
    span.dropped_attributes_count = 5
    duplicate = scope.spans.add()
    duplicate.CopyFrom(span)
    duplicate.span_id = bytes.fromhex("33" * 8)

    summary = _decode_trace(request).summary

    assert summary.redacted_attribute_count == 5  # 1 resource + 2*(content+name)
    assert summary.upstream_dropped_attributes_count == 17  # 3 + 4 + 5 + 5


def test_canonical_projection_bound_fails_closed(monkeypatch) -> None:
    request, _ = _trace_request()
    batch = _decode_trace(request)
    monkeypatch.setattr(decoder_module, "MAX_OTLP_CANONICAL_PROJECTION_BYTES", 1)

    with pytest.raises(OtlpGenAiDecodeError) as rejected:
        canonical_otlp_genai_projection(batch)

    assert (rejected.value.code, rejected.value.reason) == (
        "capacity_exceeded",
        "projection_bytes",
    )


def test_projection_contains_no_raw_payload_or_tenant_selector() -> None:
    request, _ = _trace_request()
    payload = request.SerializeToString()
    batch = _decode_trace(request)
    canonical = canonical_otlp_genai_projection(batch)

    assert not hasattr(batch, "payload")
    assert payload not in canonical
    assert b"tenant_id" not in canonical


def test_sanitized_bundle_is_deterministic_and_contains_no_raw_otlp() -> None:
    request, _ = _trace_request()
    raw = request.SerializeToString()
    batch = _decode_trace(request)

    first = build_otlp_genai_projection_bundle(batch)
    second = build_otlp_genai_projection_bundle(batch)

    assert first == second
    assert first.sha256 == hashlib.sha256(first.body).hexdigest()
    assert raw not in first.body
    assert b"must-not-persist" not in first.body
    with zipfile.ZipFile(io.BytesIO(first.body)) as archive:
        assert archive.namelist() == ["manifest.json", "projection.json"]


def test_connector_normalizes_safe_projection_without_inventory_claim(tmp_path) -> None:
    request, _ = _trace_request(
        attributes=[
            ("gen_ai.agent.id", "agent-eiger"),
            ("gen_ai.request.model", "claude-4"),
            ("gen_ai.tool.name", "crm_lookup"),
            ("gen_ai.tool.call.arguments", "must-not-persist"),
        ]
    )
    bundle = build_otlp_genai_projection_bundle(_decode_trace(request))
    with zipfile.ZipFile(io.BytesIO(bundle.body)) as archive:
        archive.extractall(tmp_path)

    evidence = OtlpGenAiConnector().collect(
        tmp_path,
        connection_id="runtime-evidence:sensor:epoch:1",
        run_id="runtime-evidence:receipt",
    )

    assert evidence.inventory.assets == ()
    assert evidence.inventory.coverage[0].state.value == "not_supported"
    assert evidence.activity.coverage[0].state.value == "complete"
    [activity] = evidence.activity.activities
    assert activity.category.value == "tool_invocation"
    assert activity.trace_uid == TRACE_ID.hex()
    assert activity.span_uid == SPAN_ID.hex()
    assert {entity.role.value for entity in activity.entities} >= {
        "agent",
        "model",
        "tool",
        "workload",
    }
    assert "must-not-persist" not in repr(evidence)


def test_connector_normalizes_logs_with_stable_receipt_scoped_identity(tmp_path) -> None:
    request, record = _log_request()
    single = decode_and_project_otlp_protobuf(
        request.SerializeToString(), signal="logs"
    )
    first = _collect_projection(single, tmp_path / "first", run_id="receipt:first")
    retry = _collect_projection(single, tmp_path / "retry", run_id="receipt:first")
    other_receipt = _collect_projection(
        single,
        tmp_path / "other-receipt",
        run_id="receipt:second",
    )

    [activity] = first.activity.activities
    assert activity.attributes["otlp_dropped_attributes_count"] == 0
    assert activity.attributes["otlp_dropped_events_count"] == 0
    assert activity.attributes["otlp_dropped_links_count"] == 0
    assert activity.source_uid == retry.activity.activities[0].source_uid
    assert activity.source_uid != other_receipt.activity.activities[0].source_uid

    added = request.resource_logs[0].scope_logs[0].log_records.add()
    added.CopyFrom(record)
    added.attributes[0].value.string_value = "other-model"
    expanded = decode_and_project_otlp_protobuf(
        request.SerializeToString(), signal="logs"
    )
    expanded_evidence = _collect_projection(
        expanded,
        tmp_path / "expanded",
        run_id="receipt:first",
    )
    [same_activity] = [
        item
        for item in expanded_evidence.activity.activities
        if item.attributes["llm.model_name"] == "claude-4"
    ]
    assert same_activity.source_uid == activity.source_uid

    duplicate_request, duplicate_record = _log_request()
    duplicate = duplicate_request.resource_logs[0].scope_logs[0].log_records.add()
    duplicate.CopyFrom(duplicate_record)
    duplicate_batch = decode_and_project_otlp_protobuf(
        duplicate_request.SerializeToString(), signal="logs"
    )
    duplicate_evidence = _collect_projection(
        duplicate_batch,
        tmp_path / "duplicates",
        run_id="receipt:duplicates",
    )
    duplicate_activities = duplicate_evidence.activity.activities
    assert len({item.source_uid for item in duplicate_activities}) == 2
    assert len(
        {
            item.evidence.payload["record_sha256"]
            for item in duplicate_activities
        }
    ) == 1
