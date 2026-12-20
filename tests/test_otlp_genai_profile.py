from __future__ import annotations

import json

import pytest

from denali.otlp_genai_profile import (
    CONVENTION_OPENINFERENCE,
    CONVENTION_OTEL_GENAI,
    MAX_ATTRIBUTES_PER_SET,
    MAX_OTLP_DROPPED_COUNT,
    MAX_OTLP_TIMESTAMP_NANOS,
    MAX_SPAN_DURATION_NANOS,
    OPENINFERENCE_REVISION,
    OPENINFERENCE_SCHEMA_URL,
    OTEL_GENAI_REVISION,
    OTEL_GENAI_SCHEMA_URL,
    PROFILE_SCHEMA,
    SPAN_ATTRIBUTE_RULES,
    OtlpGenAiProfileError,
    profile_manifest,
    project_attributes,
    project_log,
    project_span,
)

TRACE_ID = "A" * 32
SPAN_ID = "B" * 16
PARENT_SPAN_ID = "C" * 16
START = 1_800_000_000_000_000_000
END = START + 1_250_000_000


def _project(**overrides):
    values = {
        "convention": CONVENTION_OTEL_GENAI,
        "scope_schema_url": OTEL_GENAI_SCHEMA_URL,
        "trace_id": TRACE_ID,
        "span_id": SPAN_ID,
        "parent_span_id": PARENT_SPAN_ID,
        "start_time_unix_nano": START,
        "end_time_unix_nano": END,
        "span_kind": "client",
        "status_code": "ok",
        "attributes": (),
        "resource_attributes": (),
    }
    values.update(overrides)
    for field in ("attributes", "resource_attributes"):
        if isinstance(values[field], dict):
            values[field] = tuple(values[field].items())
    return project_span(**values)


def test_manifest_pins_upstream_revisions_and_is_value_free() -> None:
    manifest = profile_manifest()

    assert manifest["profile"] == PROFILE_SCHEMA
    assert manifest["signals"] == ["traces", "logs"]
    assert manifest["schema_url_location"] == (
        "ScopeSpans.schema_url_or_ScopeLogs.schema_url"
    )
    assert manifest["upstream"][CONVENTION_OTEL_GENAI] == {
        "version": "0.1.0",
        "revision": OTEL_GENAI_REVISION,
        "schema_url": OTEL_GENAI_SCHEMA_URL,
    }
    assert manifest["upstream"][CONVENTION_OPENINFERENCE] == {
        "version": "0.1.48",
        "revision": OPENINFERENCE_REVISION,
        "schema_url": OPENINFERENCE_SCHEMA_URL,
    }
    assert manifest["content_attribute_policy"] == "redact_before_persistence"
    assert manifest["credential_attribute_policy"] == "reject_before_persistence"
    assert "gen_ai.workflow.name" not in manifest["span_attributes"]
    assert "gen_ai.usage.cache_creation.input_tokens" not in manifest["span_attributes"]
    assert "gen_ai.usage.cache_write.input_tokens" in manifest["span_attributes"]
    assert "string_bytes" not in manifest["limits"]
    assert "tenant_id" not in json.dumps(manifest)


def test_otel_projection_keeps_identity_status_and_destination_but_not_content() -> None:
    projection = _project(
        attributes={
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.agent.id": "agent-123",
            "gen_ai.request.model": "global.anthropic.claude-sonnet-4-6",
            "gen_ai.tool.call.id": "call-456",
            "gen_ai.tool.name": "send_proposal",
            "gen_ai.tool.type": "function",
            "gen_ai.usage.input_tokens": 100,
            "gen_ai.usage.output_tokens": 20,
            "server.address": "sandbox.example.internal",
            "server.port": 443,
            "http.request.method": "POST",
            "http.response.status_code": 403,
            "gen_ai.input.messages": [{"content": "private prompt"}],
            "gen_ai.output.messages": [{"content": "private response"}],
            "gen_ai.system_instructions": "private instructions",
            "gen_ai.tool.call.arguments": {"recipient": "customer@example.com"},
            "gen_ai.tool.call.result": {"body": "secret result"},
            "gen_ai.tool.definitions": [{"description": "private schema"}],
            "custom.customer.payload": "private unknown value",
            "tenant_id": "attacker-selected-tenant",
        },
        resource_attributes={
            "service.name": "eiger-agent",
            "service.instance.id": "eiger-agent-7f6c8",
            "cloud.provider": "aws",
            "cloud.account.id": "123456789012",
            "cloud.region": "us-west-2",
            "k8s.pod.uid": "pod-123",
            "custom.resource.label": "private label",
        },
        scope_name="opentelemetry.instrumentation.eiger",
        scope_version="1.2.3",
        span_name_present=True,
        status_message_present=True,
    ).as_dict()

    assert projection["trace_id"] == TRACE_ID.lower()
    assert projection["span_id"] == SPAN_ID.lower()
    assert projection["parent_span_id"] == PARENT_SPAN_ID.lower()
    assert projection["duration_ms"] == 1_250
    assert projection["span_kind"] == "CLIENT"
    assert projection["status_code"] == "OK"
    assert projection["dropped_attributes_count"] == 0
    assert projection["dropped_events_count"] == 0
    assert projection["dropped_links_count"] == 0
    assert projection["resource_dropped_attributes_count"] == 0
    assert projection["scope_dropped_attributes_count"] == 0
    assert projection["attributes"] == {
        "gen_ai.agent.id": "agent-123",
        "gen_ai.operation.name": "execute_tool",
        "gen_ai.request.model": "global.anthropic.claude-sonnet-4-6",
        "gen_ai.tool.call.id": "call-456",
        "gen_ai.tool.name": "send_proposal",
        "gen_ai.tool.type": "function",
        "gen_ai.usage.input_tokens": 100,
        "gen_ai.usage.output_tokens": 20,
        "http.request.method": "POST",
        "http.response.status_code": 403,
        "server.address": "sandbox.example.internal",
        "server.port": 443,
    }
    assert projection["resource_attributes"]["service.name"] == "eiger-agent"
    assert projection["unmapped_attribute_count"] == 3
    assert projection["redacted_attribute_count"] == 8
    assert projection["redacted_families"] == [
        "model_input",
        "model_output",
        "span_name",
        "status_message",
        "system_instructions",
        "tool_arguments",
        "tool_definitions",
        "tool_results",
    ]

    serialized = json.dumps(projection, sort_keys=True)
    for forbidden in (
        "private prompt",
        "private response",
        "private instructions",
        "customer@example.com",
        "secret result",
        "private schema",
        "private unknown value",
        "attacker-selected-tenant",
        "private label",
    ):
        assert forbidden not in serialized


def test_openinference_projection_discards_messages_documents_embeddings_and_metadata() -> None:
    projection = _project(
        convention=CONVENTION_OPENINFERENCE,
        scope_schema_url=OPENINFERENCE_SCHEMA_URL,
        attributes={
            "openinference.span.kind": "LLM",
            "llm.system": "anthropic",
            "llm.provider": "aws",
            "llm.model_name": "global.anthropic.claude-sonnet-4-6",
            "llm.finish_reason": "stop",
            "session.id": "session-123",
            "graph.node.id": "model-call-1",
            "llm.token_count.prompt": 20,
            "llm.token_count.completion": 5,
            "llm.input_messages.0.message.content": "private prompt",
            "llm.output_messages.0.message.content": "private answer",
            "retrieval.documents.0.document.content": "private document",
            "embedding.vector": [0.1, 0.2],
            "embedding.invocation_parameters": '{"secret":"value"}',
            "metadata": '{"customer":"private"}',
        },
    ).as_dict()

    assert projection["attributes"] == {
        "graph.node.id": "model-call-1",
        "llm.model_name": "global.anthropic.claude-sonnet-4-6",
        "llm.finish_reason": "stop",
        "llm.provider": "aws",
        "llm.system": "anthropic",
        "llm.token_count.completion": 5,
        "llm.token_count.prompt": 20,
        "openinference.span.kind": "LLM",
        "session.id": "session-123",
    }
    assert projection["redacted_attribute_count"] == 6
    assert projection["redacted_families"] == [
        "arbitrary_metadata",
        "embedding_content",
        "invocation_parameters",
        "model_input",
        "model_output",
        "retrieval_documents",
    ]
    assert "private" not in json.dumps(projection)


def test_projection_is_deterministic_across_attribute_order() -> None:
    left = _project(
        attributes={
            "server.address": "api.example.test",
            "gen_ai.agent.id": "agent-1",
            "gen_ai.operation.name": "invoke_agent",
        }
    ).as_dict()
    right = _project(
        attributes={
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.id": "agent-1",
            "server.address": "api.example.test",
        }
    ).as_dict()

    assert left == right


def test_log_projection_keeps_correlation_and_metadata_but_never_body_text() -> None:
    projection = project_log(
        convention=CONVENTION_OTEL_GENAI,
        scope_schema_url=OTEL_GENAI_SCHEMA_URL,
        time_unix_nano=START,
        observed_time_unix_nano=START + 10,
        trace_id=TRACE_ID,
        span_id=SPAN_ID,
        severity_number=17,
        attributes=tuple({
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": "crm_lookup",
            "server.address": "sandbox.example.internal",
            "gen_ai.tool.call.arguments": {"contact": "customer@example.com"},
            "custom.private.context": "not persisted",
        }.items()),
        resource_attributes=(("service.name", "eiger-agent"),),
        body_present=True,
        severity_text_present=True,
        event_name_present=True,
    ).as_dict()

    assert projection["trace_id"] == TRACE_ID.lower()
    assert projection["span_id"] == SPAN_ID.lower()
    assert projection["severity_number"] == 17
    assert projection["dropped_attributes_count"] == 0
    assert projection["resource_dropped_attributes_count"] == 0
    assert projection["scope_dropped_attributes_count"] == 0
    assert projection["attributes"] == {
        "gen_ai.operation.name": "execute_tool",
        "gen_ai.tool.name": "crm_lookup",
        "server.address": "sandbox.example.internal",
    }
    assert projection["resource_attributes"] == {"service.name": "eiger-agent"}
    assert projection["redacted_attribute_count"] == 4
    assert projection["redacted_families"] == [
        "event_name",
        "log_body",
        "severity_text",
        "tool_arguments",
    ]
    assert projection["unmapped_attribute_count"] == 1
    serialized = json.dumps(projection)
    assert "customer@example.com" not in serialized
    assert "not persisted" not in serialized


def test_log_span_identity_requires_trace_identity() -> None:
    with pytest.raises(OtlpGenAiProfileError) as caught:
        project_log(
            convention=CONVENTION_OPENINFERENCE,
            scope_schema_url=OPENINFERENCE_SCHEMA_URL,
            time_unix_nano=START,
            observed_time_unix_nano=None,
            trace_id=None,
            span_id=SPAN_ID,
            severity_number=9,
            attributes=(),
            resource_attributes=(),
        )

    assert caught.value.code == "span_requires_trace"
    assert caught.value.field == "span_id"


@pytest.mark.parametrize(
    ("time_unix_nano", "observed_time_unix_nano", "field"),
    [
        (MAX_OTLP_TIMESTAMP_NANOS + 1, None, "time_unix_nano"),
        (START, MAX_OTLP_TIMESTAMP_NANOS + 1, "observed_time_unix_nano"),
    ],
)
def test_log_timestamps_obey_otlp_unsigned_64_bit_bounds(
    time_unix_nano: int, observed_time_unix_nano: int | None, field: str
) -> None:
    with pytest.raises(OtlpGenAiProfileError) as caught:
        project_log(
            convention=CONVENTION_OTEL_GENAI,
            scope_schema_url=OTEL_GENAI_SCHEMA_URL,
            time_unix_nano=time_unix_nano,
            observed_time_unix_nano=observed_time_unix_nano,
            severity_number=9,
            attributes=(),
            resource_attributes=(),
        )

    assert caught.value.code == "value_above_bound"
    assert caught.value.field == field


def test_upstream_loss_counters_survive_projection_without_becoming_assurance() -> None:
    span = _project(
        dropped_attributes_count=2,
        dropped_events_count=3,
        dropped_links_count=4,
        resource_dropped_attributes_count=5,
        scope_dropped_attributes_count=6,
    ).as_dict()
    log = project_log(
        convention=CONVENTION_OTEL_GENAI,
        scope_schema_url=OTEL_GENAI_SCHEMA_URL,
        time_unix_nano=START,
        observed_time_unix_nano=None,
        severity_number=9,
        attributes=(),
        resource_attributes=(),
        dropped_attributes_count=7,
        resource_dropped_attributes_count=8,
        scope_dropped_attributes_count=9,
    ).as_dict()

    assert {
        field: span[field]
        for field in (
            "dropped_attributes_count",
            "dropped_events_count",
            "dropped_links_count",
            "resource_dropped_attributes_count",
            "scope_dropped_attributes_count",
        )
    } == {
        "dropped_attributes_count": 2,
        "dropped_events_count": 3,
        "dropped_links_count": 4,
        "resource_dropped_attributes_count": 5,
        "scope_dropped_attributes_count": 6,
    }
    assert log["dropped_attributes_count"] == 7
    assert log["resource_dropped_attributes_count"] == 8
    assert log["scope_dropped_attributes_count"] == 9


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        ("dropped_attributes_count", -1, "value_below_bound"),
        ("dropped_events_count", MAX_OTLP_DROPPED_COUNT + 1, "value_above_bound"),
        ("dropped_links_count", True, "invalid_type"),
        ("resource_dropped_attributes_count", 1.5, "invalid_type"),
        ("scope_dropped_attributes_count", "1", "invalid_type"),
    ],
)
def test_upstream_loss_counters_are_bounded(
    field: str, value: object, code: str
) -> None:
    with pytest.raises(OtlpGenAiProfileError) as caught:
        _project(**{field: value})

    assert caught.value.code == code
    assert caught.value.field == field


@pytest.mark.parametrize(
    ("attributes", "expected_code"),
    [
        ({"authorization": "Bearer top-secret"}, "credential_attribute_prohibited"),
        ({"custom.auth.header": "top-secret"}, "credential_attribute_prohibited"),
        ({"x.api_key.value": "top-secret"}, "credential_attribute_prohibited"),
        ({"custom.private-key": "top-secret"}, "credential_attribute_prohibited"),
    ],
)
def test_credential_shaped_fields_fail_closed_without_echoing_key_or_value(
    attributes: dict[str, str], expected_code: str
) -> None:
    key = next(iter(attributes))
    value = attributes[key]

    with pytest.raises(OtlpGenAiProfileError) as caught:
        _project(attributes=attributes)

    assert caught.value.code == expected_code
    assert caught.value.field == "attributes"
    assert key not in str(caught.value)
    assert value not in str(caught.value)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("gen_ai.agent.id", "AKIAIOSFODNN7EXAMPLE"),
        ("gen_ai.response.id", "ghp_" + "A" * 36),
        ("gen_ai.tool.call.id", "sk-proj-" + "A" * 32),
        ("server.address", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123"),
        ("tool.id", "Bearer:" + "A" * 24),
    ],
)
def test_credential_shaped_identifier_values_fail_closed_without_echo(
    field: str, value: str
) -> None:
    with pytest.raises(OtlpGenAiProfileError) as caught:
        _project(attributes={field: value})

    assert caught.value.code == "credential_value_prohibited"
    assert caught.value.field == field
    assert value not in str(caught.value)


def test_attribute_projection_requires_raw_ordered_pairs_and_rejects_duplicates() -> None:
    with pytest.raises(OtlpGenAiProfileError) as collapsed:
        project_attributes(
            {"gen_ai.agent.id": "agent-1"},
            rules=SPAN_ATTRIBUTE_RULES,
            field="attributes",
        )
    assert collapsed.value.code == "invalid_type"

    with pytest.raises(OtlpGenAiProfileError) as duplicate:
        project_attributes(
            (
                ("gen_ai.agent.id", "agent-1"),
                ("gen_ai.agent.id", "agent-2"),
            ),
            rules=SPAN_ATTRIBUTE_RULES,
            field="attributes",
        )
    assert duplicate.value.code == "duplicate_attribute_key"
    assert duplicate.value.field == "attributes"

    with pytest.raises(OtlpGenAiProfileError) as over_limit:
        project_attributes(
            tuple(("gen_ai.agent.id", "agent-1") for _ in range(129)),
            rules=SPAN_ATTRIBUTE_RULES,
            field="attributes",
        )
    assert over_limit.value.code == "attribute_count_exceeds_bound"


@pytest.mark.parametrize(
    ("overrides", "code", "field"),
    [
        (
            {"scope_schema_url": "https://example.test/schema"},
            "unsupported_schema",
            "scope_schema_url",
        ),
        ({"convention": "unknown"}, "unsupported_convention", "convention"),
        ({"trace_id": "not-a-trace"}, "invalid_identifier", "trace_id"),
        ({"trace_id": "0" * 32}, "invalid_identifier", "trace_id"),
        ({"span_id": "not-a-span"}, "invalid_identifier", "span_id"),
        ({"span_id": "0" * 16}, "invalid_identifier", "span_id"),
        (
            {"start_time_unix_nano": MAX_OTLP_TIMESTAMP_NANOS + 1},
            "value_above_bound",
            "start_time_unix_nano",
        ),
        ({"end_time_unix_nano": START - 1}, "invalid_interval", "end_time_unix_nano"),
        (
            {"end_time_unix_nano": START + MAX_SPAN_DURATION_NANOS + 1},
            "duration_exceeds_bound",
            "end_time_unix_nano",
        ),
        ({"span_kind": "unknown"}, "unsupported_value", "span_kind"),
        ({"status_code": "secret failure message"}, "unsupported_value", "status_code"),
        ({"attributes": {"server.port": 0}}, "value_below_bound", "server.port"),
        (
            {"attributes": {"gen_ai.agent.name": "Customer person@example.com"}},
            "invalid_identifier_value",
            "gen_ai.agent.name",
        ),
        (
            {"attributes": {"http.response.status_code": 999}},
            "value_above_bound",
            "http.response.status_code",
        ),
        (
            {"attributes": {"gen_ai.usage.input_tokens": True}},
            "invalid_type",
            "gen_ai.usage.input_tokens",
        ),
        (
            {"attributes": {"gen_ai.response.time_to_first_chunk": float("inf")}},
            "non_finite_number",
            "gen_ai.response.time_to_first_chunk",
        ),
    ],
)
def test_structural_and_safe_attribute_bounds_fail_closed(
    overrides: dict[str, object], code: str, field: str
) -> None:
    with pytest.raises(OtlpGenAiProfileError) as caught:
        _project(**overrides)

    assert caught.value.code == code
    assert caught.value.field == field


def test_attribute_count_and_text_bounds_are_enforced() -> None:
    with pytest.raises(OtlpGenAiProfileError) as count_error:
        _project(
            attributes={
                f"custom.attribute.{index}": index
                for index in range(MAX_ATTRIBUTES_PER_SET + 1)
            }
        )
    assert count_error.value.code == "attribute_count_exceeds_bound"

    with pytest.raises(OtlpGenAiProfileError) as text_error:
        _project(attributes={"server.address": "x" * 513})
    assert text_error.value.code == "text_exceeds_bound"


def test_allowlisted_identifiers_cannot_smuggle_free_text() -> None:
    value = "customer email person@example.com and private instructions"

    with pytest.raises(OtlpGenAiProfileError) as caught:
        _project(attributes={"gen_ai.agent.name": value})

    assert caught.value.code == "invalid_identifier_value"
    assert value not in str(caught.value)


def test_unknown_fields_are_discarded_without_persisting_their_names() -> None:
    projection = _project(
        attributes={
            "gen_ai.operation.name": "chat",
            "custom.customer.project_label": "classified-project",
        },
        resource_attributes={"custom.owner.email": "person@example.com"},
    ).as_dict()

    assert projection["attributes"] == {"gen_ai.operation.name": "chat"}
    assert projection["resource_attributes"] == {}
    assert projection["unmapped_attribute_count"] == 2
    serialized = json.dumps(projection)
    assert "project_label" not in serialized
    assert "classified-project" not in serialized
    assert "owner.email" not in serialized
    assert "person@example.com" not in serialized
