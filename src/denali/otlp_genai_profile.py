"""Versioned metadata-only profile for OTLP GenAI and OpenInference spans.

MESH-001 defines the privacy and interoperability boundary.  It deliberately does
not implement an OTLP receiver: a future adapter must decode a bounded request in
memory, apply this projection, and only then create durable Denali evidence.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

PROFILE_ID = "denali.otlp_genai.metadata"
PROFILE_VERSION = 1
PROFILE_SCHEMA = f"{PROFILE_ID}.v{PROFILE_VERSION}"

OTEL_GENAI_VERSION = "0.1.0"
OTEL_GENAI_REVISION = "d0e74ba6c48bcc4ded473b1828a8212f06b23753"
OTEL_GENAI_SCHEMA_URL = (
    "https://opentelemetry.io/schemas/semconv-genai-dev/0.1.0-dev"
)
OPENINFERENCE_VERSION = "0.1.48"
OPENINFERENCE_REVISION = "b9dcecf087691bad748c68665ef0bad805e321d1"
OPENINFERENCE_SCHEMA_URL = "https://openinf.dev/schemas/0.0.1"

CONVENTION_OTEL_GENAI = "opentelemetry_genai"
CONVENTION_OPENINFERENCE = "openinference"
SUPPORTED_SCHEMA_URLS = {
    CONVENTION_OTEL_GENAI: OTEL_GENAI_SCHEMA_URL,
    CONVENTION_OPENINFERENCE: OPENINFERENCE_SCHEMA_URL,
}

MAX_ATTRIBUTES_PER_SET = 128
MAX_IDENTIFIER_BYTES = 512
MAX_LIST_ITEMS = 32
MAX_SCOPE_NAME_BYTES = 256
MAX_SCOPE_VERSION_BYTES = 128
MAX_OTLP_DROPPED_COUNT = 2**32 - 1
MAX_OTLP_TIMESTAMP_NANOS = 2**64 - 1
MAX_SPAN_DURATION_NANOS = 7 * 24 * 60 * 60 * 1_000_000_000

_ATTRIBUTE_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,255}$")
_HEX_TRACE_ID = re.compile(r"^[0-9a-fA-F]{32}$")
_HEX_SPAN_ID = re.compile(r"^[0-9a-fA-F]{16}$")
_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f]")
_IDENTIFIER_VALUE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/#$=+,-]*$")
_CREDENTIAL_KEY = re.compile(
    r"(?:^|[._-])(?:auth|authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"client[_-]?secret|secret|token|signature|password|passwd|private[_-]?key|"
    r"credential|cookie|set[_-]?cookie|dsn)"
    r"(?:$|[._-])",
    re.IGNORECASE,
)
_CREDENTIAL_VALUE_PATTERNS = (
    re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$"),
    re.compile(r"^(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})$"),
    re.compile(r"^sk[-_][A-Za-z0-9_-]{16,}$", re.IGNORECASE),
    re.compile(r"^(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}$", re.IGNORECASE),
    re.compile(r"^AIza[0-9A-Za-z_-]{35}$"),
    re.compile(r"^xox[a-z]-[A-Za-z0-9-]{16,}$", re.IGNORECASE),
    re.compile(r"^npm_[A-Za-z0-9]{20,}$", re.IGNORECASE),
    re.compile(r"^eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}$"),
    re.compile(r"^bearer[:._-][A-Za-z0-9._~+/=-]{12,}$", re.IGNORECASE),
)

_SPAN_KINDS = frozenset(
    {"UNSPECIFIED", "INTERNAL", "SERVER", "CLIENT", "PRODUCER", "CONSUMER"}
)
_STATUS_CODES = frozenset({"UNSET", "OK", "ERROR"})
_OPENINFERENCE_KINDS = frozenset(
    {
        "LLM",
        "CHAIN",
        "TOOL",
        "RETRIEVER",
        "RERANKER",
        "EMBEDDING",
        "AGENT",
        "GUARDRAIL",
        "EVALUATOR",
        "PROMPT",
        "DECISION",
        "UNKNOWN",
    }
)


@dataclass(frozen=True, slots=True)
class _Rule:
    value_type: str
    max_bytes: int | None = None
    minimum: int | float | None = None
    maximum: int | float | None = None
    allowed_values: frozenset[str] | None = None


_IDENTIFIER = _Rule("identifier", max_bytes=MAX_IDENTIFIER_BYTES)
_NON_NEGATIVE_INTEGER = _Rule("integer", minimum=0, maximum=2**63 - 1)
_POSITIVE_INTEGER = _Rule("integer", minimum=1, maximum=2**63 - 1)
_PORT = _Rule("integer", minimum=1, maximum=65_535)
_HTTP_STATUS = _Rule("integer", minimum=100, maximum=599)
_FINITE_NON_NEGATIVE_NUMBER = _Rule("number", minimum=0, maximum=7 * 24 * 60 * 60)
_BOOLEAN = _Rule("boolean")
_IDENTIFIER_LIST = _Rule("identifier_list", max_bytes=256)
_OI_KIND = _Rule("identifier", max_bytes=32, allowed_values=_OPENINFERENCE_KINDS)

# Only stable identifiers, bounded operational metadata, counts, and destinations
# cross the profile. Unknown attributes are counted and discarded, never retained.
RESOURCE_ATTRIBUTE_RULES: dict[str, _Rule] = {
    "service.name": _IDENTIFIER,
    "service.instance.id": _IDENTIFIER,
    "service.version": _IDENTIFIER,
    "deployment.environment.name": _IDENTIFIER,
    "cloud.provider": _IDENTIFIER,
    "cloud.account.id": _IDENTIFIER,
    "cloud.region": _IDENTIFIER,
    "cloud.resource_id": _IDENTIFIER,
    "host.id": _IDENTIFIER,
    "container.id": _IDENTIFIER,
    "k8s.cluster.uid": _IDENTIFIER,
    "k8s.namespace.name": _IDENTIFIER,
    "k8s.pod.uid": _IDENTIFIER,
    "k8s.container.name": _IDENTIFIER,
    "process.pid": _POSITIVE_INTEGER,
    "process.executable.name": _IDENTIFIER,
    "telemetry.sdk.name": _IDENTIFIER,
    "telemetry.sdk.language": _IDENTIFIER,
    "telemetry.sdk.version": _IDENTIFIER,
    "openinference.project.name": _IDENTIFIER,
}

SPAN_ATTRIBUTE_RULES: dict[str, _Rule] = {
    # Agent, execution, and graph identity.
    "gen_ai.agent.id": _IDENTIFIER,
    "gen_ai.agent.name": _IDENTIFIER,
    "gen_ai.agent.version": _IDENTIFIER,
    "gen_ai.conversation.id": _IDENTIFIER,
    "gen_ai.operation.name": _IDENTIFIER,
    "session.id": _IDENTIFIER,
    "agent.name": _IDENTIFIER,
    "graph.node.id": _IDENTIFIER,
    "graph.node.parent_id": _IDENTIFIER,
    # Model/provider identity and bounded accounting metadata.
    "gen_ai.provider.name": _IDENTIFIER,
    "gen_ai.request.model": _IDENTIFIER,
    "gen_ai.response.id": _IDENTIFIER,
    "gen_ai.response.model": _IDENTIFIER,
    "gen_ai.response.finish_reasons": _IDENTIFIER_LIST,
    "gen_ai.response.time_to_first_chunk": _FINITE_NON_NEGATIVE_NUMBER,
    "gen_ai.output.type": _IDENTIFIER,
    "gen_ai.request.choice.count": _NON_NEGATIVE_INTEGER,
    "gen_ai.request.max_tokens": _NON_NEGATIVE_INTEGER,
    "gen_ai.request.stream": _BOOLEAN,
    "gen_ai.usage.input_tokens": _NON_NEGATIVE_INTEGER,
    "gen_ai.usage.output_tokens": _NON_NEGATIVE_INTEGER,
    "gen_ai.usage.reasoning.output_tokens": _NON_NEGATIVE_INTEGER,
    "gen_ai.usage.cache_write.input_tokens": _NON_NEGATIVE_INTEGER,
    "gen_ai.usage.cache_read.input_tokens": _NON_NEGATIVE_INTEGER,
    "openinference.span.kind": _OI_KIND,
    "llm.system": _IDENTIFIER,
    "llm.provider": _IDENTIFIER,
    "llm.model_name": _IDENTIFIER,
    "llm.request.model_name": _IDENTIFIER,
    "llm.response.model_name": _IDENTIFIER,
    "llm.finish_reason": _IDENTIFIER,
    "llm.token_count.prompt": _NON_NEGATIVE_INTEGER,
    "llm.token_count.completion": _NON_NEGATIVE_INTEGER,
    "llm.token_count.total": _NON_NEGATIVE_INTEGER,
    "llm.token_count.prompt_details.cache_input": _NON_NEGATIVE_INTEGER,
    "llm.token_count.prompt_details.cache_read": _NON_NEGATIVE_INTEGER,
    "llm.token_count.prompt_details.cache_write": _NON_NEGATIVE_INTEGER,
    "llm.token_count.prompt_details.audio": _NON_NEGATIVE_INTEGER,
    "llm.token_count.completion_details.audio": _NON_NEGATIVE_INTEGER,
    "llm.token_count.completion_details.reasoning": _NON_NEGATIVE_INTEGER,
    "decision.system": _IDENTIFIER,
    "decision.provider": _IDENTIFIER,
    "decision.model_name": _IDENTIFIER,
    "decision.request.model_name": _IDENTIFIER,
    "decision.response.model_name": _IDENTIFIER,
    "decision.token_count.input": _NON_NEGATIVE_INTEGER,
    "decision.token_count.output": _NON_NEGATIVE_INTEGER,
    # Tool and data-source identity. Arguments, results, definitions, descriptions,
    # document bodies, and retrieval queries are intentionally absent.
    "gen_ai.data_source.id": _IDENTIFIER,
    "gen_ai.tool.call.id": _IDENTIFIER,
    "gen_ai.tool.name": _IDENTIFIER,
    "gen_ai.tool.type": _IDENTIFIER,
    "tool.id": _IDENTIFIER,
    "tool.name": _IDENTIFIER,
    "tool.type": _IDENTIFIER,
    "embedding.model_name": _IDENTIFIER,
    "reranker.model_name": _IDENTIFIER,
    # Destination, protocol, outcome, and bounded operational metadata.
    "server.address": _IDENTIFIER,
    "server.port": _PORT,
    "network.transport": _IDENTIFIER,
    "url.scheme": _IDENTIFIER,
    "http.request.method": _IDENTIFIER,
    "http.response.status_code": _HTTP_STATUS,
    "rpc.system": _IDENTIFIER,
    "rpc.service": _IDENTIFIER,
    "rpc.method": _IDENTIFIER,
    "db.system.name": _IDENTIFIER,
    "db.namespace": _IDENTIFIER,
    "db.collection.name": _IDENTIFIER,
    "error.type": _IDENTIFIER,
}

# Recognized content-bearing families are redacted in memory. The future receiver
# must apply this projection before writing a receipt payload or object.
CONTENT_ATTRIBUTE_PREFIXES: tuple[tuple[str, str], ...] = (
    ("gen_ai.input.", "model_input"),
    ("gen_ai.output.messages", "model_output"),
    ("gen_ai.system_instructions", "system_instructions"),
    ("gen_ai.tool.call.arguments", "tool_arguments"),
    ("gen_ai.tool.call.result", "tool_results"),
    ("gen_ai.tool.definitions", "tool_definitions"),
    ("gen_ai.tool.description", "tool_descriptions"),
    ("gen_ai.retrieval.query", "retrieval_queries"),
    ("gen_ai.retrieval.documents", "retrieval_documents"),
    ("input.", "model_input"),
    ("output.", "model_output"),
    ("llm.input_messages", "model_input"),
    ("llm.output_messages", "model_output"),
    ("llm.prompts", "model_input"),
    ("llm.invocation_parameters", "invocation_parameters"),
    ("llm.tools", "tool_definitions"),
    ("retrieval.documents", "retrieval_documents"),
    ("reranker.input_documents", "retrieval_documents"),
    ("reranker.output_documents", "retrieval_documents"),
    ("reranker.query", "retrieval_queries"),
    ("embedding.embeddings", "embedding_content"),
    ("embedding.text", "embedding_content"),
    ("embedding.vector", "embedding_content"),
    ("embedding.invocation_parameters", "invocation_parameters"),
    ("prompt.template", "prompt_templates"),
    ("prompt.url", "prompt_content"),
    ("metadata", "arbitrary_metadata"),
    ("tag.tags", "arbitrary_metadata"),
    ("annotation.", "evaluation_content"),
    ("annotations.", "evaluation_content"),
    ("evaluation.", "evaluation_content"),
    ("evaluations.", "evaluation_content"),
    ("trace.annotations.", "evaluation_content"),
    ("trace.evaluations.", "evaluation_content"),
    ("session.annotations.", "evaluation_content"),
    ("session.evaluations.", "evaluation_content"),
    ("document.", "document_content"),
    ("image.", "multimodal_content"),
    ("audio.", "multimodal_content"),
    ("video.", "multimodal_content"),
    ("message.", "message_content"),
    ("message_content.", "message_content"),
)


class OtlpGenAiProfileError(ValueError):
    """A stable rejection that never includes source values or unknown attribute keys."""

    def __init__(self, code: str, field: str) -> None:
        self.code = code
        self.field = field
        super().__init__(f"OTLP GenAI profile rejected {field}: {code}")


@dataclass(frozen=True, slots=True)
class AttributeProjection:
    values: tuple[tuple[str, Any], ...]
    redacted_attribute_count: int
    redacted_families: tuple[str, ...]
    unmapped_attribute_count: int

    def as_dict(self) -> dict[str, Any]:
        return dict(self.values)


@dataclass(frozen=True, slots=True)
class OtlpGenAiSpanProjection:
    convention: str
    scope_schema_url: str
    trace_id: str
    span_id: str
    parent_span_id: str | None
    start_time_unix_nano: int
    end_time_unix_nano: int
    duration_ms: float
    span_kind: str
    status_code: str
    scope_name: str | None
    scope_version: str | None
    dropped_attributes_count: int
    dropped_events_count: int
    dropped_links_count: int
    resource_dropped_attributes_count: int
    scope_dropped_attributes_count: int
    attributes: AttributeProjection
    resource_attributes: AttributeProjection
    span_name_redacted: bool
    status_message_redacted: bool

    def as_dict(self) -> dict[str, Any]:
        redacted_families = set(self.attributes.redacted_families)
        if self.span_name_redacted:
            redacted_families.add("span_name")
        if self.status_message_redacted:
            redacted_families.add("status_message")
        return {
            "profile": PROFILE_SCHEMA,
            "convention": self.convention,
            "scope_schema_url": self.scope_schema_url,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "start_time_unix_nano": self.start_time_unix_nano,
            "end_time_unix_nano": self.end_time_unix_nano,
            "duration_ms": self.duration_ms,
            "span_kind": self.span_kind,
            "status_code": self.status_code,
            "scope_name": self.scope_name,
            "scope_version": self.scope_version,
            "dropped_attributes_count": self.dropped_attributes_count,
            "dropped_events_count": self.dropped_events_count,
            "dropped_links_count": self.dropped_links_count,
            "resource_dropped_attributes_count": self.resource_dropped_attributes_count,
            "scope_dropped_attributes_count": self.scope_dropped_attributes_count,
            "attributes": self.attributes.as_dict(),
            "resource_attributes": self.resource_attributes.as_dict(),
            "redacted_attribute_count": (
                self.attributes.redacted_attribute_count
                + self.resource_attributes.redacted_attribute_count
                + int(self.span_name_redacted)
                + int(self.status_message_redacted)
            ),
            "redacted_families": sorted(redacted_families),
            "unmapped_attribute_count": (
                self.attributes.unmapped_attribute_count
                + self.resource_attributes.unmapped_attribute_count
            ),
        }


@dataclass(frozen=True, slots=True)
class OtlpGenAiLogProjection:
    convention: str
    scope_schema_url: str
    time_unix_nano: int
    observed_time_unix_nano: int | None
    trace_id: str | None
    span_id: str | None
    severity_number: int
    dropped_attributes_count: int
    resource_dropped_attributes_count: int
    scope_dropped_attributes_count: int
    attributes: AttributeProjection
    resource_attributes: AttributeProjection
    body_redacted: bool
    severity_text_redacted: bool
    event_name_redacted: bool

    def as_dict(self) -> dict[str, Any]:
        redacted_families = set(self.attributes.redacted_families)
        if self.body_redacted:
            redacted_families.add("log_body")
        if self.severity_text_redacted:
            redacted_families.add("severity_text")
        if self.event_name_redacted:
            redacted_families.add("event_name")
        return {
            "profile": PROFILE_SCHEMA,
            "convention": self.convention,
            "scope_schema_url": self.scope_schema_url,
            "time_unix_nano": self.time_unix_nano,
            "observed_time_unix_nano": self.observed_time_unix_nano,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "severity_number": self.severity_number,
            "dropped_attributes_count": self.dropped_attributes_count,
            "resource_dropped_attributes_count": self.resource_dropped_attributes_count,
            "scope_dropped_attributes_count": self.scope_dropped_attributes_count,
            "attributes": self.attributes.as_dict(),
            "resource_attributes": self.resource_attributes.as_dict(),
            "redacted_attribute_count": (
                self.attributes.redacted_attribute_count
                + self.resource_attributes.redacted_attribute_count
                + int(self.body_redacted)
                + int(self.severity_text_redacted)
                + int(self.event_name_redacted)
            ),
            "redacted_families": sorted(redacted_families),
            "unmapped_attribute_count": (
                self.attributes.unmapped_attribute_count
                + self.resource_attributes.unmapped_attribute_count
            ),
        }


def profile_manifest() -> dict[str, Any]:
    """Return the public, value-free profile contract for review and adapter tests."""

    return {
        "profile": PROFILE_SCHEMA,
        "signals": ["traces", "logs"],
        "schema_url_location": "ScopeSpans.schema_url_or_ScopeLogs.schema_url",
        "upstream": {
            CONVENTION_OTEL_GENAI: {
                "version": OTEL_GENAI_VERSION,
                "revision": OTEL_GENAI_REVISION,
                "schema_url": OTEL_GENAI_SCHEMA_URL,
            },
            CONVENTION_OPENINFERENCE: {
                "version": OPENINFERENCE_VERSION,
                "revision": OPENINFERENCE_REVISION,
                "schema_url": OPENINFERENCE_SCHEMA_URL,
            },
        },
        "limits": {
            "attributes_per_set": MAX_ATTRIBUTES_PER_SET,
            "identifier_bytes": MAX_IDENTIFIER_BYTES,
            "list_items": MAX_LIST_ITEMS,
            "otlp_dropped_count": MAX_OTLP_DROPPED_COUNT,
            "otlp_timestamp_nanos": MAX_OTLP_TIMESTAMP_NANOS,
            "span_duration_nanos": MAX_SPAN_DURATION_NANOS,
        },
        "span_attributes": sorted(SPAN_ATTRIBUTE_RULES),
        "resource_attributes": sorted(RESOURCE_ATTRIBUTE_RULES),
        "content_families": sorted({family for _, family in CONTENT_ATTRIBUTE_PREFIXES}),
        "unknown_attribute_policy": "discard_and_count",
        "content_attribute_policy": "redact_before_persistence",
        "credential_attribute_policy": "reject_before_persistence",
    }


def project_span(
    *,
    convention: str,
    scope_schema_url: str,
    trace_id: str,
    span_id: str,
    parent_span_id: str | None,
    start_time_unix_nano: int,
    end_time_unix_nano: int,
    span_kind: str,
    status_code: str,
    attributes: Sequence[tuple[str, Any]],
    resource_attributes: Sequence[tuple[str, Any]],
    scope_name: str | None = None,
    scope_version: str | None = None,
    dropped_attributes_count: int = 0,
    dropped_events_count: int = 0,
    dropped_links_count: int = 0,
    resource_dropped_attributes_count: int = 0,
    scope_dropped_attributes_count: int = 0,
    span_name_present: bool = False,
    status_message_present: bool = False,
) -> OtlpGenAiSpanProjection:
    """Validate and project one decoded OTLP span without retaining content fields."""

    expected_schema = SUPPORTED_SCHEMA_URLS.get(convention)
    if expected_schema is None:
        raise OtlpGenAiProfileError("unsupported_convention", "convention")
    if scope_schema_url != expected_schema:
        raise OtlpGenAiProfileError("unsupported_schema", "scope_schema_url")

    normalized_trace_id = _hex_identifier(trace_id, _HEX_TRACE_ID, "trace_id")
    normalized_span_id = _hex_identifier(span_id, _HEX_SPAN_ID, "span_id")
    normalized_parent_span_id = (
        None
        if parent_span_id in (None, "")
        else _hex_identifier(parent_span_id, _HEX_SPAN_ID, "parent_span_id")
    )
    start = _integer(
        start_time_unix_nano,
        "start_time_unix_nano",
        minimum=1,
        maximum=MAX_OTLP_TIMESTAMP_NANOS,
    )
    end = _integer(
        end_time_unix_nano,
        "end_time_unix_nano",
        minimum=1,
        maximum=MAX_OTLP_TIMESTAMP_NANOS,
    )
    if end < start:
        raise OtlpGenAiProfileError("invalid_interval", "end_time_unix_nano")
    duration = end - start
    if duration > MAX_SPAN_DURATION_NANOS:
        raise OtlpGenAiProfileError("duration_exceeds_bound", "end_time_unix_nano")

    normalized_span_kind = _enum(span_kind, _SPAN_KINDS, "span_kind")
    normalized_status_code = _enum(status_code, _STATUS_CODES, "status_code")
    normalized_scope_name = _optional_text(
        scope_name, "scope_name", MAX_SCOPE_NAME_BYTES
    )
    normalized_scope_version = _optional_text(
        scope_version, "scope_version", MAX_SCOPE_VERSION_BYTES
    )

    return OtlpGenAiSpanProjection(
        convention=convention,
        scope_schema_url=scope_schema_url,
        trace_id=normalized_trace_id,
        span_id=normalized_span_id,
        parent_span_id=normalized_parent_span_id,
        start_time_unix_nano=start,
        end_time_unix_nano=end,
        duration_ms=duration / 1_000_000,
        span_kind=normalized_span_kind,
        status_code=normalized_status_code,
        scope_name=normalized_scope_name,
        scope_version=normalized_scope_version,
        dropped_attributes_count=_dropped_count(
            dropped_attributes_count, "dropped_attributes_count"
        ),
        dropped_events_count=_dropped_count(
            dropped_events_count, "dropped_events_count"
        ),
        dropped_links_count=_dropped_count(dropped_links_count, "dropped_links_count"),
        resource_dropped_attributes_count=_dropped_count(
            resource_dropped_attributes_count,
            "resource_dropped_attributes_count",
        ),
        scope_dropped_attributes_count=_dropped_count(
            scope_dropped_attributes_count,
            "scope_dropped_attributes_count",
        ),
        attributes=project_attributes(attributes, rules=SPAN_ATTRIBUTE_RULES, field="attributes"),
        resource_attributes=project_attributes(
            resource_attributes,
            rules=RESOURCE_ATTRIBUTE_RULES,
            field="resource_attributes",
        ),
        span_name_redacted=bool(span_name_present),
        status_message_redacted=bool(status_message_present),
    )


def project_log(
    *,
    convention: str,
    scope_schema_url: str,
    time_unix_nano: int,
    observed_time_unix_nano: int | None,
    severity_number: int,
    attributes: Sequence[tuple[str, Any]],
    resource_attributes: Sequence[tuple[str, Any]],
    trace_id: str | None = None,
    span_id: str | None = None,
    dropped_attributes_count: int = 0,
    resource_dropped_attributes_count: int = 0,
    scope_dropped_attributes_count: int = 0,
    body_present: bool = False,
    severity_text_present: bool = False,
    event_name_present: bool = False,
) -> OtlpGenAiLogProjection:
    """Validate and project one decoded OTLP log without retaining its body."""

    expected_schema = SUPPORTED_SCHEMA_URLS.get(convention)
    if expected_schema is None:
        raise OtlpGenAiProfileError("unsupported_convention", "convention")
    if scope_schema_url != expected_schema:
        raise OtlpGenAiProfileError("unsupported_schema", "scope_schema_url")

    timestamp = _integer(
        time_unix_nano,
        "time_unix_nano",
        minimum=1,
        maximum=MAX_OTLP_TIMESTAMP_NANOS,
    )
    observed_timestamp = (
        None
        if observed_time_unix_nano in (None, 0)
        else _integer(
            observed_time_unix_nano,
            "observed_time_unix_nano",
            minimum=1,
            maximum=MAX_OTLP_TIMESTAMP_NANOS,
        )
    )
    normalized_trace_id = (
        None if trace_id in (None, "") else _hex_identifier(trace_id, _HEX_TRACE_ID, "trace_id")
    )
    normalized_span_id = (
        None if span_id in (None, "") else _hex_identifier(span_id, _HEX_SPAN_ID, "span_id")
    )
    if normalized_span_id is not None and normalized_trace_id is None:
        raise OtlpGenAiProfileError("span_requires_trace", "span_id")

    return OtlpGenAiLogProjection(
        convention=convention,
        scope_schema_url=scope_schema_url,
        time_unix_nano=timestamp,
        observed_time_unix_nano=observed_timestamp,
        trace_id=normalized_trace_id,
        span_id=normalized_span_id,
        severity_number=_integer(
            severity_number,
            "severity_number",
            minimum=0,
            maximum=24,
        ),
        dropped_attributes_count=_dropped_count(
            dropped_attributes_count, "dropped_attributes_count"
        ),
        resource_dropped_attributes_count=_dropped_count(
            resource_dropped_attributes_count,
            "resource_dropped_attributes_count",
        ),
        scope_dropped_attributes_count=_dropped_count(
            scope_dropped_attributes_count,
            "scope_dropped_attributes_count",
        ),
        attributes=project_attributes(attributes, rules=SPAN_ATTRIBUTE_RULES, field="attributes"),
        resource_attributes=project_attributes(
            resource_attributes,
            rules=RESOURCE_ATTRIBUTE_RULES,
            field="resource_attributes",
        ),
        body_redacted=bool(body_present),
        severity_text_redacted=bool(severity_text_present),
        event_name_redacted=bool(event_name_present),
    )


def project_attributes(
    attributes: Sequence[tuple[str, Any]],
    *,
    rules: Mapping[str, _Rule],
    field: str,
) -> AttributeProjection:
    if isinstance(attributes, (str, bytes, bytearray)) or not isinstance(
        attributes, Sequence
    ):
        raise OtlpGenAiProfileError("invalid_type", field)
    if len(attributes) > MAX_ATTRIBUTES_PER_SET:
        raise OtlpGenAiProfileError("attribute_count_exceeds_bound", field)

    kept: dict[str, Any] = {}
    redacted_count = 0
    redacted_families: set[str] = set()
    unmapped_count = 0
    seen_keys: set[str] = set()
    for item in attributes:
        if not isinstance(item, tuple) or len(item) != 2:
            raise OtlpGenAiProfileError("invalid_attribute_item", field)
        key, value = item
        if not isinstance(key, str) or not _ATTRIBUTE_KEY.fullmatch(key):
            raise OtlpGenAiProfileError("invalid_attribute_key", field)
        if key in seen_keys:
            raise OtlpGenAiProfileError("duplicate_attribute_key", field)
        seen_keys.add(key)
        rule = rules.get(key)
        if rule is not None:
            kept[key] = _project_value(value, rule, key)
            continue
        if _CREDENTIAL_KEY.search(key):
            raise OtlpGenAiProfileError("credential_attribute_prohibited", field)
        family = _content_family(key)
        if family is not None:
            redacted_count += 1
            redacted_families.add(family)
            continue
        unmapped_count += 1

    return AttributeProjection(
        values=tuple(sorted(kept.items())),
        redacted_attribute_count=redacted_count,
        redacted_families=tuple(sorted(redacted_families)),
        unmapped_attribute_count=unmapped_count,
    )


def _content_family(key: str) -> str | None:
    for prefix, family in CONTENT_ATTRIBUTE_PREFIXES:
        if key == prefix or key.startswith(prefix):
            return family
    return None


def _project_value(value: Any, rule: _Rule, field: str) -> Any:
    if rule.value_type == "identifier":
        projected = _required_identifier(value, field, rule.max_bytes or MAX_IDENTIFIER_BYTES)
        if rule.allowed_values is not None and projected not in rule.allowed_values:
            raise OtlpGenAiProfileError("unsupported_value", field)
        return projected
    if rule.value_type == "integer":
        return _integer(
            value,
            field,
            minimum=int(rule.minimum) if rule.minimum is not None else None,
            maximum=int(rule.maximum) if rule.maximum is not None else None,
        )
    if rule.value_type == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise OtlpGenAiProfileError("invalid_type", field)
        projected = float(value)
        if not math.isfinite(projected):
            raise OtlpGenAiProfileError("non_finite_number", field)
        if rule.minimum is not None and projected < rule.minimum:
            raise OtlpGenAiProfileError("value_below_bound", field)
        if rule.maximum is not None and projected > rule.maximum:
            raise OtlpGenAiProfileError("value_above_bound", field)
        return projected
    if rule.value_type == "boolean":
        if not isinstance(value, bool):
            raise OtlpGenAiProfileError("invalid_type", field)
        return value
    if rule.value_type == "identifier_list":
        if not isinstance(value, (list, tuple)) or isinstance(value, (str, bytes)):
            raise OtlpGenAiProfileError("invalid_type", field)
        if len(value) > MAX_LIST_ITEMS:
            raise OtlpGenAiProfileError("list_count_exceeds_bound", field)
        return tuple(
            _required_identifier(item, field, rule.max_bytes or MAX_IDENTIFIER_BYTES)
            for item in value
        )
    raise RuntimeError("OTLP profile rule type is unsupported")


def _enum(value: Any, allowed: frozenset[str], field: str) -> str:
    projected = _required_text(value, field, 64).upper()
    if projected not in allowed:
        raise OtlpGenAiProfileError("unsupported_value", field)
    return projected


def _hex_identifier(value: Any, pattern: re.Pattern[str], field: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise OtlpGenAiProfileError("invalid_identifier", field)
    if not value.strip("0"):
        raise OtlpGenAiProfileError("invalid_identifier", field)
    return value.lower()


def _integer(
    value: Any,
    field: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise OtlpGenAiProfileError("invalid_type", field)
    if minimum is not None and value < minimum:
        raise OtlpGenAiProfileError("value_below_bound", field)
    if maximum is not None and value > maximum:
        raise OtlpGenAiProfileError("value_above_bound", field)
    return value


def _required_text(value: Any, field: str, max_bytes: int) -> str:
    if not isinstance(value, str) or not value or _CONTROL_CHARACTER.search(value):
        raise OtlpGenAiProfileError("invalid_text", field)
    if len(value.encode("utf-8")) > max_bytes:
        raise OtlpGenAiProfileError("text_exceeds_bound", field)
    return value


def _required_identifier(value: Any, field: str, max_bytes: int) -> str:
    projected = _required_text(value, field, max_bytes)
    if _IDENTIFIER_VALUE.fullmatch(projected) is None:
        raise OtlpGenAiProfileError("invalid_identifier_value", field)
    if any(pattern.fullmatch(projected) for pattern in _CREDENTIAL_VALUE_PATTERNS):
        raise OtlpGenAiProfileError("credential_value_prohibited", field)
    return projected


def _optional_text(value: Any, field: str, max_bytes: int) -> str | None:
    if value in (None, ""):
        return None
    return _required_identifier(value, field, max_bytes)


def _dropped_count(value: Any, field: str) -> int:
    return _integer(value, field, minimum=0, maximum=MAX_OTLP_DROPPED_COUNT)
