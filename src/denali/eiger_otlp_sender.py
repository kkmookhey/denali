"""Reference metadata-recipe sender for Denali's OTLP GenAI intake.

The local spool contains only a closed, validated metadata recipe. Protobuf is
constructed in memory for each delivery attempt and is never written to disk.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import re
import secrets
import stat
import sys
from collections.abc import Callable, Iterator, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import (
    ExportLogsServiceRequest,
)
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
)
from opentelemetry.proto.common.v1.common_pb2 import AnyValue, KeyValue
from opentelemetry.proto.trace.v1.trace_pb2 import Span, Status

from denali.otlp_genai_decoder import (
    MAX_OTLP_RECORDS,
    MAX_OTLP_REQUEST_BYTES,
    OtlpGenAiDecodeError,
    decode_and_project_otlp_protobuf,
)
from denali.otlp_genai_profile import (
    MAX_ATTRIBUTES_PER_SET,
    OPENINFERENCE_SCHEMA_URL,
    OTEL_GENAI_SCHEMA_URL,
    RESOURCE_ATTRIBUTE_RULES,
    SPAN_ATTRIBUTE_RULES,
)
from denali.runtime_evidence_protocol import (
    RUNTIME_EVIDENCE_LOSS_REASONS,
    CanonicalBinding,
    SensorAuthorization,
    b64url_encode,
    canonical_sensor_request,
)
from denali.runtime_evidence_sender import (
    SenderIdentity,
    SenderStateError,
    SenderStateStore,
    SenderTransportError,
    canonical_json,
    enroll_sender,
)

OtlpSignal = Literal["traces", "logs"]

STATE_VERSION = 1
RECIPE_VERSION = 1
OTLP_SCHEMA_VERSION = "1"
OTLP_CONTENT_TYPE = "application/x-protobuf"
DEFAULT_MAX_RECIPES = 256
DEFAULT_MAX_RECIPE_BYTES = 64 * 1024 * 1024
MAX_RECIPE_FILE_BYTES = 4 * 1024 * 1024
MAX_LOSS_RANGES = 1_024
MAX_FLUSH_ITEMS = 10_000
MAX_RESPONSE_BYTES = 256 * 1024
MAX_STATE_BYTES = 4 * 1024 * 1024
MAX_LOSS_COUNT = 1_000_000
MAX_SEQUENCE = 9_223_372_036_854_775_806
MAX_RETRY_ATTEMPTS = 1_000_000

_ENDPOINTS = {
    "traces": "/v1/runtime-evidence/otlp/v1/traces",
    "logs": "/v1/runtime-evidence/otlp/v1/logs",
}
_SCHEMA_URLS = frozenset({OTEL_GENAI_SCHEMA_URL, OPENINFERENCE_SCHEMA_URL})
_SPAN_KINDS = {
    "UNSPECIFIED": Span.SPAN_KIND_UNSPECIFIED,
    "INTERNAL": Span.SPAN_KIND_INTERNAL,
    "SERVER": Span.SPAN_KIND_SERVER,
    "CLIENT": Span.SPAN_KIND_CLIENT,
    "PRODUCER": Span.SPAN_KIND_PRODUCER,
    "CONSUMER": Span.SPAN_KIND_CONSUMER,
}
_STATUS_CODES = {
    "UNSET": Status.STATUS_CODE_UNSET,
    "OK": Status.STATUS_CODE_OK,
    "ERROR": Status.STATUS_CODE_ERROR,
}
_RETRYABLE_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504})
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SAFE_ERROR = re.compile(r"^[a-z][a-z0-9_]{0,127}$")

_TOP_LEVEL_FIELDS = {
    "version",
    "signal",
    "schema_url",
    "resource_attributes",
    "resource_dropped_attributes_count",
    "scope",
    "records",
}
_SCOPE_FIELDS = {"name", "version", "dropped_attributes_count"}
_TRACE_FIELDS = {
    "trace_id",
    "span_id",
    "parent_span_id",
    "start_time_unix_nano",
    "end_time_unix_nano",
    "span_kind",
    "status_code",
    "attributes",
    "dropped_attributes_count",
    "dropped_events_count",
    "dropped_links_count",
}
_LOG_FIELDS = {
    "trace_id",
    "span_id",
    "time_unix_nano",
    "observed_time_unix_nano",
    "severity_number",
    "attributes",
    "dropped_attributes_count",
}


class EigerOtlpSenderError(SenderStateError):
    """A bounded sender failure that never reflects recipe content."""


@dataclass(frozen=True, slots=True)
class EigerEnqueueResult:
    state: str
    sequence_start: int
    sequence_end: int
    signal: OtlpSignal | None = None
    payload_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class EigerFlushResult:
    sent_requests: int
    sent_losses: int
    remaining_requests: int
    remaining_losses: int
    blocked: bool
    retry_at: datetime | None
    error_code: str | None


@dataclass(frozen=True, slots=True)
class PreparedRecipe:
    value: dict[str, Any]
    raw: bytes
    signal: OtlpSignal
    payload: bytes
    payload_sha256: str


def load_recipe(path: Path) -> dict[str, Any]:
    """Read one bounded JSON recipe without retaining its original bytes."""

    try:
        raw = _read_bounded_input_file(path, maximum_bytes=MAX_RECIPE_FILE_BYTES)
        value = json.loads(raw, parse_constant=_reject_json_constant)
    except EigerOtlpSenderError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise EigerOtlpSenderError("Eiger OTLP recipe is invalid") from error
    if not isinstance(value, dict):
        raise EigerOtlpSenderError("Eiger OTLP recipe is invalid")
    return value


def prepare_recipe(value: Mapping[str, Any]) -> PreparedRecipe:
    """Close, validate, and deterministically encode one safe metadata recipe."""

    normalized = _normalize_recipe(value)
    raw = canonical_json(normalized)
    if len(raw) > MAX_RECIPE_FILE_BYTES:
        raise EigerOtlpSenderError("Eiger OTLP recipe exceeds its byte bound")
    payload = _encode_recipe(normalized)
    if len(payload) > MAX_OTLP_REQUEST_BYTES:
        raise EigerOtlpSenderError("Eiger OTLP request exceeds its byte bound")
    try:
        projection = decode_and_project_otlp_protobuf(
            payload, signal=normalized["signal"]
        )
    except OtlpGenAiDecodeError as error:
        raise EigerOtlpSenderError("Eiger OTLP recipe violates the metadata profile") from error
    summary = projection.summary
    if (
        summary.record_count != len(normalized["records"])
        or summary.redacted_attribute_count != 0
        or summary.unmapped_attribute_count != 0
    ):
        raise EigerOtlpSenderError("Eiger OTLP recipe is not metadata-only")
    return PreparedRecipe(
        value=normalized,
        raw=raw,
        signal=normalized["signal"],
        payload=payload,
        payload_sha256=hashlib.sha256(payload).hexdigest(),
    )


class EigerOtlpSensorClient:
    """Strict signed transport for OTLP Protobuf and explicit loss receipts."""

    def __init__(
        self,
        identity: SenderIdentity,
        private_key: Ed25519PrivateKey,
        *,
        client: httpx.Client | None = None,
        now: Callable[[], datetime] | None = None,
        nonce_factory: Callable[[], bytes] | None = None,
    ) -> None:
        if identity.source_contract != "otlp_genai":
            raise EigerOtlpSenderError("Eiger OTLP sender source contract differs")
        self.identity = identity
        self.private_key = private_key
        self._now = now or (lambda: datetime.now(UTC))
        self._nonce_factory = nonce_factory or (lambda: secrets.token_bytes(32))
        self._client = client or httpx.Client(
            follow_redirects=False, timeout=httpx.Timeout(15.0)
        )
        self._owns_client = client is None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def send_payload(
        self, *, signal: OtlpSignal, sequence: int, payload: bytes
    ) -> None:
        path = _ENDPOINTS[signal]
        response = self._signed_post(
            path=path,
            body=payload,
            content_type=OTLP_CONTENT_TYPE,
            binding=CanonicalBinding(
                source_contract="otlp_genai",
                schema_version=OTLP_SCHEMA_VERSION,
                sequence_start=str(sequence),
                sequence_end=str(sequence),
                content_type=OTLP_CONTENT_TYPE,
            ),
            extra_headers={
                "Content-Encoding": "identity",
                "X-Denali-Schema-Version": OTLP_SCHEMA_VERSION,
                "X-Denali-Sequence-Start": str(sequence),
                "X-Denali-Sequence-End": str(sequence),
            },
        )
        if response.status_code != 200:
            raise _transport_failure(response, prefix="otlp")
        if (
            response.content
            or response.headers.get("content-type", "").split(";", 1)[0]
            != OTLP_CONTENT_TYPE
            or response.headers.get("x-denali-replayed") not in {"true", "false"}
            or not _canonical_uuid(response.headers.get("x-denali-receipt-id"))
            or not _canonical_uuid(response.headers.get("x-denali-job-id"))
        ):
            raise SenderTransportError(
                "runtime_evidence_response_invalid", retryable=False
            )

    def send_loss(self, item: Mapping[str, Any]) -> None:
        body = canonical_json(
            {
                "source_contract": "otlp_genai",
                "schema_version": OTLP_SCHEMA_VERSION,
                "sequence_start": item["sequence_start"],
                "sequence_end": item["sequence_end"],
                "loss_reason": item["loss_reason"],
            }
        )
        response = self._signed_post(
            path="/v1/runtime-evidence/losses",
            body=body,
            content_type="application/json",
            binding=CanonicalBinding(
                source_contract="otlp_genai",
                schema_version=OTLP_SCHEMA_VERSION,
                sequence_start=str(item["sequence_start"]),
                sequence_end=str(item["sequence_end"]),
            ),
            extra_headers={},
        )
        if response.status_code not in {200, 201}:
            raise _transport_failure(response, prefix="loss")
        try:
            value = response.json()
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise SenderTransportError(
                "runtime_evidence_response_invalid", retryable=False
            ) from error
        if (
            not isinstance(value, dict)
            or value.get("state") != "recorded"
            or not _canonical_uuid(value.get("receipt_id"))
        ):
            raise SenderTransportError("runtime_evidence_response_invalid", retryable=False)

    def _signed_post(
        self,
        *,
        path: str,
        body: bytes,
        content_type: str,
        binding: CanonicalBinding,
        extra_headers: Mapping[str, str],
    ) -> httpx.Response:
        signed_at = self._now().astimezone(UTC).replace(microsecond=0)
        expires_at = signed_at + timedelta(minutes=5)
        nonce_bytes = self._nonce_factory()
        if not isinstance(nonce_bytes, bytes) or len(nonce_bytes) != 32:
            raise EigerOtlpSenderError("Eiger OTLP nonce source is invalid")
        nonce = b64url_encode(nonce_bytes)
        authorization = SensorAuthorization(
            sensor_id=self.identity.sensor_id,
            key_id=self.identity.key_id,
            signed_at=signed_at,
            expires_at=expires_at,
            nonce=nonce,
            signature=b"",
        )
        body_sha256 = hashlib.sha256(body).hexdigest()
        message = canonical_sensor_request(
            method="POST",
            path=path,
            authorization=authorization,
            environment=self.identity.environment,
            body_sha256=body_sha256,
            binding=binding,
        )
        signature = b64url_encode(self.private_key.sign(message))
        token = (
            "Denali-Sensor-V1 "
            f"{self.identity.sensor_id}.{self.identity.key_id}."
            f"{int(signed_at.timestamp())}.{int(expires_at.timestamp())}."
            f"{nonce}.{signature}"
        )
        headers = {
            "Authorization": token,
            "Cache-Control": "no-store",
            "Content-Type": content_type,
            "X-Denali-Content-SHA256": body_sha256,
            **extra_headers,
        }
        try:
            response = self._client.post(
                self.identity.api_origin + "/api" + path,
                headers=headers,
                content=body,
            )
        except httpx.HTTPError as error:
            raise SenderTransportError(
                "runtime_evidence_control_unavailable", retryable=True
            ) from error
        if len(response.content) > MAX_RESPONSE_BYTES:
            raise SenderTransportError("runtime_evidence_response_invalid", retryable=False)
        return response


class EigerOtlpSpool:
    """Private, bounded, sequence-preserving metadata recipe spool."""

    def __init__(
        self,
        store: SenderStateStore,
        *,
        max_recipes: int = DEFAULT_MAX_RECIPES,
        max_recipe_bytes: int = DEFAULT_MAX_RECIPE_BYTES,
    ) -> None:
        if not 1 <= max_recipes <= 100_000:
            raise EigerOtlpSenderError("Eiger OTLP recipe count bound is invalid")
        if not 1 <= max_recipe_bytes <= 1024 * 1024 * 1024:
            raise EigerOtlpSenderError("Eiger OTLP recipe byte bound is invalid")
        self.store = store
        self.max_recipes = max_recipes
        self.max_recipe_bytes = max_recipe_bytes
        self.state_path = store.root / "otlp-checkpoint.json"
        self.recipes_path = store.root / "otlp-recipes"

    def enqueue(self, value: Mapping[str, Any]) -> EigerEnqueueResult:
        prepared = prepare_recipe(value)
        with self._locked_state() as (identity, state):
            sequence = state["next_sequence"]
            if sequence > MAX_SEQUENCE:
                raise EigerOtlpSenderError("Eiger OTLP sequence is exhausted")
            state["next_sequence"] += 1
            current_bytes = sum(item["recipe_bytes"] for item in state["queue"])
            if (
                len(state["queue"]) >= self.max_recipes
                or current_bytes + len(prepared.raw) > self.max_recipe_bytes
            ):
                _append_loss(state, sequence, sequence, "buffer_overflow")
                self._save_state(state, identity)
                return EigerEnqueueResult("loss_recorded", sequence, sequence)

            recipe_digest = hashlib.sha256(prepared.raw).hexdigest()
            recipe_name = f"{sequence:020d}-{recipe_digest}.json"
            recipe_path = self.recipes_path / recipe_name
            if recipe_path.exists():
                raise EigerOtlpSenderError("Eiger OTLP recipe name already exists")
            _atomic_write(recipe_path, prepared.raw)
            state["queue"].append(
                {
                    "sequence_start": sequence,
                    "sequence_end": sequence,
                    "signal": prepared.signal,
                    "recipe_name": recipe_name,
                    "recipe_sha256": recipe_digest,
                    "recipe_bytes": len(prepared.raw),
                    "payload_sha256": prepared.payload_sha256,
                    "attempts": 0,
                    "next_attempt_at": None,
                    "last_error": None,
                    "blocked": False,
                }
            )
            self._save_state(state, identity)
            return EigerEnqueueResult(
                "queued",
                sequence,
                sequence,
                prepared.signal,
                prepared.payload_sha256,
            )

    def record_loss(self, *, count: int, reason: str) -> EigerEnqueueResult:
        if type(count) is not int or not 1 <= count <= MAX_LOSS_COUNT:
            raise EigerOtlpSenderError("Eiger OTLP loss count is invalid")
        if reason not in RUNTIME_EVIDENCE_LOSS_REASONS:
            raise EigerOtlpSenderError("Eiger OTLP loss reason is invalid")
        with self._locked_state() as (identity, state):
            start = state["next_sequence"]
            end = start + count - 1
            if end > MAX_SEQUENCE:
                raise EigerOtlpSenderError("Eiger OTLP sequence is exhausted")
            state["next_sequence"] = end + 1
            _append_loss(state, start, end, reason)
            self._save_state(state, identity)
            return EigerEnqueueResult("loss_recorded", start, end)

    def flush(
        self,
        *,
        max_items: int = 128,
        client: httpx.Client | None = None,
        now: datetime | None = None,
        nonce_factory: Callable[[], bytes] | None = None,
    ) -> EigerFlushResult:
        if not 1 <= max_items <= MAX_FLUSH_ITEMS:
            raise EigerOtlpSenderError("Eiger OTLP flush item bound is invalid")
        current_time = (now or datetime.now(UTC)).astimezone(UTC)
        sent_requests = 0
        sent_losses = 0
        retry_at: datetime | None = None
        error_code: str | None = None
        blocked = False
        with self._locked_state() as (identity, state):
            private_key = self.store.load_identity()[1]
            sender = EigerOtlpSensorClient(
                identity,
                private_key,
                client=client,
                now=lambda: current_time,
                nonce_factory=nonce_factory,
            )
            try:
                for _index in range(max_items):
                    event = _next_event(state)
                    if event is None:
                        break
                    kind, item = event
                    if item["blocked"]:
                        blocked = True
                        error_code = item["last_error"]
                        break
                    due_at = _optional_time(item["next_attempt_at"])
                    if due_at is not None and due_at > current_time:
                        retry_at = due_at
                        break
                    if kind == "request":
                        try:
                            prepared = self._load_queued_recipe(item)
                        except EigerOtlpSenderError:
                            self._replace_with_loss(
                                state, item, reason="local_storage_unavailable"
                            )
                            self._save_state(state, identity)
                            continue
                    try:
                        if kind == "request":
                            sender.send_payload(
                                signal=prepared.signal,
                                sequence=item["sequence_start"],
                                payload=prepared.payload,
                            )
                            state["queue"].remove(item)
                            state["highest_acknowledged_sequence"] = item["sequence_end"]
                            self._save_state(state, identity)
                            (self.recipes_path / item["recipe_name"]).unlink()
                            _fsync_directory(self.recipes_path)
                            sent_requests += 1
                        else:
                            sender.send_loss(item)
                            state["losses"].remove(item)
                            state["highest_acknowledged_sequence"] = item["sequence_end"]
                            self._save_state(state, identity)
                            sent_losses += 1
                    except SenderTransportError as error:
                        item["attempts"] += 1
                        item["last_error"] = error.code
                        item["blocked"] = (
                            not error.retryable
                            or item["attempts"] >= MAX_RETRY_ATTEMPTS
                        )
                        if not item["blocked"]:
                            retry_at = current_time + _retry_delay(
                                item["attempts"], item["sequence_start"]
                            )
                            item["next_attempt_at"] = _format_time(retry_at)
                        else:
                            item["next_attempt_at"] = None
                            blocked = True
                        error_code = error.code
                        self._save_state(state, identity)
                        break
            finally:
                sender.close()
            return EigerFlushResult(
                sent_requests=sent_requests,
                sent_losses=sent_losses,
                remaining_requests=len(state["queue"]),
                remaining_losses=len(state["losses"]),
                blocked=blocked,
                retry_at=retry_at,
                error_code=error_code,
            )

    def status(self) -> dict[str, Any]:
        with self._locked_state() as (identity, state):
            return {
                "sensor_id": identity.sensor_id,
                "environment": identity.environment,
                "source_contract": identity.source_contract,
                "sensor_epoch": identity.sensor_epoch,
                "next_sequence": state["next_sequence"],
                "highest_acknowledged_sequence": state[
                    "highest_acknowledged_sequence"
                ],
                "queued_requests": len(state["queue"]),
                "queued_recipe_bytes": sum(
                    item["recipe_bytes"] for item in state["queue"]
                ),
                "pending_loss_ranges": len(state["losses"]),
                "blocked_items": sum(
                    bool(item["blocked"])
                    for item in (*state["queue"], *state["losses"])
                ),
            }

    @contextlib.contextmanager
    def _locked_state(self) -> Iterator[tuple[SenderIdentity, dict[str, Any]]]:
        with self.store.locked():
            identity, _private_key = self.store.load_identity()
            if identity.source_contract != "otlp_genai":
                raise EigerOtlpSenderError("Eiger OTLP sender source contract differs")
            self.recipes_path.mkdir(mode=0o700, exist_ok=True)
            _require_private_path(self.recipes_path, directory=True)
            state = self._load_state(identity)
            self._remove_orphans(state)
            yield identity, state

    def _load_state(self, identity: SenderIdentity) -> dict[str, Any]:
        if not self.state_path.exists():
            if any(self.recipes_path.iterdir()):
                raise EigerOtlpSenderError("Eiger OTLP checkpoint is unavailable")
            state = _new_state(identity)
            self._save_state(state, identity)
            return state
        try:
            raw = _read_private_file(self.state_path, maximum_bytes=MAX_STATE_BYTES)
            state = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            raise EigerOtlpSenderError("Eiger OTLP checkpoint is invalid") from error
        _validate_state(state, identity)
        return state

    def _save_state(self, state: dict[str, Any], identity: SenderIdentity) -> None:
        _validate_state(state, identity)
        raw = canonical_json(state)
        if len(raw) > MAX_STATE_BYTES:
            raise EigerOtlpSenderError("Eiger OTLP checkpoint exceeds its byte bound")
        _atomic_write(self.state_path, raw)

    def _load_queued_recipe(self, item: Mapping[str, Any]) -> PreparedRecipe:
        path = self.recipes_path / str(item["recipe_name"])
        raw = _read_private_file(path, maximum_bytes=MAX_RECIPE_FILE_BYTES)
        if (
            len(raw) != item["recipe_bytes"]
            or hashlib.sha256(raw).hexdigest() != item["recipe_sha256"]
        ):
            raise EigerOtlpSenderError("Eiger OTLP queued recipe integrity differs")
        try:
            value = json.loads(raw, parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise EigerOtlpSenderError("Eiger OTLP queued recipe is invalid") from error
        prepared = prepare_recipe(value)
        if (
            prepared.raw != raw
            or prepared.signal != item["signal"]
            or prepared.payload_sha256 != item["payload_sha256"]
        ):
            raise EigerOtlpSenderError("Eiger OTLP queued recipe integrity differs")
        return prepared

    def _replace_with_loss(
        self, state: dict[str, Any], item: dict[str, Any], *, reason: str
    ) -> None:
        (self.recipes_path / item["recipe_name"]).unlink(missing_ok=True)
        _fsync_directory(self.recipes_path)
        state["queue"].remove(item)
        _append_loss(
            state, item["sequence_start"], item["sequence_end"], reason
        )

    def _remove_orphans(self, state: Mapping[str, Any]) -> None:
        referenced = {item["recipe_name"] for item in state["queue"]}
        for path in self.recipes_path.iterdir():
            if path.name in referenced:
                continue
            _require_private_path(path, directory=False)
            path.unlink()
        _fsync_directory(self.recipes_path)


def _normalize_recipe(value: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != _TOP_LEVEL_FIELDS:
        raise EigerOtlpSenderError("Eiger OTLP recipe fields are invalid")
    if type(value.get("version")) is not int or value["version"] != RECIPE_VERSION:
        raise EigerOtlpSenderError("Eiger OTLP recipe version is unsupported")
    signal = value.get("signal")
    schema_url = value.get("schema_url")
    records = value.get("records")
    if signal not in {"traces", "logs"} or schema_url not in _SCHEMA_URLS:
        raise EigerOtlpSenderError("Eiger OTLP recipe profile is unsupported")
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_OTLP_RECORDS:
        raise EigerOtlpSenderError("Eiger OTLP recipe record count is invalid")
    resource_attributes = _normalize_attributes(
        value.get("resource_attributes"), resource=True
    )
    resource_dropped = _bounded_uint32(
        value.get("resource_dropped_attributes_count"), "resource loss"
    )
    scope = value.get("scope")
    if not isinstance(scope, Mapping) or set(scope) != _SCOPE_FIELDS:
        raise EigerOtlpSenderError("Eiger OTLP recipe scope is invalid")
    scope_name = _optional_text(scope.get("name"), maximum_bytes=256)
    scope_version = _optional_text(scope.get("version"), maximum_bytes=128)
    scope_dropped = _bounded_uint32(scope.get("dropped_attributes_count"), "scope loss")
    normalized_records = [
        _normalize_trace_record(item)
        if signal == "traces"
        else _normalize_log_record(item)
        for item in records
    ]
    return {
        "version": RECIPE_VERSION,
        "signal": signal,
        "schema_url": schema_url,
        "resource_attributes": resource_attributes,
        "resource_dropped_attributes_count": resource_dropped,
        "scope": {
            "name": scope_name,
            "version": scope_version,
            "dropped_attributes_count": scope_dropped,
        },
        "records": normalized_records,
    }


def _normalize_trace_record(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != _TRACE_FIELDS:
        raise EigerOtlpSenderError("Eiger OTLP trace recipe fields are invalid")
    kind = value.get("span_kind")
    status = value.get("status_code")
    if kind not in _SPAN_KINDS or status not in _STATUS_CODES:
        raise EigerOtlpSenderError("Eiger OTLP trace enum is invalid")
    return {
        "trace_id": _hex_id(value.get("trace_id"), bytes_count=16),
        "span_id": _hex_id(value.get("span_id"), bytes_count=8),
        "parent_span_id": _optional_hex_id(value.get("parent_span_id"), bytes_count=8),
        "start_time_unix_nano": _positive_uint64(value.get("start_time_unix_nano")),
        "end_time_unix_nano": _positive_uint64(value.get("end_time_unix_nano")),
        "span_kind": kind,
        "status_code": status,
        "attributes": _normalize_attributes(value.get("attributes"), resource=False),
        "dropped_attributes_count": _bounded_uint32(
            value.get("dropped_attributes_count"), "trace loss"
        ),
        "dropped_events_count": _bounded_uint32(
            value.get("dropped_events_count"), "event loss"
        ),
        "dropped_links_count": _bounded_uint32(
            value.get("dropped_links_count"), "link loss"
        ),
    }


def _normalize_log_record(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != _LOG_FIELDS:
        raise EigerOtlpSenderError("Eiger OTLP log recipe fields are invalid")
    severity = value.get("severity_number")
    if type(severity) is not int or not 0 <= severity <= 24:
        raise EigerOtlpSenderError("Eiger OTLP log severity is invalid")
    observed = value.get("observed_time_unix_nano")
    return {
        "trace_id": _optional_hex_id(value.get("trace_id"), bytes_count=16),
        "span_id": _optional_hex_id(value.get("span_id"), bytes_count=8),
        "time_unix_nano": _positive_uint64(value.get("time_unix_nano")),
        "observed_time_unix_nano": (
            None if observed is None else _positive_uint64(observed)
        ),
        "severity_number": severity,
        "attributes": _normalize_attributes(value.get("attributes"), resource=False),
        "dropped_attributes_count": _bounded_uint32(
            value.get("dropped_attributes_count"), "log loss"
        ),
    }


def _normalize_attributes(value: Any, *, resource: bool) -> dict[str, Any]:
    rules = RESOURCE_ATTRIBUTE_RULES if resource else SPAN_ATTRIBUTE_RULES
    if (
        not isinstance(value, Mapping)
        or len(value) > MAX_ATTRIBUTES_PER_SET
        or any(not isinstance(key, str) or key not in rules for key in value)
    ):
        raise EigerOtlpSenderError("Eiger OTLP recipe attributes are invalid")
    output: dict[str, Any] = {}
    for key, item in value.items():
        if isinstance(item, bool):
            normalized: Any = item
        elif type(item) is int:
            if not -(2**63) <= item <= 2**63 - 1:
                raise EigerOtlpSenderError("Eiger OTLP recipe attribute value is invalid")
            normalized = item
        elif type(item) is float:
            if not math.isfinite(item):
                raise EigerOtlpSenderError("Eiger OTLP recipe attribute value is invalid")
            normalized = item
        elif isinstance(item, str):
            normalized = item
        elif isinstance(item, list) and len(item) <= 32 and all(
            isinstance(member, str) for member in item
        ):
            normalized = list(item)
        else:
            raise EigerOtlpSenderError("Eiger OTLP recipe attribute value is invalid")
        output[key] = normalized
    return dict(sorted(output.items()))


def _encode_recipe(value: Mapping[str, Any]) -> bytes:
    signal = value["signal"]
    if signal == "traces":
        request: Any = ExportTraceServiceRequest()
        resource_group = request.resource_spans.add()
        scope_group = resource_group.scope_spans.add(schema_url=value["schema_url"])
        records = scope_group.spans
    else:
        request = ExportLogsServiceRequest()
        resource_group = request.resource_logs.add()
        scope_group = resource_group.scope_logs.add(schema_url=value["schema_url"])
        records = scope_group.log_records
    resource_group.resource.dropped_attributes_count = value[
        "resource_dropped_attributes_count"
    ]
    _append_attributes(resource_group.resource.attributes, value["resource_attributes"])
    scope_group.scope.name = value["scope"]["name"] or ""
    scope_group.scope.version = value["scope"]["version"] or ""
    scope_group.scope.dropped_attributes_count = value["scope"][
        "dropped_attributes_count"
    ]
    for item in value["records"]:
        record = records.add()
        if signal == "traces":
            record.trace_id = bytes.fromhex(item["trace_id"])
            record.span_id = bytes.fromhex(item["span_id"])
            if item["parent_span_id"] is not None:
                record.parent_span_id = bytes.fromhex(item["parent_span_id"])
            record.start_time_unix_nano = item["start_time_unix_nano"]
            record.end_time_unix_nano = item["end_time_unix_nano"]
            record.kind = _SPAN_KINDS[item["span_kind"]]
            record.status.code = _STATUS_CODES[item["status_code"]]
            record.dropped_events_count = item["dropped_events_count"]
            record.dropped_links_count = item["dropped_links_count"]
        else:
            if item["trace_id"] is not None:
                record.trace_id = bytes.fromhex(item["trace_id"])
            if item["span_id"] is not None:
                record.span_id = bytes.fromhex(item["span_id"])
            record.time_unix_nano = item["time_unix_nano"]
            record.observed_time_unix_nano = item["observed_time_unix_nano"] or 0
            record.severity_number = item["severity_number"]
        record.dropped_attributes_count = item["dropped_attributes_count"]
        _append_attributes(record.attributes, item["attributes"])
    try:
        return request.SerializeToString(deterministic=True)
    except (TypeError, ValueError, OverflowError) as error:
        raise EigerOtlpSenderError("Eiger OTLP recipe cannot be encoded") from error


def _append_attributes(target: Any, attributes: Mapping[str, Any]) -> None:
    for key, item in attributes.items():
        pair: KeyValue = target.add(key=key)
        value: AnyValue = pair.value
        if isinstance(item, bool):
            value.bool_value = item
        elif type(item) is int:
            value.int_value = item
        elif type(item) is float:
            value.double_value = item
        elif isinstance(item, str):
            value.string_value = item
        else:
            for member in item:
                value.array_value.values.add(string_value=member)


def _new_state(identity: SenderIdentity) -> dict[str, Any]:
    return {
        "version": STATE_VERSION,
        "source_contract": "otlp_genai",
        "sensor_epoch": identity.sensor_epoch,
        "next_sequence": 1,
        "highest_acknowledged_sequence": 0,
        "queue": [],
        "losses": [],
    }


def _validate_state(value: Any, identity: SenderIdentity) -> None:
    fields = {
        "version",
        "source_contract",
        "sensor_epoch",
        "next_sequence",
        "highest_acknowledged_sequence",
        "queue",
        "losses",
    }
    if (
        not isinstance(value, dict)
        or set(value) != fields
        or value.get("version") != STATE_VERSION
        or value.get("source_contract") != "otlp_genai"
        or value.get("sensor_epoch") != identity.sensor_epoch
        or type(value.get("next_sequence")) is not int
        or not 1 <= value["next_sequence"] <= MAX_SEQUENCE + 1
        or type(value.get("highest_acknowledged_sequence")) is not int
        or not 0 <= value["highest_acknowledged_sequence"] <= MAX_SEQUENCE
        or value["highest_acknowledged_sequence"] >= value["next_sequence"]
        or not isinstance(value.get("queue"), list)
        or not isinstance(value.get("losses"), list)
        or len(value["losses"]) > MAX_LOSS_RANGES
    ):
        raise EigerOtlpSenderError("Eiger OTLP checkpoint is invalid")
    intervals: list[tuple[int, int]] = []
    for item in value["queue"]:
        _validate_queue_item(item, value["next_sequence"])
        intervals.append((item["sequence_start"], item["sequence_end"]))
    for item in value["losses"]:
        _validate_loss_item(item, value["next_sequence"])
        intervals.append((item["sequence_start"], item["sequence_end"]))
    intervals.sort()
    expected = value["highest_acknowledged_sequence"] + 1
    for start, end in intervals:
        if start != expected:
            raise EigerOtlpSenderError("Eiger OTLP checkpoint sequence is invalid")
        expected = end + 1
    if expected != value["next_sequence"]:
        raise EigerOtlpSenderError("Eiger OTLP checkpoint sequence is invalid")


def _validate_queue_item(value: Any, next_sequence: int) -> None:
    fields = {
        "sequence_start",
        "sequence_end",
        "signal",
        "recipe_name",
        "recipe_sha256",
        "recipe_bytes",
        "payload_sha256",
        "attempts",
        "next_attempt_at",
        "last_error",
        "blocked",
    }
    if not isinstance(value, dict) or set(value) != fields:
        raise EigerOtlpSenderError("Eiger OTLP checkpoint request is invalid")
    start = value.get("sequence_start")
    digest = value.get("recipe_sha256")
    if (
        type(start) is not int
        or value.get("sequence_end") != start
        or not 1 <= start < next_sequence
        or value.get("signal") not in _ENDPOINTS
        or not isinstance(digest, str)
        or _SHA256.fullmatch(digest) is None
        or value.get("recipe_name") != f"{start:020d}-{digest}.json"
        or type(value.get("recipe_bytes")) is not int
        or not 1 <= value["recipe_bytes"] <= MAX_RECIPE_FILE_BYTES
        or not isinstance(value.get("payload_sha256"), str)
        or _SHA256.fullmatch(value["payload_sha256"]) is None
    ):
        raise EigerOtlpSenderError("Eiger OTLP checkpoint request is invalid")
    _validate_retry(value)


def _validate_loss_item(value: Any, next_sequence: int) -> None:
    fields = {
        "sequence_start",
        "sequence_end",
        "loss_reason",
        "attempts",
        "next_attempt_at",
        "last_error",
        "blocked",
    }
    if not isinstance(value, dict) or set(value) != fields:
        raise EigerOtlpSenderError("Eiger OTLP checkpoint loss is invalid")
    start = value.get("sequence_start")
    end = value.get("sequence_end")
    if (
        type(start) is not int
        or type(end) is not int
        or not 1 <= start <= end < next_sequence
        or value.get("loss_reason") not in RUNTIME_EVIDENCE_LOSS_REASONS
    ):
        raise EigerOtlpSenderError("Eiger OTLP checkpoint loss is invalid")
    _validate_retry(value)


def _validate_retry(value: Mapping[str, Any]) -> None:
    error = value.get("last_error")
    if (
        type(value.get("attempts")) is not int
        or not 0 <= value["attempts"] <= MAX_RETRY_ATTEMPTS
        or error is not None
        and (not isinstance(error, str) or _SAFE_ERROR.fullmatch(error) is None)
        or type(value.get("blocked")) is not bool
    ):
        raise EigerOtlpSenderError("Eiger OTLP checkpoint retry is invalid")
    _optional_time(value.get("next_attempt_at"))


def _append_loss(state: dict[str, Any], start: int, end: int, reason: str) -> None:
    losses = state["losses"]
    if (
        losses
        and losses[-1]["loss_reason"] == reason
        and losses[-1]["sequence_end"] + 1 == start
        and losses[-1]["attempts"] == 0
    ):
        losses[-1]["sequence_end"] = end
        return
    if len(losses) >= MAX_LOSS_RANGES:
        raise EigerOtlpSenderError("Eiger OTLP loss ledger is full")
    losses.append(
        {
            "sequence_start": start,
            "sequence_end": end,
            "loss_reason": reason,
            "attempts": 0,
            "next_attempt_at": None,
            "last_error": None,
            "blocked": False,
        }
    )


def _next_event(state: Mapping[str, Any]) -> tuple[str, dict[str, Any]] | None:
    choices = [
        *(("request", item) for item in state["queue"]),
        *(("loss", item) for item in state["losses"]),
    ]
    return min(choices, key=lambda item: item[1]["sequence_start"]) if choices else None


def _transport_failure(response: httpx.Response, *, prefix: str) -> SenderTransportError:
    code = f"runtime_evidence_{prefix}_http_{response.status_code}"
    return SenderTransportError(
        code, retryable=response.status_code in _RETRYABLE_STATUSES
    )


def _canonical_uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value
    except ValueError:
        return False


def _retry_delay(attempts: int, sequence: int) -> timedelta:
    base = min(300, 2 ** min(attempts, 8))
    jitter = int(hashlib.sha256(f"{sequence}:{attempts}".encode()).hexdigest()[:4], 16)
    return timedelta(seconds=base, milliseconds=jitter % 1_000)


def _hex_id(value: Any, *, bytes_count: int) -> str:
    if not isinstance(value, str) or len(value) != bytes_count * 2:
        raise EigerOtlpSenderError("Eiger OTLP structural identifier is invalid")
    try:
        raw = bytes.fromhex(value)
    except ValueError as error:
        raise EigerOtlpSenderError("Eiger OTLP structural identifier is invalid") from error
    if len(raw) != bytes_count or not any(raw):
        raise EigerOtlpSenderError("Eiger OTLP structural identifier is invalid")
    return raw.hex()


def _optional_hex_id(value: Any, *, bytes_count: int) -> str | None:
    return None if value is None else _hex_id(value, bytes_count=bytes_count)


def _positive_uint64(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= 2**64 - 1:
        raise EigerOtlpSenderError("Eiger OTLP timestamp is invalid")
    return value


def _bounded_uint32(value: Any, _field: str) -> int:
    if type(value) is not int or not 0 <= value <= 2**32 - 1:
        raise EigerOtlpSenderError("Eiger OTLP loss counter is invalid")
    return value


def _optional_text(value: Any, *, maximum_bytes: int) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value
        or len(value.encode("utf-8")) > maximum_bytes
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise EigerOtlpSenderError("Eiger OTLP scope metadata is invalid")
    return value


def _reject_json_constant(_value: str) -> None:
    raise ValueError("invalid JSON number")


def _read_private_file(path: Path, *, maximum_bytes: int) -> bytes:
    descriptor: int | None = None
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        )
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode) or details.st_mode & 0o077:
            raise EigerOtlpSenderError("Eiger OTLP local state permissions are invalid")
        if details.st_size > maximum_bytes:
            raise EigerOtlpSenderError("Eiger OTLP local state exceeds its bound")
        with os.fdopen(descriptor, "rb", closefd=True) as source:
            descriptor = None
            raw = source.read(maximum_bytes + 1)
        if len(raw) > maximum_bytes:
            raise EigerOtlpSenderError("Eiger OTLP local state exceeds its bound")
        return raw
    except EigerOtlpSenderError:
        raise
    except OSError as error:
        raise EigerOtlpSenderError("Eiger OTLP local state is unavailable") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _read_bounded_input_file(path: Path, *, maximum_bytes: int) -> bytes:
    descriptor: int | None = None
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        )
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode):
            raise EigerOtlpSenderError("Eiger OTLP recipe is invalid")
        if details.st_size > maximum_bytes:
            raise EigerOtlpSenderError("Eiger OTLP recipe exceeds its byte bound")
        with os.fdopen(descriptor, "rb", closefd=True) as source:
            descriptor = None
            raw = source.read(maximum_bytes + 1)
        if len(raw) > maximum_bytes:
            raise EigerOtlpSenderError("Eiger OTLP recipe exceeds its byte bound")
        return raw
    except EigerOtlpSenderError:
        raise
    except OSError as error:
        raise EigerOtlpSenderError("Eiger OTLP recipe is invalid") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _require_private_path(path: Path, *, directory: bool) -> None:
    try:
        details = path.lstat()
    except OSError as error:
        raise EigerOtlpSenderError("Eiger OTLP local state is unavailable") from error
    if stat.S_ISLNK(details.st_mode):
        raise EigerOtlpSenderError("Eiger OTLP local state may not use symlinks")
    expected = stat.S_ISDIR(details.st_mode) if directory else stat.S_ISREG(details.st_mode)
    if not expected or details.st_mode & 0o077:
        raise EigerOtlpSenderError("Eiger OTLP local state permissions are invalid")


def _atomic_write(path: Path, raw: bytes) -> None:
    temporary = path.parent / f".{path.name}.{secrets.token_hex(16)}.tmp"
    descriptor = os.open(
        temporary,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
        _fsync_directory(path.parent)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(
        path,
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _required_time(value: Any) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise EigerOtlpSenderError("Eiger OTLP retry timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise EigerOtlpSenderError("Eiger OTLP retry timestamp is invalid") from error
    if parsed.tzinfo is None:
        raise EigerOtlpSenderError("Eiger OTLP retry timestamp is invalid")
    return parsed.astimezone(UTC)


def _optional_time(value: Any) -> datetime | None:
    return None if value is None else _required_time(value)


def _format_time(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _state_store(value: str | None) -> SenderStateStore:
    raw = value or os.environ.get("DENALI_RUNTIME_SENDER_STATE_DIR")
    if not raw:
        raise EigerOtlpSenderError(
            "--state-dir or DENALI_RUNTIME_SENDER_STATE_DIR is required"
        )
    return SenderStateStore(Path(raw))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Send bounded OTLP GenAI metadata recipes to Denali"
    )
    parser.add_argument("--state-dir", help="private identity and metadata recipe spool")
    commands = parser.add_subparsers(dest="command", required=True)
    enroll = commands.add_parser("enroll", help="consume a one-time OTLP sensor token")
    enroll.add_argument("--origin", required=True, help="Denali same-origin HTTPS origin")
    enqueue = commands.add_parser("enqueue", help="validate and queue one JSON recipe")
    enqueue.add_argument("recipe", type=Path)
    enqueue.add_argument("--max-buffer-recipes", type=int, default=DEFAULT_MAX_RECIPES)
    enqueue.add_argument(
        "--max-buffer-bytes", type=int, default=DEFAULT_MAX_RECIPE_BYTES
    )
    loss = commands.add_parser("record-loss", help="record missing OTLP sequences")
    loss.add_argument("--count", type=int, required=True)
    loss.add_argument("--reason", required=True, choices=sorted(RUNTIME_EVIDENCE_LOSS_REASONS))
    flush = commands.add_parser("flush", help="send due OTLP requests and loss receipts")
    flush.add_argument("--max-items", type=int, default=128)
    commands.add_parser("status", help="show metadata-only local spool health")
    return parser


def cli(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    store = _state_store(args.state_dir)
    if args.command == "enroll":
        import getpass

        token = getpass.getpass("One-time Denali OTLP enrollment token: ").strip()
        try:
            identity = enroll_sender(
                store,
                api_origin=args.origin,
                enrollment_token=token,
                source_contract="otlp_genai",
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
    spool = EigerOtlpSpool(
        store,
        max_recipes=getattr(args, "max_buffer_recipes", DEFAULT_MAX_RECIPES),
        max_recipe_bytes=getattr(
            args, "max_buffer_bytes", DEFAULT_MAX_RECIPE_BYTES
        ),
    )
    if args.command == "enqueue":
        result = spool.enqueue(load_recipe(args.recipe))
        print(json.dumps(asdict(result), sort_keys=True))
        return 0 if result.state == "queued" else 2
    if args.command == "record-loss":
        print(
            json.dumps(
                asdict(spool.record_loss(count=args.count, reason=args.reason)),
                sort_keys=True,
            )
        )
        return 0
    if args.command == "flush":
        result = spool.flush(max_items=args.max_items)
        output = asdict(result)
        output["retry_at"] = _format_time(result.retry_at) if result.retry_at else None
        print(json.dumps(output, sort_keys=True))
        return 2 if result.blocked else 75 if result.error_code else 0
    if args.command == "status":
        print(json.dumps(spool.status(), sort_keys=True))
        return 0
    raise EigerOtlpSenderError("Eiger OTLP sender command is invalid")


def main() -> None:
    try:
        raise SystemExit(cli())
    except (SenderStateError, SenderTransportError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(2) from error
    except (EOFError, OSError) as error:
        print("Eiger OTLP sender local operation failed", file=sys.stderr)
        raise SystemExit(2) from error


if __name__ == "__main__":
    main()
