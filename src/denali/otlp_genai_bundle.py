"""Deterministic sanitized bundle construction for projected OTLP GenAI evidence."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from denali.otlp_genai_decoder import (
    OtlpGenAiBatchProjection,
    canonical_otlp_genai_projection,
)
from denali.otlp_genai_profile import PROFILE_SCHEMA

OTLP_BUNDLE_SCHEMA_VERSION = 1
OTLP_MANIFEST_NAME = "manifest.json"
OTLP_PROJECTION_NAME = "projection.json"
OTLP_CAPTURE_SOURCE = "otlp_http_protobuf"


@dataclass(frozen=True, slots=True)
class OtlpGenAiProjectionBundle:
    body: bytes
    sha256: str
    byte_count: int
    source_observed_started_at: datetime
    source_observed_ended_at: datetime


def build_otlp_genai_projection_bundle(
    batch: OtlpGenAiBatchProjection,
) -> OtlpGenAiProjectionBundle:
    """Package only the deterministic safe projection; raw OTLP never enters ZIP."""

    summary = batch.summary
    if (
        summary.profile_schema != PROFILE_SCHEMA
        or summary.record_count < 1
        or summary.source_started_unix_nano is None
        or summary.source_ended_unix_nano is None
    ):
        raise ValueError("OTLP projection cannot create an evidence bundle")
    started = _nanos_to_datetime(summary.source_started_unix_nano)
    ended = _nanos_to_datetime(summary.source_ended_unix_nano)
    if ended < started:
        raise ValueError("OTLP projection observation interval is invalid")
    projection = canonical_otlp_genai_projection(batch)
    has_loss = any(
        (
            summary.upstream_dropped_attributes_count,
            summary.upstream_dropped_events_count,
            summary.upstream_dropped_links_count,
        )
    )
    manifest = {
        "schema_version": OTLP_BUNDLE_SCHEMA_VERSION,
        "profile_schema": PROFILE_SCHEMA,
        "signal": summary.signal,
        "projection": OTLP_PROJECTION_NAME,
        "capture": {
            "source": OTLP_CAPTURE_SOURCE,
            "started_at": _isoformat(started),
            "ended_at": _isoformat(ended),
            "complete": not has_loss and summary.unmapped_attribute_count == 0,
            "loss_signals": ["telemetry_interrupted"] if has_loss else [],
        },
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
    }
    files = {
        OTLP_MANIFEST_NAME: _canonical_json(manifest),
        OTLP_PROJECTION_NAME: projection,
    }
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0o100600 << 16
            archive.writestr(info, files[name])
    body = output.getvalue()
    return OtlpGenAiProjectionBundle(
        body=body,
        sha256=hashlib.sha256(body).hexdigest(),
        byte_count=len(body),
        source_observed_started_at=started,
        source_observed_ended_at=ended,
    )


def _nanos_to_datetime(value: int) -> datetime:
    if type(value) is not int or value < 1:
        raise ValueError("OTLP projection timestamp is invalid")
    seconds, nanos = divmod(value, 1_000_000_000)
    try:
        return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(
            seconds=seconds,
            microseconds=nanos // 1_000,
        )
    except OverflowError as error:
        raise ValueError("OTLP projection timestamp is outside the retained range") from error


def _isoformat(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
