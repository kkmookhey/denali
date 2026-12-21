# Hosted OTLP GenAI metadata-recipe sender

Status: MESH-002 Release B reference sender. Automated verification does not establish hosted
acceptance or make OTLP a production-accepted source.

The Linux package-local `denali-otlp-genai-sender` command converts a closed JSON metadata recipe
into bounded OTLP/HTTP Protobuf and sends it through Denali's authenticated OTLP GenAI receiver.
It is deliberately not a generic OpenTelemetry SDK exporter, Collector receiver, or arbitrary
OTLP forwarder. A real agent-harness integration must create the exact recipe from its reviewed
instrumentation boundary or use a separately reviewed in-memory bridge.

## Boundary and data flow

```text
target reviewed Eiger instrumentation bridge or metadata-recipe producer
  -> exact metadata-recipe JSON
  -> sender-side closed-schema and profile validation
  -> owner-only bounded recipe spool
  -> deterministic OTLP Protobuf built only in memory
  -> signed same-origin /api/v1/runtime-evidence/otlp/v1/{traces,logs}
  -> server-side in-memory projection
  -> sanitized private object
  -> atomic receipt, projection and normalization job
```

The sender signs the post-rewrite `/v1/*` path while posting to the public same-origin `/api/v1/*`
path. It never receives a Denali tenant UUID, Clerk Organization ID, sensor epoch selector, object
key, Modal transport credential, database credential, provider credential, or customer cloud
credential. The server resolves tenant, source contract, active key, and sensor epoch from the
Ed25519 identity.

Raw Protobuf exists only in sender and receiver memory. The local spool contains only the
canonical validated metadata recipe. Prompts, responses, span names, status messages, log bodies,
tool arguments/results, credentials, unknown attributes, and arbitrary payloads are not permitted
in the recipe.

## Installation and enrollment

An Organization administrator creates an `otlp_genai` enrollment in Denali. The one-time token is
shown only once. On the isolated sender host, as the dedicated service account:

```bash
python -m pip install 'denali-ai-security[otlp-sender]'
install -d -m 0700 /var/lib/denali/otlp-genai-sender
denali-otlp-genai-sender \
  --state-dir /var/lib/denali/otlp-genai-sender \
  enroll --origin https://denali.transilience.cloud
```

The command reads the token through a non-echoing prompt, generates the Ed25519 private key
locally, and sends only the public key. It does not persist the token. Identity, key, checkpoint,
recipe spool, and lock state use owner-only permissions. Symlinked state paths, broad file modes,
changed recipe bytes, and state enrolled for another source contract fail closed.

Do not copy the state directory between hosts, environments, or sensors. The stored origin,
server environment, source contract, sensor/key IDs, epoch, and public-key fingerprint are
validated on every use.

## Exact recipe contract

The input is UTF-8 JSON no larger than 4 MiB. Every object uses an exact field set; extra or
missing fields reject the recipe. Numbers must be finite. Attribute keys must exist in the
executable allowlist in `src/denali/otlp_genai_profile.py`; known content-bearing and unknown keys
are rejected rather than silently stored.

This is a minimal trace recipe:

```json
{
  "version": 1,
  "signal": "traces",
  "schema_url": "https://opentelemetry.io/schemas/semconv-genai-dev/0.1.0-dev",
  "resource_attributes": {
    "service.name": "eiger-agent",
    "deployment.environment.name": "isolated-acceptance"
  },
  "resource_dropped_attributes_count": 0,
  "scope": {
    "name": "eiger-instrumentation",
    "version": "1.0.0",
    "dropped_attributes_count": 0
  },
  "records": [
    {
      "trace_id": "11111111111111111111111111111111",
      "span_id": "2222222222222222",
      "parent_span_id": null,
      "start_time_unix_nano": 1800000000000000000,
      "end_time_unix_nano": 1800000000001000000,
      "span_kind": "CLIENT",
      "status_code": "OK",
      "attributes": {
        "gen_ai.agent.id": "eiger-agent-1",
        "gen_ai.operation.name": "chat",
        "gen_ai.request.model": "claude-4",
        "server.address": "bedrock-runtime.us-west-2.amazonaws.com"
      },
      "dropped_attributes_count": 0,
      "dropped_events_count": 0,
      "dropped_links_count": 0
    }
  ]
}
```

A log recipe uses `"signal": "logs"`. Each record then has exactly `trace_id`, `span_id`,
`time_unix_nano`, `observed_time_unix_nano`, `severity_number`, `attributes`, and
`dropped_attributes_count`. Trace and span IDs may be `null` for logs; all other structural and
time bounds remain enforced by the executable profile.

The sender reconstructs deterministic Protobuf and passes it through Denali's actual decoder and
profile before assigning a sequence. It accepts the recipe only when every record survives and
both redacted and unmapped attribute counts are zero. The generated Protobuf is never written to
the filesystem.

## Queue, delivery, and loss

Queue one atomically published recipe:

```bash
denali-otlp-genai-sender \
  --state-dir /var/lib/denali/otlp-genai-sender \
  enqueue /var/lib/eiger/denali/trace-000001.json
```

Trace requests, log requests, and explicit loss share one monotonically increasing sequence. The
default spool holds at most 256 recipes and 64 MiB of canonical recipe JSON. A valid recipe that
cannot enter the full spool receives a sequence and a durable `buffer_overflow` loss record. A
missing, changed, symlinked, or unreadable queued recipe becomes `local_storage_unavailable` for
that same sequence.

Send currently due work:

```bash
denali-otlp-genai-sender \
  --state-dir /var/lib/denali/otlp-genai-sender \
  flush --max-items 128
```

`flush` sends the oldest sequence first. Every retry rebuilds identical Protobuf from the
canonical recipe but signs it with a fresh cryptographic nonce. The item leaves the queue only
after an exact empty-Protobuf success response contains valid receipt and job identifiers.
Transient failures retain the item with bounded exponential backoff and deterministic jitter.
Permanent authentication, protocol, privacy, or conflict failures remain blocked for review.

If instrumentation failed before a recipe could be published, record the missing interval:

```bash
denali-otlp-genai-sender \
  --state-dir /var/lib/denali/otlp-genai-sender \
  record-loss --count 4 --reason telemetry_interrupted
```

Closed loss reasons are `buffer_overflow`, `local_storage_unavailable`, `policy_filtered`,
`sender_shutdown`, `source_unavailable`, and `telemetry_interrupted`. Loss receipts use the same
sensor identity and sequence checkpoint as trace and log requests.

## Scheduling and operations

Publish recipes with an atomic rename, then invoke `enqueue`. Run `flush` from an operating-system
service timer at or below the enrollment cadence. The sender does not use a process-local daemon
queue; the owner-only checkpoint and recipe spool remain authoritative across process replacement.

Inspect safe local health with:

```bash
denali-otlp-genai-sender \
  --state-dir /var/lib/denali/otlp-genai-sender \
  status
```

Status includes server-assigned sensor/environment/epoch, next and highest acknowledged sequence,
queued request/byte counts, pending loss ranges, and blocked count. It never prints the private
key, enrollment token, authorization header, signature, nonce, Protobuf, recipe content, receipt
content, or a customer value.

Exit status `75` from `flush` means a transient retry is pending. Exit status `2` means an item is
blocked, a recipe became an explicit loss, or local/protocol state is invalid. Deleting the
checkpoint or recipe is not a supported way to clear either condition.

## Acceptance boundary

This package-local utility proves the deterministic positive transport path. It does not by
itself prove a real agent-to-recipe instrumentation bridge, server-side rejection of malformed or
content-bearing raw OTLP, cross-tenant isolation, or recovery of hosted API and worker processes.

MESH-002 remains `in_progress` until a reviewed and protected-deployed revision is exercised by a
real isolated Eiger integration. Positive acceptance must show actual Eiger instrumentation
producing the reviewed recipe, trace and log receipts, normalization, correlation, visible
coverage, retry, loss, and cleanup. A separate controlled signed negative harness must prove
invalid/expired/revoked identity, malformed and unsupported input, content exclusion, request and
rate bounds, replay, cross-tenant isolation, stale-lease recovery, and exactly-once committed
effects without printing or persisting the sentinel content.

The [development negative verifier](otlp-genai-negative-verifier.md) supplies a fixed, signed
auth/replay/framing/malformed-input subset without adding unsafe behavior to this sender. Its
automated evidence is explicitly not the remaining hosted Eiger acceptance record.
