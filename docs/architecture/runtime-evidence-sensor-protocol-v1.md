# Denali runtime evidence sensor protocol v1

Status: reviewed implementation contract for REG-003. This document fixes the interoperable wire
format required by [ADR 0045](0045-hosted-runtime-evidence-gateway.md). A sender must not infer
aliases or alternate serialization.

The REG-008 OpenShell and REG-009 runtime-sensor implementations reuse one private spool/retry
transport. Their source-specific privacy and operating contracts are documented in the
[hosted OpenShell sender](../development/openshell-hosted-sender.md) and
[hosted runtime-sensor sender](../development/runtime-sensor-hosted-sender.md) runbooks. Neither
reference implementation makes a hosted-acceptance claim.

## Trust boundaries

- Human control routes use the ordinary Clerk session and active Organization. Denali resolves the
  internal tenant UUID on the server. Members may list sensors; mutations require an Organization
  admin.
- Sensor routes are exact exceptions to Clerk middleware only. They authenticate with a one-time
  enrollment token or a tenant-bound Ed25519 key. They never accept a tenant, Organization,
  environment, object key, receipt ID, job ID, or server expiry from the sender.
- The supported hosted path is sensor -> Vercel same-origin `/api/*` rewrite -> Modal FastAPI.
  Sensors never receive Modal proxy credentials or database access. The signed route is the
  post-rewrite FastAPI `/v1/*` path, not `/api/v1/*`, Host, Origin, or an absolute URL.
- Archive bytes upload directly to a private S3 bucket using a short-lived checksum-, size-, type-,
  encryption-, and cache-bound PUT. Only the control request enters FastAPI.

## Version and archive contract

- Authorization scheme: `Denali-Sensor-V1`
- Canonical envelope prefix: `DENALI-SENSOR-REQUEST-V1`
- Outer evidence schema: exact string `1`
- Source contract: exact string `openshell` or `runtime_sensor`
- Initial archive type: exact `application/zip`
- Maximum compressed archive size: 262,144,000 bytes
- Control request content type: exact `application/json`
- Control request body maximum: 16,384 bytes
- JSON bodies reject unknown fields. Integers are JSON numbers, not numeric strings.
- Timestamps inside evidence declarations are timezone-aware RFC 3339 values.

`application/gzip` is deliberately not enabled in v1. A gzip media type does not fix whether the
payload is one file, tar+gzip, or another framing, while existing importers consume a directory-like
bundle. A future version must define archive traversal, entry count, expanded-byte and path rules
before enabling another type.

## Enrollment

An admin creates an enrollment with:

`POST /v1/runtime-evidence/enrollments`

```json
{
  "display_name": "Eiger runtime sensor",
  "source_contract": "runtime_sensor",
  "expected_cadence_seconds": 60,
  "workload_asset_id": null,
  "expires_in_seconds": 900
}
```

The response returns a 32-byte unpadded base64url enrollment token exactly once and carries
`Cache-Control: no-store`. Neon stores only its SHA-256 digest. The environment, tenant, creator,
expiry ceiling, and optional exact workload binding are server-owned.

The sensor generates an Ed25519 key pair locally and exchanges the token once:

`POST /v1/runtime-evidence/sensors/enroll`

```http
Authorization: Denali-Enrollment-V1 <43-character token>
Content-Type: application/json
```

```json
{"public_key":"<43-character unpadded base64url Ed25519 public key>"}
```

Invalid, expired, revoked, and consumed tokens all return the same no-store `401` response. Denali
stores the 32-byte public key and its SHA-256 fingerprint, never the private key.

## Signed authorization

Every signed request uses:

```text
Authorization: Denali-Sensor-V1 <sensor_uuid>.<key_uuid>.<signed_at>.<expires_at>.<nonce>.<signature>
X-Denali-Content-SHA256: <lowercase SHA-256 of the exact HTTP body bytes>
Content-Type: application/json
```

- UUIDs are canonical lowercase RFC 4122 text.
- `signed_at` and `expires_at` are ten-digit Unix seconds.
- `nonce` is exactly 32 random bytes encoded as 43-character unpadded canonical base64url.
- `signature` is exactly 64 Ed25519 bytes encoded as 86-character unpadded canonical base64url.
- The body digest is lowercase hexadecimal. The server hashes the raw body before JSON parsing and
  requires an exact match.
- The signature window is at most ten minutes. Server clock skew tolerance is five minutes.
- A nonce digest is durably consumed only after the signature verifies. Exact nonce reuse fails.

## Canonical signing bytes

The sender signs the following ASCII bytes in exactly this order. Every line uses one LF byte and
the message has a final LF. Values may not contain CR or LF.

```text
DENALI-SENSOR-REQUEST-V1
method=<uppercase HTTP method>
path=<fixed post-rewrite /v1 route>
sensor_id=<canonical UUID>
key_id=<canonical UUID>
environment=<server-assigned enrollment environment>
signed_at=<Unix seconds>
expires_at=<Unix seconds>
nonce=<canonical unpadded base64url>
source_contract=<openshell|runtime_sensor>
schema_version=<1|->
sequence_start=<positive decimal|->
sequence_end=<positive decimal|->
content_type=application/json
body_sha256=<lowercase SHA-256>
object_sha256=<declared archive SHA-256|->
```

Upload initiation and completion use the declaration's contract, schema, sequence interval, and
archive digest. Loss receipts use `object_sha256=-`. Key rotation uses the enrolled source contract
and `-` for schema, sequence, and object digest.

### Known-answer vector

Private seed (test only):

`0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20`

With sensor `11111111-1111-4111-8111-111111111111`, key
`22222222-2222-4222-8222-222222222222`, signed time `1800000000`, expiry
`1800000300`, nonce bytes `00` through `1f`, path `/v1/runtime-evidence/uploads`, body bytes
`body`, object bytes `object`, sequence `9` through `12`, and environment `denali-prod`, the
signature is:

```text
8c49925126ed85b4365d06ff802148c45b3e0578eb0993d154f41d1846b3bd6d
5a27d13b96b8f9fad72a5abfff0ae2544d6c225cdf7d5b646890b966dc0ba907
```

The line break above is for display only; the signature is one 128-character hexadecimal value.
The executable vector is in `tests/test_runtime_evidence_api.py`.

## Evidence upload

### 1. Initiate

`POST /v1/runtime-evidence/uploads`

```json
{
  "source_contract": "runtime_sensor",
  "schema_version": "1",
  "content_type": "application/zip",
  "expected_bytes": 2048,
  "batch_digest": "<sha256>",
  "sequence_start": 1,
  "sequence_end": 10,
  "observed_started_at": "2026-12-19T18:00:00Z",
  "observed_ended_at": "2026-12-19T18:00:05Z"
}
```

The database derives tenant, sensor epoch, key, schema resolution and object key. A new semantic
declaration returns `201`; an exact retry after response loss returns the original intent and a new
presigned URL with `200`. Changing metadata for the same active digest returns `409`. A retry does
not consume another initiation-rate unit.

The response includes only the intent ID, server expiry, presigned URL and exact required PUT
headers. It never includes a separate object key. Required headers bind:

- `Content-Type`
- `Content-Length`
- `Cache-Control: no-store`
- `x-amz-server-side-encryption: AES256`
- `x-amz-checksum-sha256`

### 2. Upload

The sender PUTs the exact ZIP bytes to the presigned URL with every required header. Multipart or
transformed content is not interchangeable with the declared checksum.

### 3. Complete

`POST /v1/runtime-evidence/uploads/{intent_id}/complete`

The signed body repeats the initiation declaration exactly. Denali loads the intent by sensor/key,
HEADs the private object with checksum mode enabled, and compares provider-observed size and
SHA-256. Only then does one transaction create the immutable receipt and durable queued
normalization job. A new acceptance returns `202`; an exact retry returns the original receipt/job
with `200`, including after the object has been cleaned up. Completion does not claim normalization
or safety.

## Loss receipt

`POST /v1/runtime-evidence/losses`

```json
{
  "source_contract": "runtime_sensor",
  "schema_version": "1",
  "sequence_start": 11,
  "sequence_end": 14,
  "loss_reason": "buffer_overflow"
}
```

The closed reasons are `buffer_overflow`, `local_storage_unavailable`, `policy_filtered`,
`sender_shutdown`, `source_unavailable`, and `telemetry_interrupted`. A loss receipt creates no
archive and no normalization job. Exact replay returns the original receipt. Overlapping or
contradictory evidence remains explicit ordering/coverage truth; missing evidence is never treated
as safe.

## Key rotation and revocation

Sensor rotation uses:

`POST /v1/runtime-evidence/sensors/{sensor_id}/key-rotations`

```json
{"rotation_id":"<stable UUID>","public_key":"<new Ed25519 public key>"}
```

The current key signs the request. Denali supersedes rather than overwrites it, expires staging
intents tied to the old key, and records an immutable rotation. If the database commit succeeds but
the response is lost, the superseded key may authenticate only an exact retry with the same
rotation ID and new-key fingerprint. A changed payload or unrelated route fails. Concurrent
different rotations from the same key have one winner.

Admins may also rotate with `POST /v1/runtime-evidence/sensors/{sensor_id}/keys` and a stable
`Idempotency-Key`, disable ingestion, revoke unused enrollments, or delete a sensor. These human
operations remain tenant-scoped through Clerk. Disable/delete blocks future ingestion immediately,
queues staged-object cleanup, and preserves immutable receipts and key history.

## Error and privacy contract

- Sensor identity failures return only `401 {"code":"sensor_auth_failed"}` with
  `WWW-Authenticate: Denali-Sensor-V1` and `Cache-Control: no-store`.
- Unknown sensor, unknown key, wrong tenant, invalid signature, expired window, and nonce replay do
  not reveal which identifier existed.
- Invalid bounded control bodies return sanitized `4xx` responses that never echo rejected values.
- Semantic idempotency conflicts return stable `409` codes.
- Storage unavailability returns a generic `503`; bucket, key and presigned URL are never logged.
- Logs may contain tenant, sensor, receipt and job identifiers. They must never contain enrollment
  tokens, authorization headers, signatures, nonces, private keys, raw archives, object keys,
  presigned URLs, prompts, tool results, credentials, or rejected payload values.

REG-003 ends after durable receipt/job creation. REG-004 owns archive normalization, leased worker
execution and cleanup processing. No API-container background task is part of this protocol.
