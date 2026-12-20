# Hosted runtime-sensor sender

Status: REG-009 reference implementation. Automated verification does not by itself establish
hosted acceptance.

The Linux package-local `denali-runtime-sensor-sender` command ships the existing bounded,
metadata-only OCSF process/network bundle through Denali's runtime-evidence protocol. It does not
deploy an eBPF program, capture traffic, add another receiver, accept a tenant identifier, infer a
model invocation, or create a response authority. Tetragon and other collection bridges remain
separate reviewed adapters.

## Boundary and data flow

```text
operator-owned OCSF bundle directory
  -> existing runtime-sensor schema validation
  -> sender-side metadata/privacy projection
  -> private bounded local spool
  -> signed same-origin /api/v1/runtime-evidence control requests
  -> checksum-bound private object PUT
  -> existing durable receipt, normalization, evaluation and cleanup chain
```

The sender reuses the transport and local durability implementation documented for the
[OpenShell sender](openshell-hosted-sender.md) and the exact
[sensor protocol](../architecture/runtime-evidence-sensor-protocol-v1.md). It signs the
post-rewrite `/v1/*` path while sending through the public same-origin `/api/v1/*` path. It never
receives a Modal proxy credential, Denali tenant UUID, database credential, object key, provider
credential or customer cloud credential.

One queued bundle consumes one monotonically increasing sender sequence. Explicit source loss may
consume a closed sequence interval. PostgreSQL remains authoritative for tenant, server sensor
identity, sensor epoch, receipt identity, ordering and acceptance.

## Enrollment

An Organization administrator creates a `runtime_sensor` enrollment through the existing
authenticated administration route. When a specific Denali `ai_workload` is known, the admin may
bind the enrollment to that exact asset; otherwise the enrollment remains unbound. The one-time
token is shown only once.

On the sensor bridge host:

```bash
python -m pip install 'denali-ai-security[sensor]'
install -d -m 0700 /var/lib/denali/runtime-sensor-sender
denali-runtime-sensor-sender \
  --state-dir /var/lib/denali/runtime-sensor-sender \
  enroll --origin https://denali.transilience.cloud
```

The command reads the enrollment token without placing it in argv, generates the Ed25519 private
key locally and sends only the public key. The token is never stored. Identity, key, checkpoint,
preparation area and archive spool use owner-only permissions and recover across process
replacement. A runtime-sensor command rejects a state directory enrolled for another source
contract.

Do not copy a sender directory between hosts, environments or sensors. The stored same-origin
endpoint, server environment, source contract, sensor/key IDs, epoch and key fingerprint are
validated on every use.

## Input bundle and privacy projection

The input is the directory contract already accepted by `denali-runtime-sensor-import`:

- `manifest.json` with schema version `1`, sensor type, capture interval, enabled planes,
  completeness, loss signals, `events.jsonl` and optional exact workload selectors; and
- OCSF Process Activity (`1007`), Network Activity (`4001`) or HTTP Activity (`4002`) records.

Before any archive enters the spool, `enqueue` rebuilds rather than copies the bundle. The hosted
archive contains exactly `manifest.json` and `events.jsonl` under canonical names. The projection:

- replaces sender-declared sensor UID, display name and capture-source text because authenticated
  enrollment is the authoritative sensor identity;
- retains only class/activity identifiers, event time, sender-hashed stable event/process identity,
  process binary and PID, exact container/Pod UIDs, destination hostname/IP/port, protocol,
  outcome tokens and HTTP method;
- drops command arguments, environment values, URLs, paths, queries, headers, bodies, packets,
  prompts, responses, tool inputs/results, arbitrary OCSF extensions, product text and source
  display names;
- canonicalizes IP addresses, destination hostnames, protocol tokens, timestamps and HTTP methods;
- maps free-form source loss detail to the closed `telemetry_interrupted` reason while retaining
  an already closed protocol reason; and
- rejects unsupported classes, invalid identities, ambiguous workload selectors, invalid
  destination metadata, oversized records and non-canonical values before spooling.

Denali records an exact provider-endpoint observation only for an exact reviewed hostname match.
It still records `ai_operation_observed=false`; a TLS connection cannot prove a prompt, model
invocation, response or authorization decision.

## Workload identity semantics

The sender never joins a workload by name, label, repository, binary, IP address or display text.
Each optional manifest binding contains:

```json
{
  "selector": {
    "container_uid": "container-123",
    "pod_uid": "pod-123"
  },
  "asset": {
    "kind": "ai_workload",
    "natural_key": "k8s:eiger:agent"
  }
}
```

A projected event matches the declaration only when every supplied selector equals the observed
container/Pod UID. Multiple matches reject the bundle. A single match normalizes as declared
exact context. An observed UID with no match normalizes as an explicit `unresolved` workload
entity. An event with neither supported UID does not manufacture an edge; the command reports it
in `identity_unavailable_events`. The enqueue result separately reports
`declared_exact_binding_events`, `unresolved_binding_events` and
`identity_unavailable_events` without printing identifiers.

If the administrator enrolled the sensor against an exact workload, the server independently
enforces that binding and rejects conflicting sender evidence. Authenticated sensor identity and
an administrator's enrollment binding take precedence over manifest display values.

## Queue and delivery

Queue an atomically published capture directory:

```bash
denali-runtime-sensor-sender \
  --state-dir /var/lib/denali/runtime-sensor-sender \
  enqueue /var/lib/runtime-sensor/exports/capture-20261220T020000Z
```

The default spool holds at most 128 archives and 512 MiB. A valid bundle that cannot enter a full
spool receives a sequence and durable `buffer_overflow` loss record; it is never silently dropped.
The deterministic ZIP uses fixed member names, order, timestamps and modes, so retrying the same
projection keeps the same digest.

Send all due work:

```bash
denali-runtime-sensor-sender \
  --state-dir /var/lib/denali/runtime-sensor-sender \
  flush --max-items 128
```

The shared spool sends the oldest sequence first, validates initiation/upload/completion, fsyncs
the acknowledged checkpoint before deleting an archive, retries transient failures with bounded
backoff and deterministic jitter, and retains permanent failures as blocked. A missing or changed
archive becomes `local_storage_unavailable` for that exact sequence. Preparation uses a separate
bounded area so concurrent flush cannot delete an in-progress archive.

When capture failed before a bundle could be published, record the absent source intervals:

```bash
denali-runtime-sensor-sender \
  --state-dir /var/lib/denali/runtime-sensor-sender \
  record-loss --count 4 --reason telemetry_interrupted
```

The closed reasons are `buffer_overflow`, `local_storage_unavailable`, `policy_filtered`,
`sender_shutdown`, `source_unavailable` and `telemetry_interrupted`.

## Scheduling and operations

Run `enqueue` only after the bridge atomically publishes a complete capture directory. Run
`flush` from an operating-system service timer at or below the enrollment cadence. The sender
does not depend on a process-local daemon queue; filesystem state is authoritative across
invocations.

Metadata-only local health is available with:

```bash
denali-runtime-sensor-sender \
  --state-dir /var/lib/denali/runtime-sensor-sender \
  status
```

Output includes sensor/environment/epoch, queue and byte counts, sequence checkpoint, pending loss
ranges and blocked-item count. It never prints a private key, token, authorization header,
signature, nonce, archive content, presigned URL or customer value.

Exit status `75` means a transient retry is pending. Exit status `2` means an item is blocked or
local/protocol state is invalid. Operators investigate the bounded error and Denali source-health
view; deleting the checkpoint or archive is not a supported alert-clearing action.

## Acceptance boundary

REG-009 is implemented when its privacy, binding, archive, source-contract and shared transport
tests pass on a reviewed PR. It is deployed only from that PR's exact merged `main` revision. It is
accepted only after an isolated hosted Eiger sensor proves enrollment, continuous metadata-only
evidence, process replacement, retry, explicit loss, durable receipt, normalization, evaluation,
payload cleanup and visible coverage. The acceptance must show provider-native and independent
process/network evidence linked to the same exact Eiger workload or explicit unresolved state,
and prove that Anna, customer credentials and customer destinations were unreachable.
