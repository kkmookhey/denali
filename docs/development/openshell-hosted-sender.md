# Hosted OpenShell sender

Status: REG-008 reference implementation. Automated verification does not by itself establish
hosted acceptance.

The Linux package-local `denali-openshell-sender` command ships the existing bounded OpenShell
OCSF/policy/prover bundle through the runtime evidence sensor protocol. It does not add another
receiver, tenant selector, evidence model, Platform capability, provider credential, or browser
route.

## Boundary and data flow

```text
OpenShell export directory
  -> existing OpenShell schema validation
  -> sender-side metadata/privacy projection
  -> private bounded local spool
  -> signed same-origin /api/v1/runtime-evidence control requests
  -> checksum-bound private object PUT
  -> existing durable receipt, normalization, evaluation and cleanup chain
```

The sender uses the reviewed wire contract in
[`runtime-evidence-sensor-protocol-v1.md`](../architecture/runtime-evidence-sensor-protocol-v1.md).
It signs the post-rewrite `/v1/*` path while sending control requests to the public same-origin
`/api/v1/*` path. It never receives a Modal transport credential, database credential, Denali
tenant UUID, object key, or provider credential.

One queued OpenShell bundle consumes one monotonically increasing sender sequence. Explicit source
loss may consume a closed sequence interval. The server remains authoritative for sensor epoch,
receipt identity, ordering state, tenant resolution, and acceptance.

## Enrollment

An Organization administrator first creates an `openshell` runtime-evidence enrollment through
the existing authenticated administration route. The token is shown once. On the OpenShell host:

```bash
python -m pip install 'denali-ai-security[sensor]'
install -d -m 0700 /var/lib/denali/openshell-sender
denali-openshell-sender \
  --state-dir /var/lib/denali/openshell-sender \
  enroll --origin https://denali.transilience.cloud
```

The command reads the enrollment token without placing it in argv, generates an Ed25519 key
locally, and sends only the public key. It never stores the token. The private key, server-assigned
identity, checkpoint and archive spool use owner-only permissions. Enrollment writes are ordered
and recoverable so a process interruption after the response cannot leave an identity with no
usable local checkpoint or key.

Do not copy a sender directory between environments or sensors. The stored origin, environment,
source contract, sensor/key IDs, epoch and public-key fingerprint are validated on every use.

## Privacy projection

`enqueue` validates the same manifest, policy, prover and OCSF contracts used by the existing
OpenShell connector before creating an archive. The hosted archive contains exactly six canonical
members: the manifest, three policies, prover result and OCSF JSONL.

Before any bytes enter the spool, the sender:

- drops URL paths and queries, headers, bodies, prompts, responses, tool arguments/results,
  command arguments, environment values and arbitrary OCSF extensions;
- retains only reviewed OCSF identity, class, time, outcome, process, destination, HTTP method,
  status code, policy-generation and credential-binding metadata;
- removes free-form prover explanations and retains the versioned verdict, domains, stable reason
  code, named inputs and reviewed counterexample fields;
- uses canonical artifact names so source paths cannot become transport metadata; and
- rejects policy documents containing credential material, authorization values, tokens, private
  keys, prompt/result fields or other forbidden private-value keys.

The three policy documents remain byte-exact after validation so the supplied prover result still
refers to the exact effective and boundary policies. Structural credential-binding presence is
allowed; credential values are not.

## Queue and delivery

Queue one completed export:

```bash
denali-openshell-sender \
  --state-dir /var/lib/denali/openshell-sender \
  enqueue /var/lib/openshell/exports/bundle-20261220T020000Z
```

The default spool is bounded to 128 evidence archives and 512 MiB. Bounds may be lowered or
raised explicitly within the sender's hard limits. When a valid bundle cannot enter a full spool,
the sender allocates its sequence and durably records `buffer_overflow`; it never silently drops
the sequence or calls the interval complete.

Ship all currently due work:

```bash
denali-openshell-sender \
  --state-dir /var/lib/denali/openshell-sender \
  flush --max-items 128
```

`flush` sends the oldest sequence first. Initiation, upload and completion are independently
validated. A server acknowledgement removes an archive only after the updated checkpoint is
fsynced. A crash before that point causes an idempotent digest retry. Transient network, rate and
service failures retain the item with bounded exponential backoff and deterministic jitter.
Permanent authentication, protocol, privacy or conflict failures retain and mark the item blocked
for operator review; they are never discarded.

If a queued archive is missing or its size/digest changes, the sender replaces that exact sequence
with `local_storage_unavailable` and sends a loss receipt. Preparation files use a separate bounded
area, so a concurrent flush cannot mistake an in-progress archive for an orphan.

OpenShell exporters may explicitly report source loss that happened before a bundle existed:

```bash
denali-openshell-sender \
  --state-dir /var/lib/denali/openshell-sender \
  record-loss --count 4 --reason telemetry_interrupted
```

The closed loss reasons are the protocol values: `buffer_overflow`,
`local_storage_unavailable`, `policy_filtered`, `sender_shutdown`, `source_unavailable`, and
`telemetry_interrupted`.

## Scheduling and operations

Run `enqueue` only after an exporter atomically publishes a complete bundle directory. Run `flush`
from a service timer or job runner at or below the sensor's expected cadence. The sender itself
does not use a process-local daemon queue; the filesystem checkpoint is authoritative across
process and host-service replacement.

Metadata-only local health is available with:

```bash
denali-openshell-sender \
  --state-dir /var/lib/denali/openshell-sender \
  status
```

The output includes sensor/environment/epoch, queue and byte counts, next and highest acknowledged
sequence, pending loss ranges and blocked-item count. It does not print the private key,
enrollment token, authorization header, signatures, nonces, archive content, presigned URLs or
customer values.

Exit status `75` from `flush` means a transient retry is pending. Exit status `2` means an item is
blocked or the local/protocol state is invalid. Operators should investigate the bounded error
code and Denali source-health view; they must not delete the checkpoint or archive to clear an
alert.

## Acceptance boundary

The reference sender is implemented when its protocol, privacy, queue, retry, crash and loss tests
pass on a reviewed PR. REG-008 is deployed only from that PR's exact merged `main` revision. It is
accepted only after an isolated hosted OpenShell sensor proves enrollment, continuous evidence,
retry after process replacement, explicit overflow/loss, durable receipt, normalization,
evaluation, payload cleanup and visible coverage without access to Anna, a customer credential or
a customer destination.
