# Runtime evidence normalization and cleanup

REG-004 turns an accepted runtime-evidence receipt into canonical Denali inventory, activity,
findings, and coverage. It does not add another evidence model and does not run detection or issue
evaluation; REG-005 owns the atomic evaluation chain.

## Durable flow

1. Upload completion verifies the private object's provider-observed size and SHA-256, then creates
   the immutable receipt and queued normalization job in one PostgreSQL transaction.
2. The API dispatches only the normalization job UUID. A one-minute Modal reconciler independently
   recovers a lost API response, lost dispatch, expired worker lease, expired staging upload, and
   queued object cleanup.
3. The worker claims the job with a 1,500-second PostgreSQL lease. Modal's hard timeout is 1,200
   seconds, preserving the shared 300-second stale-worker safety margin.
4. The worker streams the object to a private temporary file and verifies its accepted byte count
   and SHA-256 again. The object key never crosses the dispatch boundary or enters a log.
5. Before Python materializes ZIP entries, a bounded EOCD preflight rejects multi-disk and ZIP64
   archives, more than 10,000 members, and a central directory over 16 MiB. Streaming extraction
   then rejects absolute or parent paths, backslashes, links, special files, encryption,
   unsupported compression, case-insensitive duplicate paths, paths over 1,024 bytes or 32
   components, a member over 250 MiB, or total expansion over 300 MiB.
6. The manifest may reference only the reviewed OpenShell artifacts or runtime-sensor event file.
   An undeclared file is a terminal privacy-boundary violation. Raw archive bytes remain transient.
7. The signed manifest interval must exactly equal the immutable receipt interval. When enrollment
   has an exact workload binding, every normalized workload identity must match it; missing event
   links are attached to the server-owned binding and conflicting links fail closed. The existing
   OpenShell or runtime-sensor connector then normalizes the bundle under a hosted privacy profile:
   loss reasons are closed enums, finding prose is removed, sender identifiers are hashed where
   identity is unnecessary, and coverage detail is synthesized rather than copied. Activity and
   finding identities are privacy-safe hashes of their stable source identities; the independent
   record SHA-256 remains observation provenance so repeated identities can be compared safely.
   A runtime sensor's canonical asset, scope, and activity entity always use the authenticated
   server sensor UUID; the manifest's sender-controlled `sensor.uid` is never persisted.
8. Every canonical evidence locator becomes a stable `runtime-evidence://receipts/...` locator.
   Evidence includes the receipt, sensor, sensor epoch, key/version, schema resolution, batch
   digest, sequence interval, source-observed interval, and server receipt time. It never includes
   the tenant UUID, object key, presigned URL, signature, nonce, token, or raw payload.
9. Inventory, activity, findings, receipt-to-activity links, persisted counts, job completion,
   checkpoint freshness, and cleanup scheduling commit in one PostgreSQL transaction under the
   live job-generation fence. Failure at any stage exposes none of the normalized evidence.
   Exact activity duplicates link the new receipt to the existing immutable event; reusing a
   source event identity with a different digest is a terminal integrity conflict. A stable
   finding identity instead preserves its lifecycle while each changed observation remains in the
   finding timeline. Publication also verifies that every batch run, stable locator, and embedded
   provenance object exactly matches the active immutable receipt before the first write.
10. Each Modal invocation makes exactly one normalization or cleanup attempt. PostgreSQL stores a
    due time with bounded exponential backoff; the reconciler dispatches only due jobs. Cleanup
    uses a separate 600-second lease around a 300-second worker timeout. S3 deletion is idempotent,
    and the object locator is cleared only after the current cleanup generation records success.
11. Current inventory and finding snapshots are monotonic by `(server_received_at, receipt_id)`.
    An older worker may still preserve an immutable activity or finding observation, but it cannot
    overwrite, withdraw, revive, or manufacture current inventory state after a newer coverage
    snapshot has committed.

## Failure and recovery truth

Permanent archive, schema, normalization, object-integrity, receipt-interval, workload-binding,
source-identity, and privacy failures terminalize immediately and queue cleanup. Storage or worker
unavailability is retried up to the job's bounded maximum without consuming multiple attempts in
one invocation. A crash or hard timeout leaves the running lease to expire; the reconciler returns
the job to queued state with backoff or terminally fails an exhausted job and queues cleanup.
Errors persist only one reviewed code and its fixed summary. Source values and exception text are
not stored.

Normalization success deliberately records `evaluation_state=not_requested`, with zero issue and
detection counts. This prevents REG-004 from implying that receipt or parsing is a safety result.
Source health, ordering/loss, normalization coverage, rule applicability, and detections remain
separate product states.

## Verification

The REG-004 gate includes:

- valid OpenShell and runtime-sensor normalization with stable provenance;
- duplicate delivery and duplicate worker dispatch;
- retry, terminal failure, hard-timeout/expired lease recovery, and API-container replacement;
- PostgreSQL generation fencing against a stale writer;
- atomic rollback after injected inventory/activity/finding failures;
- exact workload binding and signed capture-interval enforcement;
- authenticated sensor identity replacing every sender-controlled sensor identity;
- exact-duplicate receipt linkage and divergent source-identity rejection;
- reverse-order finding lifecycle and inventory/prover reconciliation;
- exact receipt run, locator, and provenance validation before atomic writes;
- path escape, link, duplicate member, undeclared file, central-directory, and decompression-bound
  rejection before unbounded archive allocation;
- hosted-profile canaries proving free-form finding and loss content is not persisted;
- checksum/size verification during both receipt and worker download;
- durable cleanup success, retry, generation fencing, and object-locator removal; and
- full Python, PostgreSQL, Ruff, frontend install/build, deployment-graph, and platform-delivery
  gates before a release claim.

Hosted acceptance additionally requires a real isolated Eiger upload through the signed protocol,
worker and API replacement evidence, canonical evidence inspection, object deletion proof, and
confirmation that no Anna identity, customer credential, or customer destination was reachable.
