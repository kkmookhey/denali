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
5. ZIP extraction rejects absolute or parent paths, backslashes, links, special files, encryption,
   unsupported compression, case-insensitive duplicate paths, more than 10,000 members, paths over
   1,024 bytes or 32 components, a member over 250 MiB, or total expansion over 300 MiB.
6. The manifest may reference only the reviewed OpenShell artifacts or runtime-sensor event file.
   An undeclared file is a terminal privacy-boundary violation. Raw archive bytes remain transient.
7. The existing OpenShell or runtime-sensor connector normalizes the extracted bundle. Prompts,
   responses, command arguments, environment variables, URLs, headers, packet bodies, credentials,
   tokens, and arbitrary event content are not persisted by those metadata allowlists.
8. Every canonical evidence locator becomes a stable `runtime-evidence://receipts/...` locator.
   Evidence includes the receipt, sensor, sensor epoch, key/version, schema resolution, batch
   digest, sequence interval, source-observed interval, and server receipt time. It never includes
   the tenant UUID, object key, presigned URL, signature, nonce, token, or raw payload.
9. Inventory, activity, and findings use a receipt-stable run ID and sensor-epoch connection ID.
   Each transaction locks and validates the live job generation before writing. A stale worker
   cannot commit after a newer attempt claims the job; a retry replays the same idempotent run and
   source identities.
10. Fenced completion records bounded counts and coverage, updates sensor normalization freshness,
    and creates one durable cleanup job. Cleanup uses a separate 600-second lease around a
    300-second worker timeout. S3 deletion is idempotent, and the object locator is cleared only
    after the current cleanup generation records success.

## Failure and recovery truth

Permanent archive, schema, normalization, and privacy failures terminalize immediately and queue
cleanup. Storage or worker unavailability is retried up to the job's bounded maximum. A crash or
hard timeout leaves the running lease to expire; the reconciler returns the job to queued state or
terminally fails an exhausted job and queues cleanup. Errors persist only one of the reviewed
codes and its fixed summary. Source values and exception text are not stored.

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
- path escape, link, duplicate member, undeclared file, and decompression-bound rejection;
- checksum/size verification during both receipt and worker download;
- durable cleanup success, retry, generation fencing, and object-locator removal; and
- full Python, PostgreSQL, Ruff, frontend install/build, deployment-graph, and platform-delivery
  gates before a release claim.

Hosted acceptance additionally requires a real isolated Eiger upload through the signed protocol,
worker and API replacement evidence, canonical evidence inspection, object deletion proof, and
confirmation that no Anna identity, customer credential, or customer destination was reachable.
