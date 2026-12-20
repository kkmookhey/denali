# Runtime evidence evaluation

REG-005 durably chains canonical runtime evidence into Denali's existing deterministic detection,
issue, and reviewed behavioral-reasoning engines. This is an internal worker contract. It adds no
browser route, sensor field, CLI command, MCP tool, provider permission, or response authority.

## State and transaction boundaries

```text
accepted receipt
  -> normalization job
       one transaction:
         canonical inventory/activity/findings + exact receipt links
         normalization succeeded + evaluation queued + cleanup queued
  -> evaluation job
       one transaction:
         deterministic detection rules
         dependent issue rules
         rule coverage + exact evidence links
         evaluation succeeded + normalization result projection
         optional source-bound behavior job (or explicit unsupported coverage)
  -> behavioral job, independently leased
       append-only model provenance + optional review candidate
  -> analyst review / existing approval-gated response plane
```

An acknowledgement proves only a durable receipt. Normalization proves bounded canonical parsing.
Evaluation proves that the current tenant snapshot was evaluated under the recorded rule coverage.
It does not prove that every tenant-wide conclusion was caused by the triggering receipt. A
conclusion belongs to that receipt only when its exact activity or evidence link proves it.

`runtime_evidence_evaluation_job` has one row per exact normalization/receipt pair. PostgreSQL
enforces the three-column tenant, normalization-job, and receipt relationship, so two same-tenant
receipts cannot be mixed. The job stores only bounded counters, closed coverage/error states, and
timestamps. It never stores source payloads, prompts, model responses, arbitrary exception text,
object locations, credentials, or authorization material.

The evaluation worker resolves tenant and receipt from the durable UUID. It claims one attempt,
takes the tenant evidence advisory lock, and invokes the existing detection engine before the
issue engine on the same PostgreSQL connection. Nested repository transactions are savepoints
inside the outer fenced publication transaction. Any exception rolls back detections, issues,
links, rule coverage, and job completion together.

## Delivery and retry semantics

The system guarantees at-least-once dispatch and effectively-once committed conclusions, not
exactly-once process execution:

- normalization commits the evaluation outbox row atomically with canonical evidence;
- the one-minute reconciler dispatches due normalization, evaluation, behavioral, and cleanup
  UUIDs and recovers a lost API container or Modal spawn response;
- every worker invocation consumes at most one attempt;
- a 1,200-second evaluation timeout is shorter than its 1,500-second database lease;
- retryable failure uses bounded exponential backoff and a closed, non-sensitive error code;
- an expired lease is requeued or terminalized by the reconciler;
- attempt count plus live lease fences completion and failure from stale writers; and
- stable detection/issue correlation keys prevent duplicate conclusions on recomputation.

`evaluation_state` on the normalization result is a projection for lag/status display:

| Projection | Meaning |
| --- | --- |
| `queued` | Durable evaluation exists and is due now or after backoff. |
| `running` | One fenced worker owns the current lease. |
| `complete` | Deterministic and issue evaluation committed with complete rule coverage. |
| `partial` | Evaluation committed, but one or more rule domains are partial, unknown, failed, or unsupported. |
| `failed` | Bounded worker attempts were exhausted; no failed-attempt conclusions committed. |

Normalization remains succeeded when downstream evaluation fails. Missing evaluation is never a
clean safety result.

## Behavioral reasoner boundary

Deterministic evaluation commits before inference. When hosted reasoning is configured, the
evaluation transaction creates one `runtime_behavior_job` bound by a composite tenant foreign key
to its source evaluation. The rolling-deployment-compatible active-job index permits one active
behavior job per tenant, so another receipt becomes a durable `pending` successor instead of being
silently attached to the older job. The reconciler materializes that exact successor when the
active slot is free.

Behavioral states distinguish mechanical execution from semantic coverage:

- `unsupported`: the reviewed reasoner is not configured;
- `unavailable`: a configured adapter returned no valid reviewed result;
- `inconclusive`: bounded evidence did not support a verdict;
- `abstained`: no eligible bounded execution window was selected;
- `failed`: the durable worker exhausted its attempts; and
- `complete`: reviewed inference completed, while any candidate still requires analyst review.

Inference receives only the existing metadata allowlist. Append-only evaluations preserve model,
revision, policy digest, input digest, reason codes, exact activities/assets, and candidate link.
The reasoner cannot establish identity, manufacture evidence, resolve a deterministic conclusion,
or authorize containment.

## Verification and operations

Required PostgreSQL proofs cover:

- atomic normalization plus evaluation enqueue and rollback;
- composite tenant/normalization/receipt enforcement;
- detection-before-issue publication in one transaction;
- failure between stages followed by duplicate-safe retry;
- duplicate dispatch, lost dispatch, worker/API replacement, timeout, backoff, stale lease,
  exhausted lease, and stale completion;
- tenant-scoped status and claim-by-UUID-only execution;
- exact source-bound reasoner succession across two receipts;
- unconfigured, unavailable, inconclusive, abstained, and terminal-failure coverage; and
- no model-only candidate response authority.

Operational logs may contain structured tenant, receipt, normalization, evaluation, behavioral,
and cleanup identifiers plus closed error codes. They must not contain tokens, signatures, object
keys, DSNs, prompts, results, raw arguments, provider payloads, or customer evidence.

Merge, deployment, and hosted acceptance are separate states. Hosted acceptance still requires a
signed isolated Eiger receipt, replacement/retry evidence, canonical IDs, evaluation latency,
transient-object cleanup, and proof that Anna, customer credentials, and customer destinations were
unreachable.
