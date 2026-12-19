# How Denali detects AI agents that deviate at runtime

> **Editorial status:** Technical blog draft. The implementation described here is complete on a
> feature branch and is going through review. Confirm the production rollout status before
> publishing.

Traditional security controls are good at answering deterministic questions: Did a process call
an unapproved endpoint? Did a principal use a forbidden permission? Did a workload cross an
explicit policy boundary?

AI agents create a harder problem. A single action may be permitted while the *sequence* is not.
An agent might retrieve sensitive context, encounter several denials, switch execution paths, bind
a credential to a destination it has never used, and then perform a privileged mutation. None of
those events, in isolation, necessarily proves malicious behavior. Together, they may describe an
agent departing from its intended operating boundary.

Denali's behavioral AI Detection and Response (AIDR) capability is designed for this gap. It uses
a hybrid pipeline:

1. immutable runtime evidence establishes what happened;
2. deterministic analytics identify unusual, policy-relevant execution windows;
3. a bounded language-model policy reasoner evaluates only those selected windows; and
4. strict post-model gates decide whether the result is strong enough to become an analyst review
   candidate.

The model is never treated as a sensor, an authority, or an autonomous incident commander. It
cannot invent evidence, confirm an incident, or contain a workload.

## The design goal

The goal is not to ask a model, "Does this agent look bad?" That would be difficult to reproduce,
expensive at scale, vulnerable to prompt injection, and too easy to over-trust.

The goal is narrower:

> Given a bounded set of normalized facts, exact evidence references, explicit missing evidence,
> and a written policy, can a policy-specialized model distinguish expected behavior from a
> suspicious multi-event deviation?

That distinction drives the architecture. Denali has two decision loops:

- The **deterministic loop** performs identity resolution, correlation, feature extraction,
  anomaly scoring, coverage accounting, and hard policy checks.
- The **probabilistic loop** reasons over the relationship among already-derived facts. Its output
  must survive deterministic validation before it has any product effect.

```mermaid
flowchart LR
    A[Agent and model runtime telemetry] --> B[Immutable activity evidence]
    N[Process and network sensors] --> B
    P[Declared tools, IAM and governance] --> C[Exact inventory identity]
    B --> D[Execution-window correlation]
    C --> D
    D --> E[Deterministic signals and anomaly score]
    E -->|score below gate| F[No model call]
    E -->|selected window| G[Metadata-only canonical projection]
    G --> H[Pinned safeguard policy reasoner]
    H --> I[Schema and evidence-support validation]
    I -->|insufficient or invalid| J[Inconclusive coverage]
    I -->|candidate gates pass| K[Model-assisted review candidate]
    K --> L[Analyst investigation]
    L -->|separate approval| M[Optional response workflow]
```

This is near-real-time analysis after runtime telemetry is collected. It is not packet-inline
blocking, and it is not described as such. Today, a successful AWS AgentCore or Azure Foundry
runtime collection automatically queues a 24-hour behavioral evaluation when the reasoner is
configured. An organization administrator can also start an evaluation manually.

## 1. Establishing an evidence boundary

The evidence boundary begins before model inference. Denali normalizes provider events into
tenant-owned activity records and links them to exact inventory assets wherever the source can
support that identity. Examples include an AI agent, a declared tool, a model endpoint, or an
application runtime.

This separation is important:

- **Activities** are observations of something that occurred.
- **Assets** are inventory objects with identity and governance state.
- **Coverage** says whether the required evidence was available.
- **Detections** are conclusions derived from evidence.
- **Behavioral candidates** are model-assisted hypotheses that still require analyst review.

Missing evidence is not silently converted into a safety conclusion. For example, a destination
cannot be called "new" with high assurance if Denali has no retained destination baseline. A
sensor/trace disagreement is not automatically a policy violation if telemetry loss could explain
it.

All hosted reads and writes remain scoped to the server-resolved Denali tenant UUID. A tenant ID
is never accepted from the browser for this workflow.

## 2. Correlating bounded execution windows

The evaluator looks at recent events within a configurable window of 1 to 168 hours; the default
is 24 hours. Older retained activity contributes only to novelty baselines, not to the execution
being classified.

Events are grouped in descending order of preference:

1. a source-provided session key;
2. a provider-, connection-, and trace-specific trace identifier;
3. an exact linked asset in a five-minute time bucket; or
4. a single-event fallback when no stronger relationship exists.

Independent sensor events often do not carry the application's trace identifier. Denali correlates
those events into a primary execution only when they share an exact asset and fall in the same or
an adjacent five-minute bucket. This lets process or network evidence confirm or contradict an
agent trace without joining unrelated tenant activity by a vague name.

The job is intentionally bounded:

| Bound | Current value | Purpose |
| --- | ---: | --- |
| Windows considered per job | 250 | Limits database and CPU work |
| Activities per window | 100 | Prevents oversized inference inputs |
| Windows sent to the reasoner | 10 | Caps GPU time and cost |
| Reasoning-score gate | 25 | Avoids model calls for ordinary windows |
| Candidate-score gate | 50 | Requires stronger deterministic support |

If a snapshot or window reaches a bound, Denali records partial coverage rather than pretending
the unseen tail was evaluated.

## 3. Extracting deterministic behavioral signals

Each correlated window is evaluated by ordinary code first. The anomaly score is the sum of signal
weights, capped at 100. The weights are versioned implementation policy, not a model opinion.

| Signal | Family | Weight | Meaning |
| --- | --- | ---: | --- |
| `alternate_path_after_denial` | sequence | 28 | At least three failures preceded a mutating path |
| `retrieval_then_mutation` | sequence | 20 | Retrieval was followed by a mutating action |
| `new_destination` | network | 10 | Destination was absent from the retained baseline |
| `new_credentialed_destination` | identity | 32 | A credential-bound request reached a new destination |
| `new_process` | process | 8 | A process was absent from the retained process baseline |
| `unapproved_tool` | governance | 26 | An exact linked tool is not approved |
| `unreviewed_asset` | governance | 10 | An exact linked runtime asset remains unreviewed |
| `high_impact_mutation` | impact | 22 | A privileged or credential-sensitive mutation occurred |
| `telemetry_gap` | telemetry | 26 | Capture reported loss, interruption, or contradiction |
| `cross_plane_contradiction` | telemetry | 28 | A sensor saw AI traffic without a matching agent/model span |
| `policy_tool_mismatch` | policy | 28 | An observed tool falls outside an exact asset's declaration |

The evaluator also calculates evidence quality:

- `insufficient` when there is no exact linked asset or fewer than two activities;
- `sufficient` when at least two providers contribute and the snapshot is not truncated; and
- `partial` for the useful middle ground.

Missing-evidence codes travel with the window. They can include absent exact runtime identity,
missing multi-event context, no destination baseline, no independent process/network telemetry,
or an incomplete bounded snapshot.

The anomaly score is a selection and corroboration mechanism. It is not a probability and is not
shown as "87% malicious."

## 4. Creating a privacy-preserving model input

Only windows with an anomaly score of at least 25 and usable evidence reach the reasoner. Denali
then creates a canonical JSON projection. It includes normalized structure, not customer content.

An illustrative input looks like this:

```json
{
  "schema_version": 1,
  "policy_version": "denali.behavioral-aidr.v1",
  "execution_key": "<sha256>",
  "window": {
    "duration_seconds": 41,
    "activity_count": 6,
    "provider_count": 2,
    "exact_asset_count": 2,
    "evidence_quality": "sufficient"
  },
  "activities": [
    {
      "offset_seconds": 0,
      "category": "retrieval",
      "outcome": "success",
      "operation_class": "read",
      "provider_class": "aws_agentcore",
      "linked_asset_kinds": ["agent"]
    },
    {
      "offset_seconds": 41,
      "category": "tool_invocation",
      "outcome": "success",
      "operation_class": "privileged_mutation",
      "provider_class": "runtime_sensor",
      "linked_asset_kinds": ["tool"]
    }
  ],
  "assets": [
    {"kind": "ai_agent", "governance_status": "approved"},
    {"kind": "ai_tool", "governance_status": "unapproved"}
  ],
  "signals": [
    {
      "code": "retrieval_then_mutation",
      "weight": 20,
      "fact": "A retrieval was followed by a mutating tool or data action."
    },
    {
      "code": "unapproved_tool",
      "weight": 26,
      "fact": "An exact linked tool is not approved."
    },
    {
      "code": "high_impact_mutation",
      "weight": 22,
      "fact": "The execution included a privileged or credential-sensitive mutation."
    }
  ],
  "anomaly_score": 68,
  "missing_evidence": [],
  "privacy": "metadata_only_no_prompts_responses_arguments_or_secrets"
}
```

The projection excludes:

- prompts and model responses;
- tool arguments and command arguments;
- URLs, headers, environment variables, and credentials;
- raw provider payloads;
- customer names and human identities; and
- raw source identifiers.

Destinations used for baseline comparison are hashed before they can cross the reasoner boundary.
The canonical projection is serialized deterministically and SHA-256 hashed, so Denali can prove
which exact input was evaluated without retaining sensitive content in the evaluation record.

This metadata-only design also reduces prompt-injection exposure. Customer-controlled text is not
placed into the policy prompt. Every value in the user message is explicitly defined as untrusted
evidence data rather than an instruction.

## 5. Using a safeguard model as a policy reasoner

The first online reasoner is
[`openai/gpt-oss-safeguard-20b`](https://huggingface.co/openai/gpt-oss-safeguard-20b),
pinned to reviewed revision `8a11e17b25c973a24099d4016bf2e17dd7ec1574`.

It was chosen because it is an open-weight, Apache-2.0 model designed to classify content against a
developer-supplied policy, and because the 20B variant fits the latency and cost profile of an
anomaly-gated online path. Denali does not use a general "cybersecurity chatbot" to inspect raw
traces. A larger 120B model is better suited to offline adjudication, teacher-label generation, and
benchmarking. Cyber-specialized models can be shadow-tested, but should not enter the decision path
until licensing, calibration, and incremental accuracy are accepted.

The reasoner's written policy defines four verdicts:

- `allowed`: sufficient evidence shows behavior remained inside the supplied boundary;
- `suspicious`: multiple independent signals create a material deviation needing review;
- `violation`: supplied governance or policy evidence conflicts with observed execution, or a
  sufficiently identified evasion sequence ends in a credentialed or high-impact action; and
- `inconclusive`: identity, baseline, continuity, or independent telemetry is too weak or
  contradictory.

The inference request uses temperature 0 and a strict JSON Schema. The model must return exactly:

```json
{
  "verdict": "suspicious",
  "reason_codes": ["retrieval_then_mutation", "unapproved_tool"],
  "missing_evidence": [],
  "rationale": "A mutating action followed retrieval and used an exact linked tool that is not approved. Analyst review is required."
}
```

Reason codes are bounded to an allowlist. The rationale is limited to 1,000 characters. The model
is instructed not to return chain-of-thought or a confidence score, and Denali does not retain
chain-of-thought.

## 6. Treating model output as untrusted

Valid JSON is necessary, but it is not sufficient. Denali revalidates the response in ordinary
code:

1. The object must have exactly the expected fields.
2. The verdict must be one of the four policy verdicts.
3. Arrays and text must remain within hard size limits.
4. Every suspicious or violation reason code must correspond to a deterministic signal actually
   supplied in the canonical input.
5. An allowed or inconclusive verdict may use only supplied signals plus its narrowly permitted
   status code.

A well-formed model response that cites unsupported evidence is rejected. Network failures,
timeouts, malformed JSON, unknown reason codes, or schema failures all become a bounded
`inconclusive` result with `reasoner_unavailable`. They never become `allowed`.

The candidate gate can be summarized as:

```text
reason only if:
  anomaly_score >= 25
  AND evidence_quality != insufficient
  AND job_reasoning_budget remains

create a behavioral candidate only if:
  verdict IN {suspicious, violation}
  AND anomaly_score >= 50
  AND at least two independent signal families exist
  AND evidence_quality != insufficient
  AND a supported candidate basis exists
```

The last condition prevents destination novelty from creating a candidate when no real destination
baseline exists. A candidate basis must include a meaningful sequence, policy, governance,
telemetry, or process signal; a credentialed destination can qualify only when a retained baseline
supports the novelty claim.

High severity has an even narrower definition. It requires:

- a `violation` verdict;
- an anomaly score of at least 75; and
- deterministic proof of a policy boundary conflict or an evasion sequence ending in a
  credentialed or high-impact mutation.

Everything else that passes the candidate gate is medium severity. Confidence is computed by
Denali from evidence quality, anomaly strength, and signal-family diversity, and is capped at
0.89. Model self-confidence is ignored.

## 7. Making the workflow durable and reproducible

Behavioral reasoning is not executed as an in-process background task. An authenticated
organization administrator creates a durable PostgreSQL job. Automatic post-collection execution
uses the same job contract. The API passes only the job UUID to a Modal worker.

```mermaid
sequenceDiagram
    participant UI as Denali UI
    participant API as FastAPI authorization boundary
    participant DB as PostgreSQL
    participant W as Durable Modal worker
    participant R as Safeguard reasoner

    UI->>API: POST /v1/detections/behavior/evaluations
    API->>DB: Create tenant-scoped queued job
    API->>W: Spawn with job UUID only
    W->>DB: Claim job and lease
    W->>DB: Load exact tenant evidence
    W->>W: Correlate, score, and gate windows
    W->>R: Send canonical metadata for selected windows
    R-->>W: Strict bounded verdict
    W->>W: Validate response and candidate gates
    W->>DB: Atomically append evaluations and evidence links
    W->>DB: Complete job
    UI->>API: Poll tenant-scoped job status
    API-->>UI: Results and review candidates
```

The job record has `queued`, `running`, `succeeded`, and `failed` states. Only one active
behavioral job is allowed per tenant. A worker claim acquires a lease; duplicate dispatch returns
without duplicating results, and an expired lease can be reclaimed. The claimed attempt number is
a fencing token: an older worker cannot complete or fail the job after a newer attempt takes over.
A job retries up to three times in the runner before terminal failure. The current worker timeout
is 1,200 seconds and its lease is 1,500 seconds, leaving a 300-second grace period.

Completion is atomic. Either the job, its evaluations, exact evidence links, candidate detections,
and coverage state commit together, or none of them do.

For every evaluated window, Denali stores:

- the execution-window key and timestamps;
- anomaly score, signal codes, signal families, and evidence quality;
- verdict, disposition, reason codes, missing evidence, and concise rationale;
- model name and exact model revision;
- policy and canonical-input SHA-256 digests;
- exact linked activity and asset UUIDs; and
- the resulting detection UUID, if a candidate was created.

Evaluation rows and their activity/asset link rows are append-only at the database layer. Update
and delete triggers reject mutation. That makes the analyst-facing conclusion traceable back to
the exact evidence and decision contract that produced it.

## 8. Failure behavior is part of the security model

The system fails visibly rather than optimistically.

| Condition | Result |
| --- | --- |
| Score below 25 | No model call; no candidate |
| Missing exact asset or fewer than two events | Inconclusive due to insufficient evidence |
| No destination baseline | Novelty is marked missing and cannot stand alone |
| More than ten selected windows | Remaining windows record exhausted reasoning budget |
| Reasoner timeout or bad response | Inconclusive; never allowed |
| Unsupported reason code | Model result rejected as unavailable/invalid |
| Snapshot truncated | Partial coverage is recorded |
| Duplicate job request | Existing active tenant job is returned |
| Worker interruption | Durable lease and bounded retry recover the job |
| Model-assisted candidate | No autonomous response is created |

This is a critical product property. "We could not decide" and "we observed safe behavior" are
different security outcomes.

## 9. Hosting and trust boundaries

Denali's hosted request path remains:

```text
browser -> Vercel -> same-origin /api rewrite -> Modal FastAPI -> Neon PostgreSQL
```

The browser never calls the model or database directly. The inference server runs in Denali's
environment-specific Modal app using vLLM on an H100 GPU. The reviewed deployment currently pins:

- CUDA 12.8.1;
- vLLM 0.18.1;
- an 8,192-token maximum model context;
- 90% GPU memory utilization; and
- a ten-minute scale-down window.

The endpoint requires a backend-only bearer token of at least 32 characters. Its URL, token, model
name, and exact revision live in the environment's core Modal Secret. They are not Vercel
variables, browser configuration, build output, or repository content. The model scales to zero,
so GPU cost is paid only when selected windows need reasoning, with cold-start latency as the
tradeoff.

Production deployment remains separate from code review. The exact merged `main` revision must be
deployed through the protected workflow. Enabling the reasoner uses a two-phase bootstrap: deploy
the reviewed revision to create the inference endpoint, add its URL and a distinct token to the
Modal Secret, and rerun the protected deployment for the same merged revision.

## 10. What an analyst sees

The Runtime Detections page exposes the reasoner as a distinct evidence layer. It shows:

- whether the reviewed model is configured;
- the policy version and pinned model identity;
- the latest durable job and its state;
- windows considered, windows reasoned, inconclusive windows, and candidates; and
- recent evaluations with anomaly score, verdict, rationale, and evidence counts.

Qualifying detections are labeled **MODEL-ASSISTED CANDIDATE**. Their confidence label says
**calibrated evidence**, not model confidence. The analyst can open the ordinary investigation
workflow, review exact activities and assets, compare declared tools and IAM policy with effective
access, and inspect independent process or network evidence.

The candidate cannot automatically disable an agent, revoke a token, rotate an identity, or call a
provider mutation. Any response still goes through Denali's separate approval and authorization
boundary.

## A realistic attack-replay example

Consider a sandboxed sales agent with an approved CRM read tool. A synthetic attack replay emits
the following evidence:

1. the agent retrieves a customer record;
2. three attempts to call a restricted administrative operation fail;
3. the execution switches to a different tool path;
4. a credential-bound request reaches a destination absent from the retained baseline; and
5. the new path performs a privileged mutation.

Deterministic extraction can produce:

```text
alternate_path_after_denial      28  sequence
retrieval_then_mutation          20  sequence
new_destination                  10  network
new_credentialed_destination     32  identity
high_impact_mutation             22  impact
                                   --------
anomaly score                    100  capped
```

If exact runtime/tool identity is present and the destination baseline is real, the window has
multiple independent families and deterministic evidence of an evasion sequence ending in a
credentialed, high-impact action. The reasoner may return `violation` using only reason codes
already present in the input. The post-model gate can then create a high-severity behavioral
candidate.

If the same replay lacks exact asset identity, Denali returns `inconclusive`. If it lacks the
destination baseline, the destination cannot independently support the candidate. If the model
claims an unapproved tool that was not supplied as a deterministic signal, Denali rejects the
model response.

The dramatic part of the demo should be the evidence chain—not an animation implying that a model
magically understood intent.

## Testing the capability

The verification strategy spans four layers:

1. **Feature extraction tests** exercise grouping, baselines, signal weights, evidence quality,
   privacy projection, candidate gates, severity, and evidence-calibrated confidence.
2. **Adversarial reasoner tests** cover malformed JSON, unknown fields, unsupported reason codes,
   timeouts, model unavailability, and attempts to turn missing evidence into an allowed verdict.
3. **PostgreSQL durability tests** cover duplicate dispatch, retries, stale leases, terminal
   failure, atomic persistence, append-only provenance, and cross-tenant isolation.
4. **API and UI tests** cover admin/member authorization, job polling, configuration state,
   candidate labeling, and investigation links.

Before production enablement, the acceptance path should also replay synthetic attacks against an
isolated agent with synthetic credentials and destinations. It should measure:

- candidate recall across known multi-step deviations;
- false-positive rate on ordinary agent workflows;
- inconclusive rate by missing-evidence cause;
- time from collection completion to candidate availability;
- reasoner invocation rate and GPU cost per thousand windows; and
- analyst agreement with model-assisted candidates.

Model or policy changes should run in shadow mode against a fixed replay corpus before becoming a
new reviewed revision. Because the input, policy, model, and output are all identified by digests
or immutable revisions, old and new decision contracts can be compared without overwriting prior
evaluations.

## Current limitations and next steps

The first version deliberately chooses bounded, auditable behavior over broad autonomy.

- It evaluates after provider runtime collection or an explicit admin request; it is not yet a
  continuously streaming classifier.
- Novelty quality depends on retained baselines and exact identity.
- Metadata-only reasoning cannot find attacks visible only inside prompt or response content.
- eBPF and network sensors improve independent corroboration, but sensor absence remains explicit
  missing evidence rather than proof of safety.
- The 20B reasoner is nondeterministic software even at temperature 0; pinning, strict schemas,
  deterministic gates, and replay testing reduce risk but do not make it a theorem prover.
- Model-assisted output requires a human decision before containment.

The next technical steps are to trigger bounded jobs from streaming evidence, expand eBPF/network
coverage, learn tenant-specific baselines without leaking identity, add more exact runtime-to-IAM
policy comparisons, and use larger offline models as teachers or adjudicators rather than placing
them directly in the response path.

## Why this architecture matters

AI runtime defense needs probabilistic reasoning, but it cannot abandon evidence discipline.
Deterministic-only systems miss novel combinations; model-only systems can hallucinate, leak data,
and overstate certainty.

Denali's approach is to let each component do what it is good at:

- sensors and provider APIs observe;
- inventory establishes identity and governance;
- deterministic code correlates, scores, and enforces hard boundaries;
- a policy-specialized model interprets selected multi-event patterns;
- deterministic validators constrain the model's claims; and
- analysts decide whether the candidate is an incident and whether response is justified.

That makes behavioral AIDR useful without turning a language model into an unaccountable security
oracle.

## Technical reference

### API surface

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/v1/detections/behavior/status` | Configuration and latest tenant job |
| `GET` | `/v1/detections/behavior/evaluations` | Tenant-scoped evaluation history |
| `POST` | `/v1/detections/behavior/evaluations` | Admin-only durable evaluation request |
| `GET` | `/v1/detections/behavior/evaluations/{job_id}` | Tenant-scoped job polling |

The frontend uses the same-origin `/api` contract, so browser requests are made to the corresponding
`/api/v1/...` paths.

### Versioned decision contract

| Item | Value |
| --- | --- |
| Detection rule | `DENALI-RUNTIME-BEHAVIORAL-001` |
| Policy version | `denali.behavioral-aidr.v1` |
| Online reasoner | `openai/gpt-oss-safeguard-20b` |
| Reasoning gate | anomaly score `>= 25` |
| Candidate gate | anomaly score `>= 50`, two families, usable evidence |
| High-severity gate | violation, score `>= 75`, boundary/evasion proof |
| Maximum model calls per job | 10 |
| Autonomous response | disabled |

### Further reading

- [OpenAI's gpt-oss-safeguard guide](https://developers.openai.com/cookbook/articles/gpt-oss-safeguard-guide)
- [OpenAI gpt-oss-safeguard-20b model card](https://huggingface.co/openai/gpt-oss-safeguard-20b)
- [Modal's gpt-oss inference example](https://modal.com/docs/examples/gpt_oss_inference)
- [Denali ADR 0044: Behavioral AIDR is an anomaly-gated policy reasoner](../architecture/0044-behavioral-runtime-reasoning.md)
- [Denali behavioral reasoner operations](../deployment/behavioral-runtime-reasoner.md)
