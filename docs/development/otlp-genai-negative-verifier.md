# OTLP GenAI development negative verifier

Status: internal development evidence utility. It does not establish MESH-002 hosted acceptance,
make OTLP a production-accepted source, or replace the isolated Eiger source matrix.

`scripts/verify_runtime_evidence_negative.py` exercises Denali's signed OTLP receiver with a fixed
negative matrix that the positive metadata-recipe sender cannot generate. The verifier is kept
separate from the positive sender so no unsafe flag, arbitrary payload mode, or alternate routing
surface enters normal instrumentation.

## Safety boundary

The verifier fails before opening a network connection unless all of these are true:

- the loaded identity is an `otlp_genai` sensor;
- the identity origin is loopback HTTP or the exact reviewed
  `https://denali-dev.transilience.cloud` development origin;
- the identity environment is compatible with that destination;
- no production Modal, Denali, or Vercel deployment marker is present;
- `--expected-sensor-id` exactly matches the enrolled identity; and
- `--acknowledge DEDICATED-OTLP-NEGATIVE-SENSOR` is supplied.

The state directory must belong to a dedicated disposable negative-test sensor. Never reuse the
positive Eiger sender, an Agent Beacon sensor, a customer sensor, or any Anna/customer integration.
The verifier accepts no tenant, Organization, source, epoch, destination, URL, path, header, body,
or canary argument. Tenant, source, active key, and epoch remain server-resolved.

The verifier creates bounded development state: admitted empty requests charge the durable wire
counter and nonce ledger, authentication failures may increment sanitized rejection health, and
the fixed malformed request creates or replays one rejected ingress attempt at the verifier's
reserved sequence. It creates no positive runtime projection. Delete or disable the dedicated
sensor through the normal administrator lifecycle after evidence is reviewed.

## Enrollment and execution

Create a distinct `otlp_genai` enrollment in the isolated development Organization. On the
controlled Linux host, enroll into a new owner-only directory using the one-time token prompt:

```bash
install -d -m 0700 /var/lib/denali/otlp-negative
denali-otlp-genai-sender \
  --state-dir /var/lib/denali/otlp-negative \
  enroll --origin https://denali-dev.transilience.cloud
```

Record the returned sensor ID, then run the verifier from the exact reviewed Denali checkout. The
evidence destination must not already exist:

```bash
python3 scripts/verify_runtime_evidence_negative.py \
  --state-dir /var/lib/denali/otlp-negative \
  --expected-sensor-id 00000000-0000-4000-8000-000000000000 \
  --evidence-out /var/lib/denali/otlp-negative-evidence.json \
  --acknowledge DEDICATED-OTLP-NEGATIVE-SENSOR
```

Replace only the example sensor ID. A successful command prints the fixed
`negative_verifier_passed` marker and exits zero. A preflight, transport, or assertion failure
prints only a bounded local case/error code and exits two. It never prints response bodies,
authorization headers, signatures, private keys, nonces, enrollment tokens, presigned URLs,
Protobuf, or the non-echo canary.

The evidence file is created with mode `0600`, is never overwritten, and contains only the run
identifier/time, target class, sensor identifiers, fixed case names, expected/observed status
codes, outcomes, and `acceptance_claim: none`. It contains no raw request or response material.

## Fixed matrix

| Case | Required observation |
| --- | --- |
| Valid empty baseline | `200`, empty Protobuf response, no receipt or job |
| Same-nonce replay | first request `200`; exact replay `401 sensor_auth_failed` |
| Tampered signature | `401 sensor_auth_failed` |
| Expired signature | `401 sensor_auth_failed` |
| Wrong environment binding | `401 sensor_auth_failed` |
| Wrong source binding | `401 sensor_auth_failed` |
| Body digest mismatch | `401 sensor_auth_failed` |
| Tenant query selector | `400 invalid_request_binding` |
| Unsupported schema | `400 invalid_request_binding` |
| Unsupported media type | `415 unsupported_media_type` |
| Malformed Protobuf with fixed canary | `400 invalid_payload`, with no canary echo |

Every response must also carry `Cache-Control: no-store`; negative responses must not carry a
receipt or job identifier. The runner stops on the first discrepancy and writes only partial,
redacted evidence.

## What this does not prove

This utility is a development transport/authentication proof. It does not prove:

- real Eiger instrumentation emitting the approved metadata recipe;
- two-Organization or cross-tenant isolation;
- content exclusion from every durable store and operator surface;
- rate, request-size, active-attempt, or deployment-capacity boundaries;
- API/worker replacement, retry, timeout, stale-lease, or exactly-once committed effects;
- object cleanup, sensor disable/delete, or retained receipt history; or
- correlation into the five required Eiger detections and investigation path.

Those remain operator-controlled hosted acceptance items in ADR 0046, ADR 0047, and the runtime
security capability ledger. Do not relabel this verifier's evidence as hosted acceptance.
