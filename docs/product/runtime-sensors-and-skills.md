# Runtime sensors and governed Skills

## What this adds

Denali now has two complementary discovery planes:

1. **Runtime sensor evidence** for Linux process execution and network flows normalized to OCSF.
2. **Skill inventory** for repository `SKILL.md` manifests with immutable provenance.

This is the precise customer answer to “why not eBPF or network traffic?”: provider audit logs and
agent traces remain the best source for model, agent, tool, and session semantics. eBPF and flow
telemetry add workload, process, destination, protocol, outcome, and capture-loss evidence where
provider telemetry is absent. Denali combines the planes only through exact identifiers.

## What network telemetry can and cannot prove

| Evidence | Denali may conclude | Denali does not conclude |
| --- | --- | --- |
| Exact container/Pod UID plus a recorded binding | This event belongs to the independently inventoried workload | The workload is safe, approved, or uncompromised |
| Process UID, binary, PID, and parent/source metadata | A process executed or made a connection | The process acted maliciously |
| Exact provider API hostname | A connection to that provider endpoint was observed | A model invocation, prompt, response, or AI intent |
| Destination, port, protocol, action/disposition | Network behavior occurred with the recorded outcome | Payload content hidden by encryption |
| Capture-complete flag and no loss signals | Absence is meaningful for the declared interval and enabled plane | Coverage outside that interval or plane |

Denali deliberately excludes packet payloads, URL query strings, headers, command arguments,
environment variables, prompts, and responses from retained evidence.

## Runtime sensor bundle v1

The importer expects a directory containing `manifest.json` and the referenced JSONL event file.
The producer may be an eBPF system such as Tetragon, a flow system such as Cilium Hubble, or another
sensor, but its output must first be mapped to the supported OCSF subset.

```json
{
  "schema_version": 1,
  "sensor": {
    "uid": "prod-cluster-runtime",
    "name": "Production runtime sensor",
    "type": "hybrid",
    "product_name": "OCSF bridge",
    "product_version": "1.0.0"
  },
  "capture": {
    "source": "ebpf-and-flow-export",
    "started_at": "2026-12-18T12:00:00Z",
    "ended_at": "2026-12-18T12:05:00Z",
    "complete": true,
    "loss_signals": [],
    "planes": ["process", "network"]
  },
  "events": "events.jsonl",
  "workload_bindings": [
    {
      "selector": {
        "container_uid": "container-uid-from-the-event",
        "pod_uid": "pod-uid-from-the-event"
      },
      "asset": {
        "kind": "ai_workload",
        "natural_key": "k8s:production:customer-assistant"
      },
      "display_name": "Customer assistant production workload"
    }
  ]
}
```

Each JSONL record must have a unique `metadata.uid`, an OCSF timestamp, and class UID `1007`,
`4001`, or `4002`. Network records need `dst_endpoint.domain` or `dst_endpoint.ip`. Process records
need `actor.process.name` (or `process.name`). Workload bindings are optional; without one, Denali
retains the observed container/Pod as unresolved rather than inventing inventory identity.

Import into a local Denali database with:

```bash
denali-runtime-sensor-import ./runtime-evidence --dsn "$DENALI_DSN"
```

The result appears in **Supporting resources** as a Runtime sensor, in **Runtime activity** as
metadata-only process/network observations, and in **Sources** as separate process and network
coverage planes.

## Skill inventory

`denali-repo-scan` now discovers `SKILL.md` files in ordinary repository paths and conventional
hidden agent directories. A Skill detail shows its repository revision, exact path, digest,
declared metadata, evidence, governance status, and `defined_in` relationship.

Denali stores the Skill body only as a SHA-256 digest and byte count. It does not execute or retain
the instructions. Declared tools, capabilities, and network destinations are claims from metadata,
not proof of runtime use. A Skill-to-agent `uses` relationship is intentionally absent until an
independent exact declaration or runtime observation exists.

## Production acceptance still required

The automated contract is complete for bounded import, provenance, redaction, loss-aware coverage,
exact workload binding, endpoint classification, and Skill discovery. Before describing this as
continuous production detection, retain a live acceptance record covering sensor deployment,
capture interval, intentional loss test, exact workload join, importer execution, UI evidence, and
sensor teardown. No hosted sensor transport or automatic DaemonSet installation is included in
this increment.
