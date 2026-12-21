# Agent Beacon activation deployment — 2026-12-21

## Result

MESH-003 Release B is **deployed, not accepted**.

The protected production workflow deployed current `main` revision
`bfa70721d8f521b114c94e8d5a9c148d7de5d902` to the `denali-prod` environment and
`denali-production` Modal app. That revision contains the Agent Beacon activation merged in
[PR 185](https://github.com/transilienceai/denali/pull/185) at
`9d5301e96c21c60dab7af45a1d990e3e81632f25` and the deterministic release-test correction merged
in [PR 186](https://github.com/transilienceai/denali/pull/186).

Protected workflow:
[run 50752859867](https://github.com/transilienceai/denali/actions/runs/50752859867)

## Deployment evidence

- Exact-current-`main` guard: passed.
- Python dependency install, Ruff, complete pytest suite, Python compilation, npm clean install,
  and production web build: passed in the protected verify job.
- Modal production deployment: passed.
- Same-origin `GET /api/healthz`: returned `status=ready`, `execution_mode=active`, environment
  `denali-prod`, app `denali-production`, and exact revision `bfa70721d8f521b114c94e8d5a9c148d7de5d902`.
- No production configuration names or secret values changed in Release B.
- No migration was added in Release B; migration 040 was already protected-deployed with Release A.

The first automatic workflow for Agent Beacon merge `9d5301e` stopped before deployment because a
PostgreSQL test generated 120 writes across a real one-minute boundary. Production behavior did
not fail and no deployment occurred. PR 186 removed the test's wall-clock assumption while
preserving assertions for concurrent capacity, authenticated rate accounting, nonce behavior, and
rate rejection. The corrective workflow then verified and deployed the combined exact `main`
revision above.

## Activated product boundary

- An authenticated Organization administrator can request an `agent_beacon` runtime-evidence
  enrollment through the existing tenant-implicit API and browser workflow.
- A member remains read-only and cannot create or mutate the source.
- The one-time token is not placed in the generated command and the browser clears it when the
  result is dismissed.
- The package-local sender is installed from the immutable Release A source archive and verified
  SHA-256 documented in the hosted sender runbook; no public PyPI package is claimed.
- The adapter projects customer-managed Beacon JSONL into the closed metadata-only profile before
  spooling or transmission. It does not install, fork, or replace Beacon collectors.
- No CLI, MCP, provider grant, or live-response authority was added.

## Acceptance not performed

This record does not claim that a live Agent Beacon source was enrolled or that production
evidence was accepted. No enrollment token was created during this deployment record and no Eiger,
Anna, customer, HubSpot, Microsoft Graph, or production-provider activity was sent.

The isolated Eiger positive/negative matrix in
[ADR 0048](../architecture/0048-agent-beacon-metadata-profile-and-rollout.md) remains open. It must
cover identity lifecycle and rejection, upstream compatibility, privacy/provenance, bounds,
ordering/loss/contradiction, replacement and durable retry behavior, exactly-once effects,
coverage, payload cleanup, disable/delete, retained history, and proof that no raw or customer
content reached Denali.

## Rollback boundary

If activation must be closed, first remove the browser creation option and enrollment writer,
disable or revoke Agent Beacon sensors, stop senders, allow accepted durable work and object cleanup
to converge, and verify retained health. Application rollback must use the Agent-Beacon-aware
Release A compatibility revision; do not run pre-migration code while Agent Beacon rows or retained
evidence exist.

