# Eiger hosted acceptance blocker — 2026-12-21

## Gate

P0-005 requires an authenticated, isolated Eiger Organization and a separately controlled signed
negative harness. The validation must not reach Anna, a customer tenant, HubSpot, Microsoft Graph,
or a production provider connection.

## Blocking fact

The Agent Beacon activation was verified and protected-deployed, but the operator session used for
this release had no available authenticated browser control surface. No production enrollment token
was created, retained, or exposed, and no alternate tenant selector or credential path was used.
Without an administrator-created, server-resolved Eiger enrollment, a hosted positive/negative run
would either be unauthenticated or would require fabricating/bypassing the production identity
boundary. Neither is acceptable evidence.

The release therefore stopped at `deployed`. It did not send Eiger, Anna, customer, HubSpot,
Microsoft Graph, or production-provider activity and did not create a hosted acceptance record.

## Owner and next review

- Owner role: Security validation owner.
- Required collaborator: authenticated Eiger Organization administrator.
- Next review date: 2026-12-22 UTC, or earlier when the authenticated production browser control
  surface is available.
- Next action: create one tenant-implicit `agent_beacon` enrollment in the isolated Eiger
  Organization, execute the ADR 0048 matrix, disable/delete the test sensor, verify cleanup and
  retained history, and attach exact redacted evidence to a dated acceptance record.

This blocker record is not an acceptance artifact and does not turn missing evidence into a pass.
