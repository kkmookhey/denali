# Behavioral runtime reasoner operations

Denali hosts `openai/gpt-oss-safeguard-20b` in the existing environment-specific Modal app. The
browser and Vercel never call the model. Only the durable Modal worker sends the canonical
metadata-only projection to the authenticated vLLM endpoint.

## Backend-only configuration

Add these values to the environment's existing core Modal Secret (`denali-dev` in development,
`custom-secret` in production):

- `DENALI_BEHAVIOR_REASONER_URL`: the environment-local URL of
  `behavioral_reasoner_server`, without `/v1/chat/completions`;
- `DENALI_BEHAVIOR_REASONER_TOKEN`: a randomly generated bearer token of at least 32 characters;
- `DENALI_BEHAVIOR_REASONER_MODEL=openai/gpt-oss-safeguard-20b`;
- `DENALI_BEHAVIOR_REASONER_REVISION=8a11e17b25c973a24099d4016bf2e17dd7ec1574`; and
- optionally `DENALI_BEHAVIOR_REASONER_TIMEOUT_SECONDS` between 5 and 180 (default 90).

The current release accepts only that reviewed model name and a full 40-character commit revision.
An incomplete or altered configuration reports `configured=false`, does not enqueue automatic
analysis, and terminalizes an already-committed job with a sanitized configuration error.

Do not add these values to Vercel, a `VITE_*` variable, GitHub Actions output, logs, screenshots, or
the repository. Development and production require distinct bearer tokens and endpoints.

Deploy the exact reviewed revision once to create the model server, read its URL from the Modal
deployment output/dashboard, update the Modal Secret, then manually rerun the protected deployment
workflow for the same exact merged SHA. This Secret-only redeploy is the documented two-phase
bootstrap; it does not authorize an unmerged revision.

## Acceptance

After migrations and deployment:

1. Confirm `/api/v1/detections/behavior/status` reports `configured=true`, the pinned model and
   revision, `privacy_mode=metadata_only`, and `autonomous_response_allowed=false`.
2. Use the Detections page as an organization administrator to start a 24-hour evaluation.
3. Confirm a duplicate request returns the same active job and does not start a second worker.
4. Run the Eiger attack replay with synthetic, non-customer credentials and destinations.
5. Confirm the evaluation retains exact activity/asset counts, input/policy digests, signals,
   missing evidence, and a concise rationale without prompt, response, argument, secret, or raw
   payload content.
6. Confirm a qualifying result appears as `MODEL-ASSISTED CANDIDATE` and opens the ordinary Denali
   investigation workflow.
7. Stop the reasoner endpoint temporarily and confirm the next selected window is inconclusive,
   deterministic detection evaluation still runs, and no response request is created.

Record the development acceptance before requesting production approval. Production acceptance
must use the protected workflow and the exact merged `main` SHA.
