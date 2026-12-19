# Behavioral runtime reasoner operations

Denali hosts `openai/gpt-oss-safeguard-20b` in the existing environment-specific Modal app. The
browser and Vercel never call the model. Only the durable Modal worker sends the canonical
metadata-only projection across a private Modal function call. The GPU class starts vLLM on
container-local `127.0.0.1`; there is no reasoner web endpoint.

## Pinned runtime configuration

The reviewed deployment pins these values in code:

- model `openai/gpt-oss-safeguard-20b`;
- revision `8a11e17b25c973a24099d4016bf2e17dd7ec1574`;
- vLLM `0.18.1` on one H100;
- 8,192 maximum model tokens and 90-second inference timeout; and
- ten-minute idle scale-down.

The runtime creates a random container-local vLLM bearer token at startup. The token and localhost
port never leave the GPU container and are not stored in Modal Secrets, Vercel, GitHub, Neon, logs,
or the repository. The worker-to-GPU boundary is a typed Modal method, not HTTP ingress. Modal's
production ban on unauthenticated URLs therefore remains intact.

Do not create or publish a model URL, copy the API ingress proxy credentials into a runtime Secret,
or relax the Modal environment's endpoint policy. A model or revision change requires an ordinary
reviewed PR, exact-main deployment, calibration evidence, and replay acceptance.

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
