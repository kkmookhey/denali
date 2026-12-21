import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, test } from "node:test";
import { api, configureApiTokenProvider } from "../src/api.ts";

const originalFetch = globalThis.fetch;
afterEach(() => {
  configureApiTokenProvider(async () => null);
  globalThis.fetch = originalFetch;
});

test("behavioral runtime calls stay same-origin and use a bounded server-owned request", async () => {
  const requests: Array<{ url: string; init?: RequestInit }> = [];
  globalThis.fetch = async (input, init) => {
    requests.push({ url: String(input), init });
    return new Response(JSON.stringify({
      id: "job-1", state: "queued", created: true, items: [], configured: true,
      model: "openai/gpt-oss-safeguard-20b", model_revision: "pinned",
      policy_version: "denali.behavioral-aidr.v1", privacy_mode: "metadata_only",
      autonomous_response_allowed: false, latest_job: null,
    }), { status: 200, headers: { "Content-Type": "application/json" } });
  };
  configureApiTokenProvider(async () => "organization-session");

  await api.behavioralRuntimeStatus();
  await api.behavioralRuntimeEvaluations();
  await api.startBehavioralRuntimeEvaluation(24);
  await api.behavioralRuntimeJob("job/id");

  assert.deepEqual(requests.map((item) => item.url), [
    "/api/v1/detections/behavior/status",
    "/api/v1/detections/behavior/evaluations?limit=100",
    "/api/v1/detections/behavior/evaluations",
    "/api/v1/detections/behavior/evaluations/job%2Fid",
  ]);
  assert.equal(requests[2].init?.method, "POST");
  assert.deepEqual(JSON.parse(String(requests[2].init?.body)), { window_hours: 24 });
  for (const request of requests) {
    assert.equal(
      new Headers(request.init?.headers).get("Authorization"),
      "Bearer organization-session",
    );
  }
});

test("detections UI labels the reasoner as metadata-only and non-autonomous", () => {
  const app = readFileSync(new URL("../src/App.tsx", import.meta.url), "utf8");
  assert.match(app, /NON-DETERMINISTIC RUNTIME ANALYSIS/);
  assert.match(app, /metadata-only reasoning/);
  assert.match(app, /Model-only output remains a review candidate/);
  assert.match(app, /MODEL-ASSISTED CANDIDATE/);
  assert.doesNotMatch(app, /automatically contain|confirmed by the model/i);
});

test("detections UI keeps rule authority, retained detections, and confidence distinct", () => {
  const app = readFileSync(new URL("../src/App.tsx", import.meta.url), "utf8");
  assert.match(app, /Rules supporting a clean result/);
  assert.match(app, /Rule authority is separate from detections/);
  assert.match(app, /detectionEvaluationSummary\(item\)/);
  assert.match(app, /detectionEvaluationSupportsCleanResult/);
  assert.match(app, /detectionEvaluationStateLabel\(item\)/);
  assert.match(app, /runtimeDetectionConfidenceLabel\(item\)/);
  assert.match(app, /Actor identity not observed/);
  assert.doesNotMatch(app, /label="Applicable rule coverage"/);
});
