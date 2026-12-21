import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, test } from "node:test";
import { api, configureApiTokenProvider } from "../src/api.ts";

const source = readFileSync(new URL("../src/api.ts", import.meta.url), "utf8");
const originalFetch = globalThis.fetch;

afterEach(() => {
  configureApiTokenProvider(async () => null);
  globalThis.fetch = originalFetch;
});

test("runtime evidence human controls stay same-origin and tenant implicit", () => {
  for (const method of [
    "runtimeEvidenceSensors",
    "runtimeEvidenceHealth",
    "createRuntimeSensorEnrollment",
    "revokeRuntimeSensorEnrollment",
    "rotateRuntimeSensorKey",
    "disableRuntimeSensor",
    "deleteRuntimeSensor",
  ]) assert.ok(source.includes(`${method}:`), method);
  assert.ok(source.includes('"/v1/runtime-evidence/sensors"'));
  assert.ok(source.includes('"/v1/runtime-evidence/health"'));
  assert.ok(source.includes('"/v1/runtime-evidence/enrollments"'));
  assert.equal(source.includes("MODAL_API_ORIGIN"), false);
  assert.equal(source.includes("DENALI_RUNTIME_EVIDENCE_BUCKET"), false);
  assert.equal(source.includes("tenant_id: string;\n    source_contract"), false);
});

test("machine enrollment, signatures, and upload URLs are not browser API methods", () => {
  for (const forbidden of [
    "enrollRuntimeEvidenceSensor:",
    "initiateRuntimeEvidenceUpload:",
    "completeRuntimeEvidenceUpload:",
    "recordRuntimeEvidenceLoss:",
    "rotateRuntimeEvidenceSensorKey:",
    "Denali-Sensor-V1",
    "Denali-Enrollment-V1",
  ]) assert.equal(source.includes(forbidden), false, forbidden);
});

test("Agent Beacon uses the tenant-implicit browser enrollment contract", () => {
  assert.ok(source.includes(
    'export type RuntimeEvidenceEnrollmentSourceContract =\n  | "agent_beacon"\n  | "openshell"\n  | "otlp_genai"\n  | "runtime_sensor";',
  ));
  assert.ok(source.includes(
    "source_contract: RuntimeEvidenceEnrollmentSourceContract;",
  ));
  assert.ok(source.includes(
    "source_contract: RuntimeEvidenceEnrollmentSourceContract;\n    expected_cadence_seconds: number;",
  ));
});

test("runtime health stays same-origin and uses the active organization session", async () => {
  const requests: Array<{ url: string; init?: RequestInit }> = [];
  globalThis.fetch = async (input, init) => {
    requests.push({ url: String(input), init });
    return new Response(JSON.stringify({
      as_of: "2026-12-20T01:00:00Z",
      summary: { expected: 0, enrolled: 0, pending_enrollment: 0, reporting: 0, fresh: 0, stale: 0, silent: 0, disabled: 0, deleted: 0, source_degraded: 0, pipeline_incomplete: 0, truncated: false, coverage: { complete: 0, partial: 0, unknown: 0, not_supported: 0, failed: 0 } },
      items: [], pending_enrollments: [], truncated: { sensors: false, pending_enrollments: false },
    }), { status: 200, headers: { "Content-Type": "application/json" } });
  };
  configureApiTokenProvider(async () => "organization-session");

  await api.runtimeEvidenceHealth();

  assert.equal(requests.length, 1);
  assert.equal(requests[0]?.url, "/api/v1/runtime-evidence/health");
  assert.equal(new Headers(requests[0]?.init?.headers).get("Authorization"), "Bearer organization-session");
  assert.equal(requests[0]?.init?.method, undefined);
});
