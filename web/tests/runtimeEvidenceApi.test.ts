import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("../src/api.ts", import.meta.url), "utf8");

test("runtime evidence human controls stay same-origin and tenant implicit", () => {
  for (const method of [
    "runtimeEvidenceSensors",
    "createRuntimeSensorEnrollment",
    "revokeRuntimeSensorEnrollment",
    "rotateRuntimeSensorKey",
    "disableRuntimeSensor",
    "deleteRuntimeSensor",
  ]) assert.ok(source.includes(`${method}:`), method);
  assert.ok(source.includes('"/v1/runtime-evidence/sensors"'));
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
