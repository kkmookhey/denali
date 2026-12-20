import { createRoot } from "react-dom/client";
import { RuntimeSensorCoverageView } from "../../src/RuntimeSensorCoverage";
import "../../src/design-system.css";
import type { RuntimeSensorHealth, RuntimeSensorHealthItem } from "../../src/api";

const complete: RuntimeSensorHealthItem = {
  id: "11111111-1111-4111-8111-111111111111",
  display_name: "Eiger workload sensor",
  environment: "denali-dev",
  source_contract: "runtime_sensor",
  workload_asset_id: "asset:eiger-agent",
  epoch: 2,
  lifecycle_state: "active",
  expected: true,
  enrolled: true,
  expected_cadence_seconds: 60,
  freshness_window_seconds: 300,
  freshness_deadline_at: "2026-12-20T01:05:00Z",
  reporting_state: "fresh",
  source_health_state: "healthy",
  coverage_state: "complete",
  coverage_reasons: [],
  last_initiated_at: "2026-12-20T00:59:29Z",
  last_accepted_at: "2026-12-20T00:59:30Z",
  last_normalized_at: "2026-12-20T00:59:32Z",
  continuity: {
    state: "complete", highest_contiguous_sequence: 219, highest_accepted_sequence: 219,
    unresolved_gap_count: 0, unresolved_sequence_count: 0, accepted_count: 219,
    duplicate_count: 2, contradiction_count: 0, loss_count: 0, clock_skew_count: 0,
    last_loss_at: null, last_duplicate_at: "2026-12-20T00:48:00Z",
    last_contradiction_at: null, last_clock_skew_at: null,
  },
  schema: { state: "supported", requested_version: "1", resolved_version: "1", rejection_count: 0, last_rejection_at: null, last_unsupported_version: null },
  otlp: {
    applicable: false, projection_present: false, rejection_count: 0,
    last_rejection_at: null, last_rejection_code: null, profile_schema: null,
    signal: null, record_count: null, redacted_attribute_count: null,
    redacted_families: null, unmapped_attribute_count: null,
    upstream_dropped_attributes_count: null, upstream_dropped_events_count: null,
    upstream_dropped_links_count: null,
  },
  authentication: { state: "healthy", failure_count: 0, last_failure_at: null, last_failure_code: null, tamper_suspected: false },
  pipeline: {
    state: "complete", latest_receipt_id: "22222222-2222-4222-8222-222222222222",
    latest_evidence_accepted_at: "2026-12-20T00:59:30Z",
    normalization_job_id: "33333333-3333-4333-8333-333333333333", normalization_state: "succeeded",
    normalization_error_code: null, normalization_coverage_state: "complete",
    normalization_completed_at: "2026-12-20T00:59:32Z", normalization_lag_seconds: 2,
    evaluation_job_id: "44444444-4444-4444-8444-444444444444", evaluation_state: "succeeded",
    evaluation_coverage_state: "complete", evaluation_error_code: null, evaluation_completed_at: "2026-12-20T00:59:34Z",
    evaluation_lag_seconds: 4, behavior_state: "complete",
    source_observed_started_at: "2026-12-20T00:59:25Z", source_observed_ended_at: "2026-12-20T00:59:29Z",
  },
};

const degraded: RuntimeSensorHealthItem = {
  ...complete,
  id: "55555555-5555-4555-8555-555555555555",
  display_name: "OpenShell policy and prover",
  source_contract: "openshell",
  workload_asset_id: null,
  expected_cadence_seconds: 300,
  source_health_state: "degraded",
  coverage_state: "partial",
  coverage_reasons: ["unresolved_sequence_gap", "loss_reported", "sequence_contradiction", "reasoner_unsupported"],
  continuity: {
    ...complete.continuity, state: "incomplete", highest_contiguous_sequence: 86, highest_accepted_sequence: 91,
    unresolved_gap_count: 1, unresolved_sequence_count: 5, accepted_count: 86, duplicate_count: 1,
    contradiction_count: 1, loss_count: 2, clock_skew_count: 1,
    last_loss_at: "2026-12-20T00:52:00Z", last_contradiction_at: "2026-12-20T00:54:00Z", last_clock_skew_at: "2026-12-20T00:57:00Z",
  },
  pipeline: { ...complete.pipeline, state: "partial", evaluation_coverage_state: "partial", evaluation_lag_seconds: 11, behavior_state: "unsupported" },
};

const health: RuntimeSensorHealth = {
  as_of: "2026-12-20T01:00:00Z",
  summary: {
    expected: 3, enrolled: 2, pending_enrollment: 1, reporting: 2, fresh: 2, stale: 0,
    silent: 0, disabled: 0, deleted: 0, source_degraded: 1, pipeline_incomplete: 1,
    truncated: false, coverage: { complete: 1, partial: 1, unknown: 0, not_supported: 0, failed: 0 },
  },
  items: [complete, degraded],
  pending_enrollments: [{
    id: "66666666-6666-4666-8666-666666666666", display_name: "Eiger OpenShell secondary",
    environment: "denali-dev", source_contract: "openshell", workload_asset_id: "asset:eiger-agent",
    expected_cadence_seconds: 300, state: "pending", expected: true, enrolled: false,
    created_at: "2026-12-20T00:55:00Z", expires_at: "2026-12-20T01:15:00Z",
  }],
  truncated: { sensors: false, pending_enrollments: false },
};

document.documentElement.classList.toggle("dark", new URLSearchParams(window.location.search).has("dark"));

createRoot(document.getElementById("root")!).render(
  <main className="workspace">
    <div className="page-stack">
      <section className="page-intro"><div><h2>Sources and coverage</h2><p>Synthetic visual acceptance fixture. No production data.</p></div></section>
      <RuntimeSensorCoverageView health={health} onRetry={() => {}} onViewDetections={() => {}} />
    </div>
  </main>,
);
