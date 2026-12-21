import type {
  Coverage,
  RuntimeDetection,
  RuntimeDetectionEvaluation,
} from "./types";

const ENTRA_RULE_UIDS = new Set([
  "DENALI-RUNTIME-ENTRA-CONSENT-001",
  "DENALI-RUNTIME-ENTRA-FAILURES-001",
]);
const AWS_AGENT_RUNTIME_RULE_UIDS = new Set([
  "DENALI-RUNTIME-AWS-UNDECLARED-MODEL-001",
  "DENALI-RUNTIME-AWS-UNAPPROVED-TOOL-001",
  "DENALI-RUNTIME-AWS-RISKY-SEQUENCE-001",
]);
const OPENSHELL_RUNTIME_RULE_UIDS = new Set([
  "DENALI-RUNTIME-OPENSHELL-BOUNDARY-001",
  "DENALI-RUNTIME-OPENSHELL-PROVER-001",
  "DENALI-RUNTIME-OPENSHELL-CREDENTIAL-001",
  "DENALI-RUNTIME-DENIAL-PATH-001",
  "DENALI-RUNTIME-TELEMETRY-INTEGRITY-001",
  "DENALI-RUNTIME-POLICY-MISMATCH-001",
]);

export function applicableDetectionEvaluations(
  evaluations: RuntimeDetectionEvaluation[],
  detections: RuntimeDetection[],
  coverage: Coverage[],
): RuntimeDetectionEvaluation[] {
  const hasEntraEvidence = coverage.some((item) => item.connector_id === "denali.entra_ai");
  const hasAwsAgentRuntimeEvidence = coverage.some(
    (item) => item.plane === "aws_agent_runtime_activity",
  );
  const hasOpenShellEvidence = coverage.some((item) =>
    item.plane?.startsWith("openshell_"),
  );
  const observedRules = new Set(detections.map((item) => item.rule_uid));
  return evaluations.filter(
    (item) =>
      ((!ENTRA_RULE_UIDS.has(item.rule_uid) || hasEntraEvidence) &&
        (!AWS_AGENT_RUNTIME_RULE_UIDS.has(item.rule_uid) || hasAwsAgentRuntimeEvidence) &&
        (!OPENSHELL_RUNTIME_RULE_UIDS.has(item.rule_uid) || hasOpenShellEvidence)) ||
      observedRules.has(item.rule_uid),
  );
}

export function detectionEvaluationSupportsCleanResult(
  item: RuntimeDetectionEvaluation,
): boolean {
  return item.state === "complete" && item.incomplete_candidates === 0;
}

export function detectionEvaluationDisplayState(
  item: RuntimeDetectionEvaluation,
): RuntimeDetectionEvaluation["state"] {
  if (item.state === "complete" && item.incomplete_candidates > 0) return "partial";
  return item.state;
}

export function detectionEvaluationStateLabel(item: RuntimeDetectionEvaluation): string {
  const state = detectionEvaluationDisplayState(item);
  if (state === "complete") return "Evidence complete";
  if (state === "partial") return "Evidence partial";
  if (state === "failed") return "Source failed";
  if (state === "not_supported") return "Not supported";
  return "Evidence missing";
}

function asSentence(value: string): string {
  const trimmed = value.trim();
  if (!trimmed) return "";
  return /[.!?]$/.test(trimmed) ? trimmed : `${trimmed}.`;
}

export function detectionEvaluationSummary(item: RuntimeDetectionEvaluation): string {
  const detections = item.confirmed_detections;
  const candidates = item.incomplete_candidates;
  const crossed = detections === 1
    ? "1 retained detection crossed this rule."
    : `${detections} retained detections crossed this rule.`;
  const detail = item.detail ? asSentence(item.detail) : "";

  if (item.state === "complete") {
    if (candidates > 0) {
      const gap = detail || (candidates === 1
        ? "1 candidate lacked the required exact evidence."
        : `${candidates} candidates lacked the required exact evidence.`);
      return `${crossed} ${gap} Source coverage completed, but candidate-level exact evidence remained incomplete. A clean result cannot be claimed.`;
    }
    if (detections === 0) {
      return [
        "No retained detections crossed this rule.",
        detail,
        "Required evidence was complete for this rule evaluation.",
      ].filter(Boolean).join(" ");
    }
    return [
      crossed,
      detail,
      "No candidates lacked required evidence.",
    ].filter(Boolean).join(" ");
  }

  if (item.state === "partial") {
    const gap = detail || (candidates === 1
      ? "1 candidate lacked the required exact evidence."
      : candidates > 1
        ? `${candidates} candidates lacked the required exact evidence.`
        : "Some required source coverage was incomplete.");
    return `${crossed} ${gap} A clean result cannot be claimed.`;
  }
  if (item.state === "failed") {
    return `${crossed} ${detail || "A required source collection failed."} A clean result cannot be claimed.`;
  }
  if (item.state === "not_supported") {
    return `${crossed} ${detail || "The required evidence source is not supported for this scope."} A clean result cannot be claimed.`;
  }
  return `${crossed} ${detail || "Required source evidence is missing or not yet authoritative."} A clean result cannot be claimed.`;
}

export function runtimeDetectionScope(item: RuntimeDetection): string | null {
  const attributes = item.attributes ?? {};
  const candidates: Array<[string, string]> = [
    ["Model identity", "model_natural_key"],
    ["Agent identity", "agent_natural_key"],
    ["Tool identity", "tool_natural_key"],
    ["Observed tool", "observed_tool_uid"],
    ["Actor identity", "actor_uid"],
    ["Correlation", "correlation_id"],
    ["Session", "session_uid_hash"],
  ];
  for (const [label, key] of candidates) {
    const value = attributes[key];
    if (typeof value === "string" && value.trim()) return `${label} · ${value}`;
  }
  return null;
}

export function runtimeDetectionSearchText(item: RuntimeDetection): string {
  const actorDisplay = item.attributes.actor_display_name;
  const actorUid = item.attributes.actor_uid;
  const actor = typeof actorDisplay === "string" && actorDisplay.trim()
    ? actorDisplay
    : typeof actorUid === "string" ? actorUid : "";
  const scope = runtimeDetectionScope(item) ?? "";
  return [item.title, item.rule_uid, item.description, actor, scope]
    .filter((value): value is string => typeof value === "string")
    .join(" ")
    .toLowerCase();
}

export function runtimeDetectionConfidenceLabel(item: RuntimeDetection): string {
  return item.attributes.classification === "behavioral_candidate"
    ? "calibrated candidate confidence"
    : "rule match confidence";
}

export function inventoryEvidenceSummary(
  assertionType: string,
  relationshipCount: number,
): { headline: string; detail: string } {
  const linked = `linked to ${relationshipCount} part${relationshipCount === 1 ? "" : "s"} of the AI system`;
  if (assertionType === "externally_verified") {
    return {
      headline: `This resource is externally verified and ${linked}.`,
      detail: "Security conclusions remain separate from this inventory assertion.",
    };
  }
  if (assertionType === "observed") {
    return {
      headline: `This resource was directly observed and is ${linked}.`,
      detail: "Observation does not by itself establish approval or safety.",
    };
  }
  if (assertionType === "declared") {
    return {
      headline: `This resource is declared by source evidence and ${linked}.`,
      detail: "Source evidence does not establish deployment, runtime use, approval, or safety.",
    };
  }
  return {
    headline: `This resource is inferred from retained evidence and ${linked}.`,
    detail: "Review the evidence before treating this inference as deployed or active.",
  };
}
