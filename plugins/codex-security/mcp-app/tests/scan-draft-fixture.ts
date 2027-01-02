import type { SurfaceDisposition } from "../src/models.js";

export const scanId = "7fc17317-9594-49e0-b06a-d72fd7e14bba";

export function apiSurface(
  disposition: SurfaceDisposition,
  receiptRefs: string[],
) {
  return reviewSurface("api", "API", disposition, receiptRefs);
}

export function workerDraft<Finding extends Record<string, unknown>>(
  findings: Finding[],
  extra = {},
) {
  return {
    scanId,
    findings,
    reviewState: {
      surfaces: [],
      explicitExclusions: [],
      deferred: [],
    },
    ...extra,
  };
}

export function reviewSurface(
  id: string,
  label: string,
  disposition: SurfaceDisposition,
  receiptRefs: string[] = [],
) {
  return { id, label, disposition, receiptRefs };
}

export function finding(id: string, repositoryPath: string) {
  return {
    ruleId: "cross-site-scripting." + id,
    identity: { anchor: id },
    title: "Unsafe request output " + id,
    summary: "A request-controlled value reaches an HTML response.",
    severity: { level: "high" as const },
    confidence: {
      level: "high" as const,
      rationale: "The source establishes reachability.",
    },
    taxonomy: { category: "cross-site-scripting", cwe: ["CWE-79"] },
    locations: [{ path: repositoryPath, startLine: 1, endLine: 2 }],
    remediation: "Encode request-controlled values before emitting HTML.",
    provenance: { source: "local_plugin" },
  };
}

export const candidateValidation = {
  disposition: "reportable",
  method: "static trace",
  confidence: "high",
  confidence_rationale: "Unescaped input.",
  rubric: ["Attacker-controlled", { criterion: "Reachable", satisfied: true }],
  evidence: ["Input comes from the request body."],
  counterevidence_or_proof_gap: "No escaping.",
  remaining_uncertainty: "",
  extension: { reviewed: true },
};
export const candidateAttackPath = {
  decision: "reportable",
  dataflow: "Request input reaches the sink.",
  reachability: "Public route.",
  counterevidence: "No escaping.",
  impact: "high",
  likelihood: "medium",
  severity: "high",
  severity_rationale: "The sink interprets attacker-controlled input.",
  change_conditions: "Separate untrusted input from instructions.",
  extension: { reviewed: true },
};
