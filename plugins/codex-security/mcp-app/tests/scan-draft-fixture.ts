import type { SurfaceDisposition } from "../src/models.js";

export const scanId = "7fc17317-9594-49e0-b06a-d72fd7e14bba";

export const evidence = {
  id: "archive-input",
  label: "Archive entry name",
  path: "src/extract.py",
  startLine: 41,
  code: "name = entry.filename",
  explanation: "Read the file name supplied by the archive.",
};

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
