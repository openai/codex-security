import type { DependencyIntake } from "../../src/dependency-discovery.js";

export const intake: DependencyIntake = {
  coverage: {
    target: { repository: "example", sha: "a".repeat(40) },
    ruledOut: 0,
    ruledOutCallers: 0,
    blocked: 0,
    unreviewed: 0,
    pending: 0,
    skippedComponents: [],
  },
  packets: [
    {
      source: {
        checkIndex: 0,
        vulnerabilityIndex: 0,
        subject: { kind: "advisory", id: "CVE-2099-44001" },
        advisoryId: "CVE-2099-44001",
        purls: [],
      },
      verdict: "unknown",
      reason: "A caller may decode input.",
      questions: ["Can a guest supply the frame?"],
      callers: [],
      unresolved: [],
    },
  ],
};

export function assessment(anchor = "decoder") {
  return {
    disposition: "candidate",
    evidence:
      "The handler decodes the supplied frame before checking its length.",
    counterevidence: [],
    requires: ["Control of the frame"],
    provides: ["Access to the decoded bytes"],
    locations: [{ path: "handler.ts", startLine: 1 }],
    finding: {
      ruleId: "example.decoder",
      anchor,
      title: "Unbounded decoding in handler",
      summary: "The handler decodes a user-supplied frame.",
      severity: {
        level: "high",
        rationale: "The caller can disclose protected data.",
      },
      confidence: {
        level: "medium",
        rationale: "The handler is externally reachable.",
      },
      taxonomy: { category: "Input validation", cwe: ["CWE-20"] },
      rootCause: "Input bounds are unchecked.",
      dataflow: "Request to decoder.",
      reachability: "The guest endpoint accepts input.",
      preconditions: [],
      remediation: "Validate the frame before decoding.",
    },
  };
}
