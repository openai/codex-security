import type { ReportObservation } from "../../src/exploitability/report/schema.js";
import {
  place,
  report,
  reviewed,
  unresolved,
  repositoryReport,
} from "./dependency-report-fixtures.js";

export function captureFixture() {
  const sha = "a".repeat(40);
  const hash = "b".repeat(64);
  const range = { path: "src/codec.ts", commit: sha, startLine: 3, endLine: 3 };
  const window = { start: "2099-02-01T00:00:00Z", end: "2099-02-01T01:00:00Z" };
  const sample: ReportObservation = {
    observationId: "captures/0/stacks/0",
    assessmentId: "copy",
    receiptId: "sample-1",
    origin: "debugger backtrace",
    query: { window, coverage: "partial" },
    status: "observed",
    scopeConflicts: [],
    labels: { process: "uploader", environment: "prod" },
    sinkMatches: [{ sinkId: "codec", rawIndex: 0 }],
    leads: [],
    capturedFrameCount: 5,
    frames: [
      {
        rawIndex: 0,
        frame: {
          name: "decode",
          type: "native",
          package: {
            name: "sample-codec",
            version: "1.0",
            provenance: "local build record",
          },
        },
      },
      { rawIndex: 4, frame: { name: "upload", type: "function" } },
    ],
  };
  const empty: ReportObservation = {
    observationId: "captures/1",
    assessmentId: "search",
    receiptId: "sample-2",
    status: "no_match",
    capturedFrameCount: 0,
    frames: [],
    scopeConflicts: [],
    sinkMatches: [],
    leads: [],
    query: {
      window,
      selectors: { labels: { process: "scheduled-job" } },
      coverage: "complete",
    },
  };
  const use = reviewed(1, {
    conclusionClaim: { id: "copy", revision: 2, hash },
    location: "decode at the upload handler",
    version: "1.0",
    reason: "Sampled copy 1.0 ran. Its effective mode is unknown.",
    place: place({ unresolvedQuestions: ["Which decoder mode ran?"] }),
    evidence: [{ ...range, supports: ["affected_use"] }],
    decidingEvidence: [
      { kind: "source", ...range },
      {
        kind: "receipt",
        receiptId: sample.receiptId,
        originalPayloadSha256: hash,
      },
    ],
    proof: {
      sink: { function: "decode", callSite: { path: range.path, line: 3 } },
      conditions: [
        {
          label: "Affected mode enabled",
          status: "unknown",
          explanation: "No effective setting in the sample.",
          citations: [],
        },
      ],
    },
  });
  const missing = unresolved(1, {
    conclusionClaim: { id: "search", revision: 1, hash },
    location: "Scheduled job",
    reason: "The search returned no matching stacks.",
    decidingEvidence: [
      {
        kind: "receipt",
        receiptId: empty.receiptId,
        originalPayloadSha256: hash,
      },
    ],
    evidence: [],
  });
  const target = { repository: "example", sha };
  const base = report([use], [missing]);
  const output = repositoryReport({
    ...base,
    target,
    claimEvidence: {
      sources: { call: { ...range, excerpt: "return decode(bytes);" } },
      receipts: { "sample-1": { result: "RAW_RECEIPT_CONTENT" } },
    },
  });
  const issue = output.vulnerabilities[0]!;
  const analysis = issue.analyses[0]!;
  analysis.analyzer = "stacks";
  analysis.coverage!.observations = [sample, empty];
  analysis.audit!.inputDigest = hash;
  const finding = issue.findings[0]!;
  finding.analyzer = "stacks";
  return {
    output,
    issue,
    finding,
    sample,
    empty,
    analysis,
    target,
    cve: base.cve,
  };
}
