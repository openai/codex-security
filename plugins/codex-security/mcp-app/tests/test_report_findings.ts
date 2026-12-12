import assert from "node:assert/strict";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { expectedResult } from "./support/expected.ts";

const {
  findingSection,
  deepFindingRows,
  writeupReportPath,
  usesDeepPresentation,
} = await importSource("src/report-findings.ts");

const base = {
  occurrenceId: "occurrence",
  title: "Broken control | [R; first]",
  summary: "---",
  severity: { level: "high" },
  confidence: { level: "medium", rationale: "Direct evidence" },
  taxonomy: { category: "Injection", cwe: ["CWE-20"] },
  locations: [
    { path: "src/path|x.py", startLine: 42, endLine: 43, role: "root_control" },
  ],
  remediation: "Use the trusted source.",
  remediationTests: ["A", "A"],
  extensions: { reportId: "R", candidateId: "candidate" },
};

test("inline, linked and grouped report findings match the report fixtures", () => {
  const provenance = {
    sourceFindings: [
      {
        id: "worker:0",
        finding: { remediation: "Alternative", remediationTests: ["A", "B"] },
      },
    ],
    previousFindings: [
      { remediation: "Historical", preventiveControls: ["Check the source."] },
    ],
  };
  const findings = [
    {
      ...base,
      provenance,
      code_evidence: [
        {
          id: "ref",
          code: "a````b",
          language: "unsafe`",
          location: { path: "a,b", startLine: 4 },
          startLine: 2,
        },
        { id: "ref", code: "ignored duplicate" },
      ],
      rootCause: { summary: " ", code: "broken", evidenceRefs: ["ref"] },
      root_cause: {
        summary: "Root cause",
        code: "other",
        language: "wrong",
        evidence_refs: ["ref"],
      },
      validation: {
        status: "confirmed",
        result: "demonstrated",
        method: "runtime",
        assertions: ["##"],
        evidenceRefs: ["ref"],
      },
      attackPath: {
        steps: ["read source"],
        preconditions: ["same"],
        dataflow: {
          source: "untrusted",
          transformations: ["a"],
          evidence_refs: ["ref"],
        },
        data_flow: {
          transformations: ["a", "b"],
          summary: "data flow",
          sink: "output",
        },
        reachability: {
          entrypoint: "route",
          preconditions: ["same", "other"],
          codeEvidence: [
            { code: "inline", location: "`loc`", language: "c++" },
          ],
        },
        impact: { level: "high", why: "data exposed" },
        likelihood: "ordinary call",
      },
    },
    {
      ...base,
      provenance,
      title: "Broken control | [R; second]",
      writeup: { reportPath: "findings/report/report.md" },
    },
    { ...base, rootCause: "direct", provenance: { workerId: "different" } },
    {
      ...base,
      identity: { instance: "older" },
      extensions: undefined,
      provenance: { source: "review" },
    },
  ];
  const rows = deepFindingRows(findings);
  const modes = ["deep_repository", "scoped_path", "repository"];
  const sections = findings.map((f, i) =>
    findingSection(i + 1, f, writeupReportPath(f)),
  );
  assert.equal(rows.length, 3);
  assert.deepEqual(
    [
      rows,
      sections,
      modes.map((mode) => [mode, usesDeepPresentation(mode, findings)]),
    ],
    expectedResult("report-findings"),
  );
});

test("report links must name the finding's own Markdown write-up", () => {
  for (const reportPath of [
    "../escape",
    "findings/a/b.md",
    "findings/a/a.md#extra",
    "findings/a/a.md\n",
  ])
    assert.throws(
      () => writeupReportPath({ writeup: { reportPath } }),
      /invalid reportPath/,
    );
});
