import { test } from "node:test";
import { stringifyJson } from "../src/helpers/json.ts";
import { importSource } from "./import-module.ts";
import { runWorkbenchPython } from "./support/python-migrations.ts";

const { boundedFindingDetails } = await importSource(
  "src/workbench/finding-preview.ts",
);

test("workbench previews share Python's byte budgets, alias priorities and code evidence selection", () => {
  const long = '"\\\n\0𐀀☃\x7f'.repeat(3000);
  const snippets = Array.from({ length: 5 }, (_, i) => ({
    id: String(i),
    code: "call()",
    startLine: i + 1,
  }));
  const cases = [
    "not JSON",
    "[]",
    "null",
    // An integer-valued float isn't a valid line. Integer tokens are exact.
    '{"codeEvidence":[{"id":"0","code":"a","startLine":1.0,"endLine":9007199254740993}],"severity":{"score":7.0}}',
    JSON.stringify({
      rootCause: {
        code: "read()",
        summary: " ",
        evidenceRefs: ["0"],
        codeEvidence: snippets,
      },
      root_cause: {
        code: "write()",
        language: "python",
        summary: "Cause",
        evidence_refs: ["0", "4"],
      },
      codeEvidence: snippets.slice(0, 4),
      code_evidence: [
        snippets[0],
        { id: "big", code: long },
        { id: "costly", code: "x", label: long },
        snippets[4],
      ],
      attackPath: {
        impact: "HİGH",
        likelihood: "Depends on reachability",
        dataFlow: { why: { evidenceRefs: ["0"] } },
      },
      validation: {
        method: "trace",
        code_evidence: [
          { id: "bad", code: " " },
          { id: "ok", code: "x", label: 9, startLine: true, endLine: null },
        ],
      },
    }),
    JSON.stringify({
      writeup: { reportPath: "findings/a/a.md", extra: long },
      codeEvidence: snippets.map((row) => ({
        explanation: long,
        ...row,
        code: long,
      })),
      root_cause: { summary: long, evidence_refs: ["0"], language: "js" },
      validation: {
        summary: long,
        method: long,
        assertions: [long],
        counterEvidence: ["Condition"],
      },
      attackPath: {
        summary: long,
        dataflow: [long],
        preconditions: [long],
        vector: long,
        reachability: long,
      },
      severity: { rationale: long, level: "high" },
      confidence: { rationale: long, level: "medium" },
      identity: { anchor: long },
      taxonomy: { cwe: ["CWE-79"], category: long },
      remediationTests: [long],
      preventiveControls: [long],
      evidenceExcerpt: long,
    }),
    JSON.stringify({
      codeEvidence: [
        ...snippets.slice(0, 4).map((row) => ({ label: long, ...row })),
        snippets[4],
      ],
      preventiveControls: [],
      remediationTests: ["Keep the code snippet."],
    }),
    JSON.stringify({
      evidence: {
        [long]: true,
        ...Object.fromEntries(snippets.map((row) => ["key" + row.id, row])),
      },
      preventiveControls: "legacy",
      remediationTests: null,
    }),
  ];
  runWorkbenchPython(
    `
import json
from finding_preview import bounded_finding_details
from workbench_db import read_finding_details
for i, (source, actual) in enumerate(json.load(sys.stdin)):
    expected = bounded_finding_details(read_finding_details(source))
    assert expected == actual, f"case {i} differs"
`,
    [],
    stringifyJson(
      cases.map((source) => [source, boundedFindingDetails(source)]),
      0,
    ),
  );
});
