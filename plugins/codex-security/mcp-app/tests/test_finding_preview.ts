import assert from "node:assert/strict";
import { test } from "node:test";
import { asciiJson } from "../src/helpers/json.ts";
import { importSource } from "./import-module.ts";

const { boundedFindingDetails } = await importSource(
  "src/workbench/finding-preview.ts",
);
const preview = (v: unknown) => boundedFindingDetails(JSON.stringify(v));
const long = '"\\\n\0𐀀☃\x7f'.repeat(3000);
const rows = ["a", "b", "c", "d"].map((id) => ({ id, code: "call()" }));

test("invalid or non-object details produce empty previews", () => {
  for (const source of ["not JSON", "[]", "null"])
    assert.deepEqual(boundedFindingDetails(source), {}, source);
});

test("preview line numbers must be integer tokens and retain their precision", () => {
  const source =
    '{"codeEvidence":[{"id":"a","code":"x","startLine":1.0,"endLine":9007199254740993}],"severity":{"score":7.0}}';
  assert.deepEqual(boundedFindingDetails(source), {
    codeEvidence: [{ id: "a", code: "x", endLine: 9007199254740993n }],
    severity: { score: 7 },
  });
});

test("previews merge cause aliases and normalize diagnostic fields", () => {
  const result = preview({
    rootCause: { code: "read()", summary: " ", evidenceRefs: ["a"] },
    root_cause: {
      code: "write()",
      language: "js",
      summary: "Cause",
      evidence_refs: ["a", "b"],
    },
    attackPath: {
      impact: "HİGH",
      likelihood: "Depends",
      dataFlow: { why: { evidenceRefs: ["a"] } },
    },
    validation: {
      code_evidence: [
        { id: "empty", code: " " },
        { id: "ok", code: "x", label: 9, startLine: true, endLine: null },
      ],
    },
    evidence: { [long]: true, keep: "proof" },
    preventiveControls: "legacy",
    remediationTests: null,
  });
  assert.deepEqual(result, {
    rootCause: { code: "read()", summary: "Cause", evidenceRefs: ["a", "b"] },
    attackPath: {
      impact: { level: "HİGH" },
      likelihood: { rationale: "Depends" },
      dataFlow: { why: { evidenceRefs: [null] } },
    },
    validation: { code_evidence: [{ id: "ok", code: "x", endLine: null }] },
    evidence: { keep: "proof" },
    preventiveControls: "legacy",
    remediationTests: null,
  });
});

test("previews compact reserved rows, skip oversized extras and retain later evidence", () => {
  const last = { id: "last", code: "final()" };
  const result = preview({
    codeEvidence: rows.map((row) => ({ ...row, label: long })),
    code_evidence: [
      rows[0],
      { id: "big", code: long },
      { id: "costly", code: "x", label: long },
      last,
    ],
    rootCause: { codeEvidence: [...rows, last] },
    remediationTests: ["Keep this"],
    preventiveControls: [],
  });
  assert.deepEqual(result, {
    codeEvidence: [...rows, last],
    rootCause: { codeEvidence: rows },
    remediationTests: ["Keep this"],
    preventiveControls: [],
  });
});

test("escaped byte budgets preserve evidence, ratings and both guidance lists", () => {
  // A supplementary character takes 12 ASCII-escaped bytes, plus two quotes per string.
  const code = "𐀀".repeat(124);
  const result = preview({
    writeup: { reportPath: "report.md", extra: long },
    codeEvidence: rows.map(({ id }) => ({ id, code: code + "𐀀", label: long })),
    root_cause: { summary: long, evidence_refs: ["a"] },
    validation: { summary: long, method: long, counterEvidence: ["Condition"] },
    attackPath: { summary: long, dataflow: [long] },
    severity: { rationale: long, level: "high" },
    confidence: { rationale: long, level: "medium" },
    identity: { anchor: long },
    taxonomy: { cwe: ["CWE-79"], category: long },
    remediationTests: [long],
    preventiveControls: [long],
    evidenceExcerpt: long,
  });
  assert.ok(asciiJson(result).length <= 16000);
  assert.deepEqual(result.writeup, { reportPath: "report.md" });
  assert.equal(result.severity.level, "high");
  assert.equal(result.confidence.level, "medium");
  assert.deepEqual(result.taxonomy.cwe, ["CWE-79"]);
  assert.deepEqual(result.root_cause.evidence_refs, ["a"]);
  assert.deepEqual(result.validation.counterEvidence, ["Condition"]);
  for (const text of [
    result.identity.anchor,
    result.root_cause.summary,
    result.validation.method,
    result.attackPath.dataflow[0],
    result.evidenceExcerpt,
    result.remediationTests[0],
    result.preventiveControls[0],
  ])
    assert.ok(text && long.startsWith(text) && text.isWellFormed());
  assert.deepEqual(
    result.codeEvidence,
    rows.map(({ id }) => ({ id, code })),
  );
});
