import assert from "node:assert/strict";
import { test } from "node:test";
import { escapeNonAscii, stringifyJson } from "../src/helpers/json.ts";
import { importSource } from "./import-module.ts";

const { boundedFindingDetails } = await importSource(
  "src/workbench/finding-preview.ts",
);
function preview(details: object) {
  const result = boundedFindingDetails(stringifyJson(details, 0));
  assert.ok(escapeNonAscii(stringifyJson(result, 0)).length <= 16000);
  return result;
}
const sample = '"\\\n\0𐀀☃\x7f';
const long = sample.repeat(3000);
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
    codeEvidence: rows.map(({ id }) => ({
      id,
      path: "src.ts",
      code: code + "𐀀",
      explanation: long,
    })),
    root_cause: { summary: long, evidence_refs: ["a"] },
    validation: {
      summary: long,
      method: long,
      assertions: [long],
      counterEvidence: ["Condition"],
    },
    attackPath: {
      narrative: long,
      dataflow: [long],
      reachability: long,
      vector: long,
      preconditions: [long],
    },
    severity: { rationale: long, level: "high" },
    confidence: { rationale: long, level: "medium" },
    identity: { anchor: long },
    taxonomy: { cwe: ["CWE-79"], category: long },
    remediationTests: [long],
    preventiveControls: [long],
    evidenceExcerpt: long,
  });
  assert.deepEqual(result.writeup, { reportPath: "report.md" });
  assert.equal(result.severity.level, "high");
  assert.equal(result.confidence.level, "medium");
  assert.deepEqual(result.taxonomy.cwe, ["CWE-79"]);
  assert.deepEqual(result.root_cause.evidence_refs, ["a"]);
  assert.deepEqual(result.validation.counterEvidence, ["Condition"]);
  for (const text of [
    result.identity.anchor,
    result.severity.rationale,
    result.confidence.rationale,
    result.taxonomy.category,
    result.root_cause.summary,
    result.validation.method,
    result.validation.summary,
    result.validation.assertions[0],
    result.attackPath.narrative,
    result.attackPath.dataflow[0],
    result.attackPath.reachability,
    result.attackPath.vector,
    result.attackPath.preconditions[0],
    result.evidenceExcerpt,
  ]) {
    assert.ok(text.startsWith(sample));
    assert.ok(long.startsWith(text) && text.isWellFormed());
  }
  // Under pressure, only the first character of each guidance item is reserved.
  for (const text of [result.remediationTests[0], result.preventiveControls[0]])
    assert.ok(text && long.startsWith(text) && text.isWellFormed());
  assert.deepEqual(
    result.codeEvidence,
    rows.map(({ id }) => ({ id, path: "src.ts", code })),
  );
});

test("a long attack summary leaves room for both ratings", () => {
  const ratings = { impact: { level: "high" }, likelihood: { level: "low" } };
  const { attackPath } = preview({
    attackPath: { summary: "x".repeat(4500), ...ratings },
  });
  assert.match(attackPath.summary, /^x+$/);
  assert.partialDeepStrictEqual(attackPath, ratings);
});

test("small previews keep the complete evidence excerpt and narrative", () => {
  const text = "x".repeat(240) + "proof";
  const details = { evidenceExcerpt: text, attackPath: { narrative: text } };
  assert.deepEqual(preview(details), details);
});

test("legacy snake-case evidence and assessments survive projection", () => {
  const code_evidence = [rows[0]];
  assert.deepEqual(
    preview({
      attackPath: { likelihood: "medium", impact: "exposes secrets" },
      code_evidence,
    }),
    {
      attackPath: {
        likelihood: { level: "medium" },
        impact: { rationale: "exposes secrets" },
      },
      code_evidence,
    },
  );
});

const diagnostics = {
  rootCause: { summary: "root" },
  validation: { summary: "validation" },
  attackPath: { narrative: "attack" },
  codeEvidence: [
    {
      id: "evidence",
      label: "evidence",
      path: "example.ts",
      startLine: 1n,
      code: "x",
      explanation: "evidence",
    },
  ],
  evidence: "legacy",
  evidenceExcerpt: "excerpt",
};
const metadata = {
  writeup: { reportPath: "findings/example/example.md" },
  provenance: { source: "scan" },
  severity: { level: "high", rationale: "verified" },
  status: "open",
  taxonomy: { category: "injection", cwe: ["CWE-79"] },
};

test("long guidance lists share space without displacing diagnostics", () => {
  const small = {
    remediationTests: Array.from({ length: 40 }, (_, i) => "test-" + i),
    preventiveControls: Array.from({ length: 40 }, (_, i) => "control-" + i),
  };
  assert.deepEqual(preview(small), small);
  for (const [remediationTests, preventiveControls] of [
    [["test"], Array(20).fill("x".repeat(900))],
    [Array(4000).fill("x"), ["preserve"]],
    [Array(2000).fill("😀"), Array(2000).fill("🛡")],
    [Array(4000).fill("x"), []],
    [[], Array(4000).fill("control")],
  ]) {
    const lists = { remediationTests, preventiveControls };
    const result = preview({ ...diagnostics, ...metadata, ...lists });
    assert.partialDeepStrictEqual(result, { ...diagnostics, ...metadata });
    for (const [key, items] of Object.entries(lists)) {
      const kept = result[key];
      assert.ok(Array.isArray(kept) && kept.length <= items.length);
      assert.equal(kept[0], items[0]);
      for (const [i, value] of kept.entries())
        assert.ok(value && items[i].startsWith(value), key);
      if (
        items.length &&
        (!remediationTests.length || !preventiveControls.length)
      )
        assert.ok(kept.length > 20);
    }
  }
});

test("oversized first entries and rating rationales leave room for diagnostics", () => {
  const crowded = preview({
    ...diagnostics,
    remediationTests: ["x".repeat(7800)],
    preventiveControls: ["y".repeat(7930)],
  });
  assert.partialDeepStrictEqual(crowded, diagnostics);
  assert.match(crowded.remediationTests[0], /^x+$/);
  assert.match(crowded.preventiveControls[0], /^y+$/);
  const guidance = {
    remediationTests: ["verify"],
    preventiveControls: ["prevent"],
  };
  for (const key of ["severity", "confidence"]) {
    const result = preview({
      ...diagnostics,
      ...metadata,
      ...guidance,
      [key]: { level: "high", rationale: long },
    });
    assert.partialDeepStrictEqual(result, {
      ...diagnostics,
      ...guidance,
      writeup: metadata.writeup,
      [key]: { level: "high" },
    });
  }
  const summary = "r".repeat(178);
  const nested = preview({
    remediationTests: Array(3937).fill("x"),
    rootCause: { summary, detail: { x: { y: "z" } } },
  });
  assert.equal(nested.rootCause.summary, summary);
});
