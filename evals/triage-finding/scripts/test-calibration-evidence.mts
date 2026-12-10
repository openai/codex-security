#!/usr/bin/env node
import assert from "node:assert/strict";
import grade from "../assertions/calibration-evidence.mts";

const context = {
  vars: { expected_evidence_terms: "src/parser.ts, src/Guard.ts" },
};
const partial = grade("Checked src/parser.ts", context);
assert.equal(partial.pass, false);
assert.equal(partial.score, 0.5);
assert.match(partial.reason, /src\/Guard.ts/);
const full = grade("Checked src/parser.ts and src/guard.ts", context);
assert.equal(full.pass, true);
assert.equal(full.score, 1);

const otherFiles = grade("src/parser.tsx and src/guard.ts.bak", context);
assert.equal(otherFiles.pass, false);
assert.equal(otherFiles.score, 0);
assert.equal(
  grade("old-src/parser.ts and src/Guard.ts/test", context).score,
  0,
);
assert.equal(grade("src/parser.ts~ and foo+src/Guard.ts", context).score, 0);
assert.equal(grade("src/parserXts and src/guard.ts", context).score, 0.5);
for (const suffix of ["@2", "$copy", "..bak", "\\child", ":backup", "#other"]) {
  assert.equal(grade("src/parser.ts" + suffix, context).score, 0, suffix);
}
for (const prefix of ["@", "prefix$"]) {
  assert.equal(grade(prefix + "src/parser.ts", context).score, 0, prefix);
}
assert.equal(grade("**src/parser.ts**", context).score, 0.5);
for (const suffix of [
  ":41-47",
  ": checks ownership",
  ":42:3",
  "#L7-L9",
  ".",
  ".)",
  ",",
  ")",
  "'",
]) {
  assert.equal(grade("src/parser.ts" + suffix, context).score, 0.5, suffix);
}

const cited = grade(
  "See [parser](./src/parser.ts#L7) and `/checkout/src/Guard.ts:42`.",
  context,
);
assert.equal(cited.pass, true);
assert.equal(grade("src/parser.tsx, then src/parser.ts.", context).score, 0.5);

function response(citation: string) {
  const result = {
    schema_version: "triage-finding/v0",
    findings: [{ evidence: [citation] }],
  };
  return "Checked src/Guard.ts\n```json\n" + JSON.stringify(result) + "\n```";
}

for (const citation of [
  "src/parser.ts:42\ncheck();",
  "src/parser.ts:42\tcheck();",
  'See "src/parser.ts"',
]) {
  assert.equal(grade(response(citation), context).score, 1, citation);
}

for (const suffix of ["x", ".bak", "\\next"]) {
  assert.equal(grade(response("src/parser.ts" + suffix), context).score, 0.5);
}
