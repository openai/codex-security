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
