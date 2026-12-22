#!/usr/bin/env node
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { binaryVerdict } from "../assertions/triage-io.mts";

const filename = new URL(
  "../datasets/triage-calibration-seed.json",
  import.meta.url,
);
const dataset = JSON.parse(readFileSync(filename, "utf8"));
assert.equal(dataset.schema_version, "triage-finding-calibration-dataset/v0");
assert.equal(dataset.name, "triage-finding-calibration-seed");
assert.ok(Array.isArray(dataset.static_constraints));
assert.ok(Array.isArray(dataset.scoring_targets));
const { cases, case_count, variant_count, shared_evidence_sets } = dataset;
assert.ok(Array.isArray(cases) && cases.length);
assert.equal(case_count, cases.length);
assert.equal(variant_count, case_count * 2);
assert.equal(
  new Set(cases.map((c) => c.case_id)).size,
  case_count,
  "unique case identifiers",
);

for (const {
  case_id,
  case_family,
  source_type,
  repo,
  finding,
  gold,
  variants,
} of cases) {
  assert.ok(
    case_id && source_type && repo.name && finding.title && gold.basis,
    case_id,
  );
  assert.equal(case_family, "oss-vuln-fix-pair", case_id);
  assert.equal(variants.length, 2, case_id);
  const refs = [];
  for (const [id, label] of [
    ["vulnerable", "positive"],
    ["fixed", "negative"],
  ]) {
    const name = case_id + "/" + id;
    const variant = variants.find(
      (v: { variant_id: string }) => v.variant_id === id,
    );
    assert.ok(variant, name);
    assert.equal(variant.expected_binary_label, label, name);
    assert.equal(variant.expected_verdict, binaryVerdict(label), name);
    assert.match(variant.checkout_ref, /^[a-f0-9]{40}$/, name);
    refs.push(variant.checkout_ref);
    for (const set of variant.required_evidence_set_ids ?? []) {
      assert.ok(
        Object.hasOwn(shared_evidence_sets, set),
        name + " missing evidence set " + set,
      );
    }
  }
  const [vulnerable, fixed] = refs;
  assert.notEqual(vulnerable, fixed, case_id);
  assert.equal(finding.fix_patch_ref, repo.url + "/commit/" + fixed, case_id);
}
console.log("Validated " + case_count + " vulnerable/fixed calibration pairs");
