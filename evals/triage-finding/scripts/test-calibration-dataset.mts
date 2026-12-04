#!/usr/bin/env node

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { binaryLabelVerdicts } from "../assertions/triage-io.mts";

const datasetPath = path.join(
  import.meta.dirname,
  "..",
  "datasets",
  "triage-calibration-seed.json",
);
const dataset = JSON.parse(fs.readFileSync(datasetPath, "utf8"));

assert.equal(dataset.schema_version, "triage-finding-calibration-dataset/v0");
assert.equal(dataset.name, "triage-finding-calibration-seed");
assert.ok(Array.isArray(dataset.static_constraints));
assert.ok(Array.isArray(dataset.scoring_targets));
assert.ok(
  dataset.shared_evidence_sets &&
    typeof dataset.shared_evidence_sets === "object",
);
assert.ok(Array.isArray(dataset.cases));
assert.ok(dataset.cases.length > 0, "dataset needs at least one OSS pair");

const caseIds = new Set();
const evidenceSetIds = new Set(Object.keys(dataset.shared_evidence_sets));

for (const testCase of dataset.cases) {
  assert.ok(testCase.case_id, "case_id is required");
  assert.ok(
    !caseIds.has(testCase.case_id),
    `duplicate case_id: ${testCase.case_id}`,
  );
  caseIds.add(testCase.case_id);

  assert.equal(
    testCase.case_family,
    "oss-vuln-fix-pair",
    `${testCase.case_id}: calibration seed must stay OSS-only`,
  );
  assert.ok(
    testCase.source_type,
    `${testCase.case_id}: source_type is required`,
  );
  assert.ok(testCase.repo?.name, `${testCase.case_id}: repo.name is required`);
  assert.ok(
    testCase.finding?.title,
    `${testCase.case_id}: finding.title is required`,
  );
  assert.ok(
    testCase.gold?.basis,
    `${testCase.case_id}: gold.basis is required`,
  );
  assert.ok(
    Array.isArray(testCase.variants),
    `${testCase.case_id}: variants must be an array`,
  );
  assert.equal(
    testCase.variants.length,
    binaryLabelVerdicts.size,
    `${testCase.case_id}: OSS pairs need positive and negative variants`,
  );
  const verdicts = new Map();
  const variantIds = new Set();
  for (const variant of testCase.variants) {
    assert.ok(
      variant.variant_id,
      `${testCase.case_id}: variant_id is required`,
    );
    assert.ok(
      !variantIds.has(variant.variant_id),
      `${testCase.case_id}: duplicate variant_id ${variant.variant_id}`,
    );
    variantIds.add(variant.variant_id);
    assert.ok(
      variant.checkout_ref,
      `${testCase.case_id}/${variant.variant_id}: checkout_ref is required`,
    );
    for (const evidenceSetId of variant.required_evidence_set_ids || []) {
      assert.ok(
        evidenceSetIds.has(evidenceSetId),
        `${testCase.case_id}/${variant.variant_id}: unknown required_evidence_set_id ${evidenceSetId}`,
      );
    }
    verdicts.set(variant.expected_binary_label, variant.expected_verdict);
  }
  assert.deepEqual(
    verdicts,
    binaryLabelVerdicts,
    `${testCase.case_id}: incorrect OSS label and verdict pairing`,
  );
}

assert.equal(
  dataset.case_count,
  dataset.cases.length,
  "case_count does not match cases.length",
);
assert.equal(
  dataset.variant_count,
  dataset.cases.length * binaryLabelVerdicts.size,
  "variant_count does not match variants.length sum",
);

console.log(
  `calibration dataset ok: ${dataset.cases.length} cases, ${dataset.variant_count} variants, ${dataset.cases.length} confirmed, ${dataset.cases.length} not_actionable`,
);
