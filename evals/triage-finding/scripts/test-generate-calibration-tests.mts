#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { parse } from "yaml";
import {
  calibrationArgs,
  generateTests,
} from "./generate-calibration-tests.mts";
import runtimeVars from "./runtime-vars.mts";
import type { CalibrationCase } from "../types.ts";

test("a missing hydration filter or path cannot broaden the command", () => {
  for (const args of [["--case"], ["--variant"], ["--repo-root", "--dry-run"]])
    assert.throws(() => calibrationArgs("hydrate", args), {
      code: "ERR_PARSE_ARGS_INVALID_OPTION_VALUE",
    });
});

const evalDir = path.dirname(import.meta.dirname);
const json = fs.readFileSync(
  path.join(evalDir, "datasets", "triage-calibration-seed.json"),
  "utf8",
);
const cases: CalibrationCase[] = JSON.parse(json).cases;
const domPurify = "oss-dompurify-ghsa-v8jm-5vwx-cfxm";
const blindId = "calibration-6228a29e06832095";

test("Promptfoo sees one blind input per revision with the correct scoring label outside the prompt", () => {
  const rows = generateTests();
  assert.equal(rows.length, 16);
  assert.equal(new Set(rows.map((row) => row.vars.case_id)).size, 16);
  for (const { metadata, vars } of rows) {
    const entry = cases.find(
      (c) => c.case_id === metadata.calibration_case_id,
    )!;
    const variant = entry.variants.find(
      (v) => v.variant_id === metadata.calibration_variant,
    )!;
    const id = vars.case_id;
    assert.match(id, /^calibration-[a-f0-9]{16}$/);
    assert.equal(metadata.case_id, id);
    assert.equal(vars.expected_ids, id);
    assert.equal(vars.calibration_repo, id);
    assert.equal(vars.calibration_repo_root, "");
    assert.equal(vars.expected_verdicts, variant.expected_verdict);
    assert.equal(vars.expected_binary_label, variant.expected_binary_label);
    // Empty terms make the grader pass without a citation. Arrays expand the row.
    assert.deepEqual(
      vars.expected_evidence_terms.split(/,\s*/).sort(),
      [
        ...new Set(entry.finding.anchor_locations?.map(({ path }) => path)),
      ].sort(),
      id,
    );
    assert.ok(vars.finding_input.includes("input_id: " + id));
    for (const { checkout_ref } of entry.variants)
      assert.ok(!vars.finding_input.includes(checkout_ref));
    assert.doesNotMatch(vars.finding_input, /-(?:vulnerable|fixed)\b/);
  }
  assert.throws(
    () => generateTests({ caseId: "missing" }),
    /No calibration variants matched/,
  );
});

test("the smoke config selects the vulnerable DOMPurify case", () => {
  const smoke = parse(
    fs.readFileSync(
      path.join(evalDir, "promptfooconfig.calibration-smoke.yaml"),
      "utf8",
    ),
  );
  const rows = generateTests(smoke.tests.config);
  assert.equal(rows.length, 1);
  const { vars, metadata } = rows[0];
  assert.equal(metadata.calibration_case_id, domPurify);
  assert.equal(metadata.calibration_variant, "vulnerable");
  assert.equal(vars.case_id, blindId);
  assert.equal(vars.expected_evidence_terms, "src/purify.ts, dist/purify.js");
});

test("export and hydration read the relabeled BOM dataset and retain the original checkout ID", (t) => {
  const root = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), "calibration-")),
  );
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dataset: { cases: CalibrationCase[] } = JSON.parse(json);
  const { variants } = dataset.cases.find((c) => c.case_id === domPurify)!;
  const original = variants.find((v) => v.variant_id === "vulnerable")!;
  const fixed = variants.find((v) => v.variant_id === "fixed")!;
  [fixed.checkout_ref, original.checkout_ref] = [
    original.checkout_ref,
    fixed.checkout_ref,
  ];
  fs.writeFileSync(
    path.join(root, "input.json"),
    "\uFEFF" + JSON.stringify(dataset),
  );
  const folder = "targets # spaced";
  const run = (script: string, ...args: string[]) =>
    execFileSync(
      process.execPath,
      [
        "--experimental-strip-types",
        path.join(import.meta.dirname, script),
        "--dataset",
        "input.json",
        "--case",
        domPurify,
        "--variant",
        "fixed",
        "--repo-root",
        folder,
        ...args,
      ],
      { cwd: root, encoding: "utf8" },
    );
  run("generate-calibration-tests.mts", "--output", "rows.yaml");
  const rows = parse(fs.readFileSync(path.join(root, "rows.yaml"), "utf8"));
  assert.equal(rows.length, 1);
  assert.equal(rows[0].vars.expected_verdicts, "not_actionable");
  const target = path.join(root, folder, blindId);
  assert.equal(runtimeVars(rows[0].vars).target_repo, target);
  const dry = run("hydrate-calibration-repos.mts", "--dry-run");
  assert.ok(dry.includes(domPurify + "/fixed"));
  assert.deepEqual(
    dry
      .split("\n")
      .filter((line) => line.startsWith("  "))
      .map((line) => line.slice(2)),
    [target],
  );
  assert.ok(!fs.existsSync(path.join(root, folder)));
});
