#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import os from "node:os";
import { pathToFileURL } from "node:url";
import fs from "node:fs";
import path from "node:path";
import { parse } from "yaml";
import { beforeAll } from "../assertions/sastbench-metrics.mts";

const sastbenchRoot = path.resolve(import.meta.dirname, "..");
const evalRoot = path.resolve(sastbenchRoot, "..");
const configAt = (name: string) =>
  parse(fs.readFileSync(path.join(evalRoot, name), "utf8"));
const full = "sastbench/promptfooconfig.sastbench.yaml";
const sample = "sastbench/promptfooconfig.sastbench-sample.yaml";
const entryConfig = configAt(full);
const sampleConfig = configAt(sample);
const config = configAt(entryConfig.$ref);
const packageJson = JSON.parse(
  fs.readFileSync(path.join(evalRoot, "package.json"), "utf8"),
);
const provider = configAt(config.providers[0].$ref);
assert.match(provider.id, /^openai:codex-sdk:/);
assert.deepEqual(provider.config.additional_directories, [
  "{{env.SASTBENCH_GIT_CACHE_ROOT}}",
  "{{target_repo}}",
]);
assert.equal(provider.config.cli_env, undefined);
assert.equal(config.evaluateOptions?.maxConcurrency, undefined);
assert.equal(config.tests, "file://./scripts/sastbench-lib.mts:generateTests");
assert.deepEqual(
  config.defaultTest.assert.map(
    (assertion: { metric: string }) => assertion.metric,
  ),
  ["schema_valid", "strict_case_correct"],
);
assert.ok(
  config.extensions.includes(
    "file://./assertions/sastbench-metrics.mts:afterEach",
  ),
);
assert.ok(
  config.extensions.includes(
    "file://./assertions/sastbench-metrics.mts:beforeAll",
  ),
);
const derivedMetrics = new Map(
  beforeAll({ suite: config }).suite.derivedMetrics.map(
    ({ name, value }) => [name, value] as const,
  ),
);
for (const metric of [
  "strict_precision",
  "strict_recall",
  "strict_f1",
  "strict_f2",
  "strict_mcc",
  "decided_coverage",
  "true_positive_retention",
  "unsafe_closure_rate",
  "false_alert_auto_closure_rate",
  "false_alert_escalation_rate",
  "confirmed_precision",
  "abstention_rate",
  "remaining_analyst_workload",
  "execution_or_parse_error_rate",
]) {
  assert.ok(derivedMetrics.has(metric), `Missing aggregate metric: ${metric}`);
}
const strict = { strict_tp: 2, strict_tn: 3, strict_fp: 1, strict_fn: 2 };
assert.equal(
  derivedMetrics.get("strict_accuracy")?.({
    ...strict,
    positive_cases: 4,
    negative_cases: 4,
  }),
  5 / 8,
);
assert.equal(derivedMetrics.get("strict_mcc")?.(strict), 4 / Math.sqrt(240));
assert.equal(
  derivedMetrics.get("strict_mcc")?.({
    strict_tp: 0,
    strict_tn: 0,
    strict_fp: 0,
    strict_fn: 0,
  }),
  0,
);
assert.equal(sampleConfig.$ref, entryConfig.$ref);
assert.equal(
  sampleConfig.tests,
  "file://./scripts/sastbench-lib.mts:generateSampleTests",
);
assert.equal(sampleConfig.providers, undefined);
assert.equal(sampleConfig.derivedMetrics, undefined);

for (const [command, file] of [
  ["sastbench", full],
  ["sastbench:sample", sample],
]) {
  const args = packageJson.scripts["eval:" + command];
  assert.ok(args.includes("run-promptfoo.mts eval -c ./" + file));
  assert.match(args, /--no-cache/);
  assert.match(args, /--no-share/);
  assert.doesNotMatch(args, /--filter-range|PROMPTFOO_FAILED_TEST_EXIT_CODE/);
  assert.ok(
    packageJson.scripts["validate:" + command].includes(
      "run-promptfoo.mts validate config -c ./" + file,
    ),
  );
}
assert.doesNotMatch(packageJson.scripts["eval:sastbench"], /--max-concurrency/);
assert.match(
  packageJson.scripts["eval:sastbench:sample"],
  /--max-concurrency 32\b/,
);

const dispatchRoot = fs.mkdtempSync(
  path.join(os.tmpdir(), "sastbench-dispatch-"),
);
try {
  const runner = path.join(evalRoot, "scripts", "run-promptfoo.mts");
  const modules = [
    runner,
    path.join(evalRoot, "scripts", "generate-calibration-tests.mts"),
    path.join(evalRoot, "scripts", "hydrate-calibration-repos.mts"),
    path.join(sastbenchRoot, "scripts", "install-sastbench.mts"),
    path.join(sastbenchRoot, "scripts", "hydrate-sastbench-repos.mts"),
  ].map((module) => pathToFileURL(module).href);
  const env = {
    PROMPTFOO_CONFIG_DIR: dispatchRoot,
    PROMPTFOO_DISABLE_TELEMETRY: "1",
    PROMPTFOO_DISABLE_UPDATE: "1",
  };
  const imported = execFileSync(
    process.execPath,
    [
      "--experimental-strip-types",
      "--input-type=module",
      "--eval",
      "for (const module of " +
        JSON.stringify(modules) +
        ") await import(module);",
      "-",
    ],
    { encoding: "utf8", env: { ...process.env, ...env } },
  );
  assert.equal(imported, "");

  // Promptfoo aggregates metrics after running the configured assertion and hook.
  // The local provider emits all six label/verdict combinations plus two distinct failures.
  Object.assign(process.env, env);
  const { evaluate } = await import("promptfoo");
  const local = (ref: string) =>
    ref.replace("file://./", "file://" + sastbenchRoot + "/");
  const verdict = config.defaultTest.assert[1];
  const row = (
    ground_truth: string,
    case_id: string,
    sample_weight?: number,
  ) => ({ vars: { case_id }, metadata: { ground_truth, sample_weight } });
  const pos = "true_positive";
  const neg = "false_positive";
  const result = await evaluate(
    {
      writeLatestResults: false,
      extensions: config.extensions.map(local),
      derivedMetrics: config.derivedMetrics,
      defaultTest: { assert: [{ ...verdict, value: local(verdict.value) }] },
      prompts: ["{{case_id}}"],
      providers: [
        {
          id: () => "synthetic",
          async callApi(id: string) {
            if (id === "unavailable") return { error: "worker offline" };
            if (id === "malformed") return { output: "invalid output" };
            const finding = {
              input_id: id,
              source_type: "scanner_ticket",
              verdict: id.split("-")[1],
            };
            const json = JSON.stringify({
              schema_version: "triage-finding/v0",
              findings: [finding],
            });
            return { output: "```json\n" + json + "\n```" };
          },
        },
      ],
      tests: [
        row(pos, "p-confirmed", 4),
        row(pos, "p-not_actionable", 1),
        row(pos, "p-needs_review", 1.5),
        row(pos, "unavailable", 1.5),
        row(neg, "n-not_actionable", 3),
        row(neg, "n-confirmed", 2),
        row(neg, "n-needs_review", 4),
        row(neg, "malformed"),
      ],
    },
    { cache: false },
  );
  const { results } = await result.toEvaluateSummary();
  assert.equal(results.length, 8);
  assert.deepEqual(
    results
      .filter((r) => r.success)
      .map((r) => r.vars.case_id)
      .sort(),
    ["n-not_actionable", "p-confirmed"],
  );
  assert.partialDeepStrictEqual(
    results.find((r) => r.vars.case_id === "p-confirmed")!.metadata,
    { sastbench: { status: "ok", verdict: "confirmed" } },
  );
  const failed = results.find((r) => r.vars.case_id === "unavailable")!;
  assert.partialDeepStrictEqual(failed.metadata, {
    sastbench: { status: "model_error", error: "worker offline" },
  });
  // Strict scoring represents 18 cases (8 positives and 10 negatives) including
  // errors and abstentions. Ten cases have a decision: TP 4, TN 3, FP 2, FN 1.
  const scores = result.prompts[0].metrics!.namedScores;
  assert.partialDeepStrictEqual(scores, {
    strict_case_correct: 2,
    strict_tp: 4,
    strict_tn: 3,
    strict_fp: 7,
    strict_fn: 4,
    strict_precision: 4 / 11,
    strict_recall: 0.5,
    strict_f1: 8 / 19,
    strict_f2: 20 / 43,
    strict_accuracy: 7 / 18,
    strict_mcc: -16 / Math.sqrt(6160),
    decided_tp: 4,
    decided_tn: 3,
    decided_fp: 2,
    decided_fn: 1,
    decided_coverage: 10 / 18,
    decided_precision: 4 / 6,
    decided_recall: 4 / 5,
    decided_f1: 8 / 11,
    decided_f2: 20 / 26,
    decided_accuracy: 0.7,
    decided_mcc: 10 / Math.sqrt(600),
    true_positive_retention: 5.5 / 8,
    unsafe_closure_rate: 1 / 8,
    false_alert_auto_closure_rate: 3 / 10,
    false_alert_escalation_rate: 4 / 10,
    confirmed_precision: 4 / 6,
    abstention_rate: 5.5 / 18,
    remaining_analyst_workload: 14 / 18,
    execution_or_parse_error_rate: 2.5 / 18,
    model_error: 1.5,
    invalid_output: 1,
  });

  // Promptfoo reports a thrown JavaScript grader as a failed assertion,
  // even when the provider supplied a complete verdict.
  const grader = path.join(dispatchRoot, "grader.mjs");
  fs.writeFileSync(
    grader,
    'export default () => { throw new Error("grading aborted"); };',
  );
  const failedGrade = await evaluate(
    {
      writeLatestResults: false,
      extensions: config.extensions.map(local),
      prompts: ["{{case_id}}"],
      providers: [
        {
          id: () => "synthetic",
          async callApi() {
            return {
              output: results.find((r) => r.vars.case_id === "n-confirmed")!
                .response!.output,
            };
          },
        },
      ],
      tests: [
        {
          ...row(neg, "n-confirmed", 2.5),
          assert: [
            { ...verdict, value: local(verdict.value) },
            { type: "javascript", value: "file://" + grader },
          ],
        },
      ],
    },
    { cache: false },
  );
  const [failure] = (await failedGrade.toEvaluateSummary()).results;
  assert.partialDeepStrictEqual(failure.metadata, {
    sastbench: { status: "evaluation_error", verdict: null },
  });
  assert.partialDeepStrictEqual(failure.namedScores, {
    evaluation_error: 2.5,
    strict_fp: 2.5,
    decided_cases: 0,
    confirmed_total: 0,
  });
} finally {
  fs.rmSync(dispatchRoot, { recursive: true, force: true });
}
