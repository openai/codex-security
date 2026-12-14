import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, open, readdir, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { writeFixture } from "../secret-discovery/fixtures.mts";
import {
  createFixture,
  prepareStandardEval,
  type PreparedStandardEval,
} from "./fixtures.mts";
import { gradeResult, type Result } from "./grade.mts";
import {
  runComparison,
  saveJson,
  snapshotEvaluator,
  snapshotFiles,
  validateExperiment,
  type RunRecord,
} from "./experiment.mts";

const config = { model: "eval-model", pairs: 2, budgetMinutes: 5 };
const preparedStub: PreparedStandardEval = {
  repo: "/synthetic/repo",
  runtime: "/synthetic/runtime",
  fixture: createFixture(),
};

const semanticResult = { findings: [] };
const result = {
  report: gradeResult(semanticResult, preparedStub.fixture),
  semanticResult,
};

test("readers keep the last complete attempt list during an update", async (context) => {
  const root = await mkdtemp(join(tmpdir(), "time-budget-report-"));
  context.after(() => rm(root, { recursive: true, force: true }));
  const path = join(root, "runs.json");
  const failed = { status: "failed", usage: { input_tokens: 12 } };
  await saveJson(path, [failed]);
  const reader = await open(path, "r");
  const attempts = [failed, { status: "completed" }];
  try {
    await saveJson(path, attempts);
    assert.deepEqual(JSON.parse(await reader.readFile("utf8")), [failed]);
  } finally {
    await reader.close();
  }
  assert.deepEqual(JSON.parse(await readFile(path, "utf8")), attempts);

  const blocked = join(root, "summary.json");
  await mkdir(blocked);
  await assert.rejects(saveJson(blocked, {}));
  assert.deepEqual((await readdir(root)).sort(), ["runs.json", "summary.json"]);
});

test("evaluator provenance tracks implementation and shared helpers, not reports", async (context) => {
  const root = await mkdtemp(join(tmpdir(), "time-budget-provenance-"));
  context.after(() => rm(root, { recursive: true, force: true }));
  const directory = join(root, "standard-time-budget");
  const sources = [
    "run.mts",
    "production.mts",
    "experiment.mts",
    "fixtures.mts",
    "grade.mts",
    "summary.mts",
    "../secret-discovery/fixtures.mts",
    "../secret-discovery/runtime.mts",
  ];
  await writeFixture(directory, {
    files: {
      ...Object.fromEntries(
        sources.map((path) => [path, `content of ${path}`]),
      ),
      "reports/run-123/experiment.json": "generated report",
    },
  });
  assert.deepEqual(
    await snapshotEvaluator(directory),
    Object.fromEntries(
      sources.map((path) => [path, hash("sha256", `content of ${path}`)]),
    ),
  );
});

test("stages only source and alternates the advisory budget, measuring runner time alone", async (context) => {
  const root = await mkdtemp(join(tmpdir(), "time-budget-eval-"));
  context.after(() => rm(root, { recursive: true, force: true }));
  const prepared = await prepareStandardEval(root, "/synthetic/plugin");
  const sourceBefore = await snapshotFiles(prepared.repo);
  assert.deepEqual(
    Object.keys(sourceBefore).sort(),
    Object.keys(prepared.fixture.files).sort(),
  );
  let elapsed = 0;
  const budgets: (number | undefined)[] = [];
  const records = await runComparison({
    prepared,
    config,
    elapsedNow: () => elapsed,
    onStart: async () => {
      elapsed += 60_000;
    },
    run: async (_, { maxTimeMinutes }) => {
      budgets.push(maxTimeMinutes);
      elapsed += maxTimeMinutes ? 400_000 : 1_000;
      return result;
    },
    onResult: async () => {
      elapsed += 60_000;
    },
  });
  assert.deepEqual(budgets, [undefined, 5, 5, undefined]);
  assert.deepEqual(
    records.map(({ pair, variant, elapsedMs, status }) => [
      pair,
      variant,
      elapsedMs,
      status,
    ]),
    [
      [1, "baseline", 1_000, "completed"],
      [1, "time-aware", 400_000, "completed"],
      [2, "time-aware", 400_000, "completed"],
      [2, "baseline", 1_000, "completed"],
    ],
  );
});

test("retains exact failures and still runs the paired arm", async () => {
  const saved: [number, string, Result | undefined][] = [];
  const records = await runComparison({
    prepared: preparedStub,
    config: { ...config, pairs: 1 },
    run: async (_, { variant }) => {
      if (variant === "baseline")
        throw new Error("model stream failed: synthetic diagnostic");
      return result;
    },
    onResult: async (record, semantic, records) =>
      saved.push([records.length, record.status, semantic]),
  });
  assert.deepEqual(saved, [
    [1, "failed", undefined],
    [2, "completed", semanticResult],
  ]);
  assert.equal(records[0].error, "model stream failed: synthetic diagnostic");
  assert.equal(records[0].promptSha256, null);
  assert.equal(records[0].status, "failed");
  assert.equal(records[0].expectedCount, preparedStub.fixture.positives.length);
});

test("explicit cancellation saves the interrupted attempt and stops the comparison", async () => {
  const controller = new AbortController();
  const saved: RunRecord[] = [];
  let calls = 0;
  await assert.rejects(
    runComparison({
      prepared: preparedStub,
      config,
      signal: controller.signal,
      run: async (_prepared, { signal }) => {
        calls += 1;
        controller.abort(new Error("user canceled"));
        signal!.throwIfAborted();
        throw new Error("Cancellation should abort the runner");
      },
      onResult: async (record) => saved.push(record),
    }),
    /user canceled/,
  );
  assert.equal(calls, 1);
  assert.equal(saved.length, 1);
  assert.equal(saved[0].error, "user canceled");
});

test("requires an explicit model and valid experiment sizes without imposing a cap", () => {
  for (const change of [
    { model: "" },
    { reasoningEffort: " " },
    { pairs: 0 },
    { pairs: 1.5 },
    { budgetMinutes: 0 },
    { budgetMinutes: Infinity },
  ]) {
    assert.throws(() => validateExperiment({ ...config, ...change }));
  }
  assert.deepEqual(
    validateExperiment({ ...config, pairs: 100, budgetMinutes: 0.25 }),
    { ...config, pairs: 100, budgetMinutes: 0.25, reasoningEffort: "xhigh" },
  );
});

test("regrading shared cases exposes a release regression hidden by new cases", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "comparison-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const error = "Failed in /synthetic/run-2";
  const runs = await runComparison({
    prepared: preparedStub,
    config: { ...config, pairs: 1 },
    run: async (_, { variant, observation }) => {
      if (variant === "time-aware") {
        observation.archived = result;
        throw new Error(error);
      }
      return result; // The original score missed all the saved findings.
    },
  });
  const fixture = createFixture();
  const { positives, controls, files } = fixture;
  const [lost, kept] = positives;
  const [shared, extra, moved, reclassified, edited] = controls;
  const save = (side: string, found: typeof positives) => {
    const findings = found.map(({ id, path, line, cwes }) => {
      const location = { path, startLine: line };
      const code = files[path].split("\n")[line - 1];
      return {
        title: id,
        locations: [location],
        taxonomy: { cwe: [cwes[0]] },
        codeEvidence: [{ ...location, role: "root_control", code }],
      };
    });
    const source = Object.fromEntries(
      Object.entries(files).map(([path, text]) => [path, hash("sha256", text)]),
    );
    const saved = JSON.stringify({ findings });
    return writeFixture(join(root, side), {
      files: {
        "fixture.json": JSON.stringify(fixture),
        "experiment.json": JSON.stringify({ ...config, evaluator: {}, source }),
        "runs.json": JSON.stringify(runs),
        "pair-1-baseline/result.json": saved,
        "pair-1-time-aware/result.json": saved,
      },
    });
  };

  fixture.positives = positives.slice(0, 4);
  fixture.controls = [shared, moved, reclassified, edited];
  await save("before", [lost, kept, shared]);
  fixture.positives = positives.slice(0, 7);
  fixture.controls = controls;
  moved.line++;
  reclassified.cwes = ["CWE-20"];
  files[edited.path] += "\n";
  await save("after", [kept, ...positives.slice(4, 7), extra]);

  const script = join(import.meta.dirname, "compare.mts");
  const { corpus, arms } = JSON.parse(
    execFileSync(
      process.execPath,
      ["--experimental-strip-types", script, "before", "after"],
      { cwd: root, encoding: "utf8" },
    ),
  );
  const { reference, candidate, comparableRecallDelta } = arms.baseline;
  assert.deepEqual(corpus.controls.changed, [
    moved.id,
    reclassified.id,
    edited.id,
  ]);
  assert.ok(candidate.meanRecall > reference.meanRecall);
  assert.equal(comparableRecallDelta, -0.25);
  assert.equal(reference.comparableSafeControlFindings, 1);
  assert.partialDeepStrictEqual(candidate, {
    caseRecall: { [lost.id]: 0 },
    comparableHitsPerRun: [{ pair: 1, hits: 1 }],
    comparableSafeControlFindings: 0,
    usage: { total_tokens: null, missingUsageRuns: 1 },
  });
  const failed = arms["time-aware"];
  assert.equal(failed.comparableRecallDelta, null);
  assert.equal(failed.reference.missing, 1);
  assert.equal(failed.reference.delivery.foundCount, 2);
  assert.deepEqual(failed.reference.failures, [{ pair: 1, error }]);
});
