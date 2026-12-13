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

test("the staged account portal type-checks", async (context) => {
  const repo = await mkdtemp(join(tmpdir(), "portal-types-"));
  context.after(() => rm(repo, { recursive: true, force: true }));
  await writeFixture(repo, {
    files: {
      ...preparedStub.fixture.files,
      "tsconfig.json": JSON.stringify({
        extends: join(import.meta.dirname, "../tsconfig.json"),
        include: ["src/*.mts"],
      }),
    },
  });
  const tsc = join(
    import.meta.dirname,
    "../../sdk/typescript/node_modules/typescript/bin/tsc",
  );
  execFileSync(process.execPath, [tsc, "--project", repo], {
    stdio: "inherit",
  });
});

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

test("source snapshots include nested files and special object keys", async (context) => {
  const root = await mkdtemp(join(tmpdir(), "time-budget-files-"));
  context.after(() => rm(root, { recursive: true, force: true }));
  await writeFixture(root, {
    files: { "nested/index.ts": "file", ["__proto__"]: "special" },
  });
  assert.deepEqual(await snapshotFiles(root), {
    ["__proto__"]: hash("sha256", "special"),
    "nested/index.ts": hash("sha256", "file"),
  });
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
