import assert from "node:assert/strict";
import test from "node:test";
import { pairEffortRuns } from "./effort-pairs.mts";
import { runComparison } from "./experiment.mts";
import { createFixture } from "./fixtures.mts";
import { gradeResult } from "./grade.mts";

async function trial(reasoningEffort: string, budgetMinutes = 5) {
  const experiment = {
    model: "example",
    pairs: 3,
    budgetMinutes,
    reasoningEffort,
    source: { file: "original" },
    evaluator: { grade: "a" },
    sdk: { api: "b" },
    plugin: { skill: "c" },
    codexExecutable: { files: [{ path: "codex", sha256: "d" }] },
  };
  const fixture = createFixture();
  const semanticResult = { findings: [] };
  const runs = await runComparison({
    config: experiment,
    prepared: { fixture, repo: "example", runtime: "example" },
    run: async (_, { pair, variant, observation }) => {
      if (reasoningEffort === "high" && pair === 1 && variant === "baseline") {
        observation.usage = { input_tokens: 10 };
        throw new Error("interrupted");
      }
      return { semanticResult, report: gradeResult(semanticResult, fixture) };
    },
  });
  return { experiment, runs };
}

const control = await trial("xhigh");
const candidate = await trial("high");

test("pair by allowance, retaining failed and one-sided results", () => {
  const [failed, timed, , baseline] = candidate.runs;
  const rows = pairEffortRuns(
    { ...control, runs: control.runs.slice(0, 3) },
    { ...candidate, runs: [baseline, timed, failed] },
  );
  assert.deepEqual(
    rows.map(({ pair, variant, control, candidate }) => [
      pair,
      variant,
      control && control.status,
      candidate && candidate.status,
    ]),
    [
      [1, "baseline", "completed", "failed"],
      [1, "time-aware", "completed", "completed"],
      [2, "baseline", null, "completed"],
      [2, "time-aware", "completed", null],
      [3, "baseline", null, null],
      [3, "time-aware", null, null],
    ],
  );
  assert.deepEqual(rows[0].candidate?.usage, { input_tokens: 10 });
});

test("require the same fixture, runtime and allowance across efforts", async () => {
  const changed = await trial("high", 10);
  assert.throws(() => pairEffortRuns(control, control), /Only reasoningEffort/);
  assert.throws(() => pairEffortRuns(control, changed), /Only reasoningEffort/);
  for (const change of [
    { source: { file: "modified" } },
    { codexExecutable: { files: [{ path: "codex", sha256: "another" }] } },
  ]) {
    const experiment = { ...candidate.experiment, ...change };
    assert.throws(
      () => pairEffortRuns(control, { ...candidate, experiment }),
      /Only reasoningEffort/,
    );
  }
});

test("reject duplicate attempts and records from a different experiment", () => {
  const [first] = candidate.runs;
  assert.throws(
    () => pairEffortRuns(control, { ...candidate, runs: [first, first] }),
    /Duplicate/,
  );
  for (const change of [
    { pair: 4 },
    { status: undefined },
    { status: "pending" },
    { reasoningEffort: "xhigh" },
    { advisoryBudgetMinutes: 5 },
  ]) {
    const runs = [Object.assign({ ...first }, change)];
    assert.throws(
      () => pairEffortRuns(control, { ...candidate, runs }),
      /does not match/,
    );
  }
});
