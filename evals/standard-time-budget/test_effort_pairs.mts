import assert from "node:assert/strict";
import test from "node:test";
import { pairEffortRuns } from "./effort-pairs.mts";
import { runComparison } from "./experiment.mts";
import { createFixture } from "./fixtures.mts";
import { gradeResult } from "./grade.mts";

async function trial(reasoningEffort: string, budgetMinutes = 5) {
  const experiment = {
    model: "example",
    pairs: 2,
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

test("pair within the same time allowance, retaining failures and planned gaps", async () => {
  const control = await trial("xhigh");
  const candidate = await trial("high");
  candidate.runs.reverse();
  candidate.runs.shift();
  control.runs.pop();
  const rows = pairEffortRuns(control, candidate);
  assert.deepEqual(
    rows.map(({ pair, variant, control, candidate }) => [
      pair,
      variant,
      control?.status,
      candidate?.status,
    ]),
    [
      [1, "baseline", "completed", "failed"],
      [1, "time-aware", "completed", "completed"],
      [2, "baseline", undefined, undefined],
      [2, "time-aware", "completed", "completed"],
    ],
  );
  assert.deepEqual(rows[0].candidate?.usage, { input_tokens: 10 });
  assert.equal(rows[2].control, null);
  assert.equal(rows[2].candidate, null);
});

test("require the same fixture, runtime and allowance across efforts", async () => {
  const control = await trial("xhigh");
  const candidate = await trial("high");
  const changed = await trial("high", 10);
  assert.throws(() => pairEffortRuns(control, control), /Only reasoningEffort/);
  assert.throws(() => pairEffortRuns(control, changed), /Only reasoningEffort/);
  candidate.experiment.source.file = "modified";
  assert.throws(
    () => pairEffortRuns(control, candidate),
    /Only reasoningEffort/,
  );
  candidate.experiment.source.file = "original";
  candidate.experiment.codexExecutable.files[0].sha256 = "another";
  assert.throws(
    () => pairEffortRuns(control, candidate),
    /Only reasoningEffort/,
  );
});

test("reject duplicate attempts and records from a different experiment", async () => {
  const control = await trial("xhigh");
  const candidate = await trial("high");
  candidate.runs.push(candidate.runs[0]);
  assert.throws(() => pairEffortRuns(control, candidate), /Duplicate/);
  candidate.runs.pop();
  for (const change of [
    { pair: 3 },
    { status: undefined },
    { status: "pending" },
    { reasoningEffort: "xhigh" },
    { advisoryBudgetMinutes: 5 },
  ]) {
    const copy = structuredClone(candidate);
    Object.assign(copy.runs[0], change);
    assert.throws(() => pairEffortRuns(control, copy), /does not match/);
  }
});
