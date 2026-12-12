import assert from "node:assert/strict";
import test from "node:test";
import { planEffortTrial } from "./effort-plan.mts";

const work = {
  pairId: "a1",
  repository: "a",
  revision: "r1",
  scope: "src",
  runtimeVersion: "1",
  cache: "cold",
  concurrency: 2,
  arrivalsPerHour: 3,
};
const trial = {
  baseline: { model: "fixture", reasoningEffort: "default-effort" },
  candidateEffort: "alternate-effort",
  budgetMinutes: 30,
  workloads: [
    work,
    { ...work, pairId: "b1", repository: "b" },
    { ...work, pairId: "a2", revision: "r2" },
  ],
  heldOutRepositories: ["a"],
};

test("both orders keep workloads matched and reserve every revision of a repository", () => {
  for (const reverse of [true, false]) {
    const schedule = planEffortTrial(trial, () => reverse);
    const plan: typeof schedule = JSON.parse(JSON.stringify(schedule));
    assert.deepEqual(
      plan.pilot.map((w) => w.pairId),
      ["b1", "b1"],
    );
    assert.deepEqual(
      plan.final.map((w) => w.pairId),
      ["a1", "a1", "a2", "a2"],
    );
    for (const phase of [plan.pilot, plan.final]) {
      for (let i = 0; i < phase.length; i += 2) {
        const [baseline, candidate] = reverse
          ? [phase[i + 1], phase[i]]
          : [phase[i], phase[i + 1]];
        assert.equal(baseline.arm, "baseline");
        assert.equal(baseline.budgetMinutes, trial.budgetMinutes);
        assert.equal(baseline.reasoningEffort, trial.baseline.reasoningEffort);
        assert.deepEqual(candidate, {
          ...baseline,
          arm: "candidate",
          reasoningEffort: trial.candidateEffort,
        });
      }
    }
  }
});

test("rejects ambiguous pairs, missing conditions and invalid repository splits", () => {
  for (const budgetMinutes of [0, -1, NaN, Infinity]) {
    assert.throws(
      () => planEffortTrial({ ...trial, budgetMinutes }),
      /time allowance/,
    );
  }
  for (const heldOutRepositories of [[], ["a", "b"], ["c"]]) {
    assert.throws(
      () => planEffortTrial({ ...trial, heldOutRepositories }),
      /subset/,
    );
  }
  for (const change of [
    { pairId: "b1" },
    { scope: "" },
    { runtimeVersion: "" },
    { concurrency: 0 },
    { arrivalsPerHour: NaN },
  ]) {
    assert.throws(() =>
      planEffortTrial({
        ...trial,
        workloads: [{ ...work, ...change }, ...trial.workloads.slice(1)],
      }),
    );
  }
  assert.throws(
    () =>
      planEffortTrial({
        ...trial,
        candidateEffort: trial.baseline.reasoningEffort,
      }),
    /must differ/,
  );
});

test("draws a fresh order for every pair", () => {
  const orders = [true, false, false];
  const plan = planEffortTrial(trial, () => orders.shift()!);
  assert.equal(orders.length, 0);
  assert.deepEqual(
    plan.final.map((row) => row.arm),
    ["candidate", "baseline", "baseline", "candidate"],
  );
  assert.equal(plan.pilot[0].arm, "baseline");
});
