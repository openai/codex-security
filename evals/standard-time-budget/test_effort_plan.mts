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

test("a saved plan keeps each workload paired in its drawn order and repository split", () => {
  const orders = [true, false, false];
  const schedule = planEffortTrial(trial, () => orders.shift()!);
  assert.equal(orders.length, 0);
  const [a1, b1, a2] = trial.workloads;
  const baseline = (workload: typeof work) => ({
    ...workload,
    ...trial.baseline,
    budgetMinutes: trial.budgetMinutes,
    arm: "baseline",
  });
  const candidate = (workload: typeof work) => ({
    ...baseline(workload),
    arm: "candidate",
    reasoningEffort: trial.candidateEffort,
  });
  assert.deepEqual(JSON.parse(JSON.stringify(schedule)), {
    pilot: [baseline(b1), candidate(b1)],
    final: [candidate(a1), baseline(a1), baseline(a2), candidate(a2)],
  });
  assert.deepEqual(planEffortTrial(trial, () => true).pilot, [
    candidate(b1),
    baseline(b1),
  ]);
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
