import assert from "node:assert/strict";
import test from "node:test";
import { planEffortTrial } from "./effort-plan.mts";
import { checkRuntime, checkTrialAttempts } from "./runtime-check.mts";

const plan = { runtimeVersion: "1", model: "model-a", reasoningEffort: "high" };
const turn = { model: "model-a", reasoningEffort: "high" };
const main = { delegated: false, cliVersion: "1", turns: [turn] };

test("a matching retry cannot hide earlier settings changes or unknowns", () => {
  const worker = {
    delegated: true,
    cliVersion: "2",
    turns: [turn, { model: null, reasoningEffort: "medium" }, turn],
  };
  const attempts = [
    { status: "failed", sessions: [main, worker] },
    { status: "completed", sessions: [main] },
  ];
  assert.deepEqual(checkRuntime(plan, attempts), [
    {
      missing: ["sessions[1].turns[1].model"],
      differences: [
        { field: "sessions[1].cliVersion", expected: "1", observed: "2" },
        {
          field: "sessions[1].turns[1].reasoningEffort",
          expected: "high",
          observed: "medium",
        },
      ],
    },
    { missing: [], differences: [] },
  ]);
});

test("missing sessions and workers without a main session leave gaps", () => {
  const worker = { delegated: true, cliVersion: null, turns: [] };
  const results = checkRuntime(plan, [
    {},
    { sessions: [] },
    { sessions: [worker] },
  ]);
  assert.deepEqual(
    results.map((result) => result.missing),
    [
      ["main session"],
      ["main session"],
      ["main session", "sessions[0].cliVersion", "sessions[0].turns"],
    ],
  );
  assert.throws(() => checkRuntime(plan, []), /No attempts/);
  assert.throws(() => checkRuntime({ ...plan, model: "" }, [{}]), /Specify/);
});

const workload = {
  pairId: "p1",
  arm: "candidate" as const,
  repository: "alpha",
  revision: "a1",
  scope: "src",
  cache: "cold",
  concurrency: 2,
  arrivalsPerHour: 0.5,
  budgetMinutes: 1.25,
};
const conditions = { ...workload, runtimeVersion: plan.runtimeVersion };
const [scheduled] = planEffortTrial(
  {
    baseline: { model: plan.model, reasoningEffort: "low" },
    candidateEffort: plan.reasoningEffort,
    budgetMinutes: 1.25,
    workloads: [
      conditions,
      { ...conditions, pairId: "p2", repository: "beta" },
    ],
    heldOutRepositories: ["beta"],
  },
  () => true,
).pilot;

test("a matching observation cannot make a padded revision valid", () => {
  const revision = "a1 ";
  assert.throws(
    () =>
      checkTrialAttempts({ ...scheduled, revision }, [
        { sessions: [main], workload: { ...workload, revision } },
      ]),
    /revision/,
  );
  const [attempt] = checkTrialAttempts(scheduled, [
    { sessions: [main], workload: { ...workload, revision } },
  ]);
  assert.deepEqual(attempt.workload.differences, [
    { field: "revision", expected: "a1", observed: revision },
  ]);
});

test("a saved schedule must name a known trial arm", () => {
  const saved = JSON.parse(JSON.stringify({ ...scheduled, arm: "other" }));
  assert.throws(() => checkTrialAttempts(saved, [{}]), /arm/);
});

test("matching settings and a successful retry do not hide workload drift", () => {
  const attempts = [
    {
      status: "failed",
      sessions: [main],
      workload: {
        ...workload,
        revision: "a2",
        scope: "docs",
        cache: "warm",
        concurrency: 1,
        arrivalsPerHour: 2,
      },
    },
    { status: "completed", sessions: [main], workload },
  ];
  const clean = { missing: [], differences: [] };
  const [failed, retry] = checkTrialAttempts(scheduled, attempts);
  assert.deepEqual(failed.runtime, clean);
  assert.deepEqual(failed.workload.differences, [
    { field: "revision", expected: "a1", observed: "a2" },
    { field: "scope", expected: "src", observed: "docs" },
    { field: "cache", expected: "cold", observed: "warm" },
    { field: "concurrency", expected: 2, observed: 1 },
    { field: "arrivalsPerHour", expected: 0.5, observed: 2 },
  ]);
  assert.deepEqual(retry, { runtime: clean, workload: clean });

  const [missing, changed, matched] = checkTrialAttempts(
    scheduled,
    [undefined, 30, 1.25].map((maxTimeMinutes) => ({
      sessions: [main],
      workload: { ...workload, budgetMinutes: maxTimeMinutes },
    })),
  );
  assert.deepEqual(missing.workload.missing, ["budgetMinutes"]);
  assert.deepEqual(changed.workload.differences, [
    { field: "budgetMinutes", expected: 1.25, observed: 30 },
  ]);
  assert.deepEqual(matched, { runtime: clean, workload: clean });
  for (const budgetMinutes of [0, -1, NaN, Infinity]) {
    assert.throws(
      () => checkTrialAttempts({ ...scheduled, budgetMinutes }, [{}]),
      /allowance/,
    );
  }
});

test("missing scheduler observations and misassigned attempts stay visible", () => {
  const [unknown, wrong] = checkTrialAttempts(scheduled, [
    {},
    {
      workload: {
        ...workload,
        pairId: "p2",
        arm: "baseline",
        repository: "beta",
        scope: " ",
        cache: null,
      },
    },
  ]);
  assert.deepEqual(unknown.runtime.missing, ["main session"]);
  assert.deepEqual(unknown.workload.missing, Object.keys(workload));
  assert.deepEqual(wrong.workload.missing, ["scope", "cache"]);
  assert.deepEqual(
    wrong.workload.differences.map(({ field }) => field),
    ["pairId", "arm", "repository"],
  );
  assert.throws(
    () => checkTrialAttempts({ ...scheduled, concurrency: 0 }, [{}]),
    /concurrency/,
  );
});
