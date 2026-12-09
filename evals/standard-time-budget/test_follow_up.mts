import assert from "node:assert/strict";
import test from "node:test";
import { planFollowUps } from "./follow-up.mts";

const candidates = Array.from({ length: 8 }, (_, i) => ({
  id: `unit-${i}`,
  lowRisk: i >= 5,
  deferred: i <= 1,
  boundaryChanged: i === 0 || i === 2,
  similarToMiss: i === 0 || i === 3,
}));
const trial = {
  seed: "pair-1",
  candidates,
  budget: 17,
  costPerReview: 5,
  audits: 1,
};

test("charge the shared audit once per arm and replay after input reordering", () => {
  const plan = planFollowUps(trial);
  assert.deepEqual(plan, {
    targeted: ["unit-7", "unit-0", "unit-2"],
    random: ["unit-7", "unit-3", "unit-1"],
    audits: ["unit-7"],
    first: "targeted",
    allocated: 15,
    unspent: 2,
  });
  assert.deepEqual(
    planFollowUps({ ...trial, candidates: [...candidates].reverse() }),
    plan,
  );
});

test("target each first-pass signal without biasing the control", () => {
  const original = planFollowUps(trial);
  for (const signal of ["deferred", "boundaryChanged", "similarToMiss"]) {
    const changed = candidates.map(({ id, lowRisk }) => ({
      id,
      lowRisk,
      deferred: false,
      boundaryChanged: false,
      similarToMiss: false,
      [signal]: id === "unit-4",
    }));
    const plan = planFollowUps({ ...trial, candidates: changed });
    assert.equal(plan.targeted[1], "unit-4");
    assert.deepEqual(plan.random, original.random);
    assert.deepEqual(plan.audits, original.audits);
  }
});

test("vary arm order and audits while respecting equal caps without replacement", () => {
  const orders = new Set<string>();
  const audited = new Set<string>();
  for (let i = 0; i < 64; i++) {
    const plan = planFollowUps({ ...trial, seed: `pair-${i}` });
    orders.add(plan.first);
    const [audit] = plan.audits;
    audited.add(audit);
    for (const arm of [plan.targeted, plan.random]) {
      assert.equal(new Set(arm).size, 3);
      assert.ok(arm.includes(audit));
      assert.equal(arm.length * trial.costPerReview, plan.allocated);
    }
  }
  assert.deepEqual(orders, new Set(["random", "targeted"]));
  assert.deepEqual(audited, new Set(["unit-5", "unit-6", "unit-7"]));
});

test("a padded copy of an audit cannot consume a second review slot", () => {
  const audit = candidates[7];
  assert.throws(
    () =>
      planFollowUps({
        ...trial,
        candidates: [audit, { ...audit, id: " " + audit.id }],
      }),
    /unique ID/,
  );
});

test("leave excess budget unused when the pool or budget runs out", () => {
  for (const budget of [0, 4, 5, 100]) {
    const plan = planFollowUps({ ...trial, audits: 0, budget });
    const count = Math.min(8, Math.floor(budget / 5));
    assert.equal(plan.targeted.length, count);
    assert.equal(plan.random.length, count);
    assert.equal(plan.unspent, budget - count * 5);
  }
});

test("reject duplicate units, invalid charges and infeasible audit requests", () => {
  for (const changes of [
    { candidates: [...candidates, candidates[0]] },
    { budget: -1 },
    { costPerReview: 0 },
    { costPerReview: 0.5 },
    { audits: 4, budget: 50 },
    { audits: 2, budget: 5 },
  ]) {
    assert.throws(() => planFollowUps({ ...trial, ...changes }));
  }
});
