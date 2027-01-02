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
const unlabeled = candidates.map(({ id, lowRisk }) => ({
  id,
  lowRisk,
  deferred: false,
  boundaryChanged: false,
  similarToMiss: false,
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
    dispatchOrder: "selection",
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
    const changed = unlabeled.map((unit) => ({
      ...unit,
      [signal]: unit.id === "unit-4",
    }));
    const plan = planFollowUps({ ...trial, candidates: changed });
    assert.equal(plan.targeted[1], "unit-4");
    assert.deepEqual(plan.random, original.random);
    assert.deepEqual(plan.audits, original.audits);
  }
});

test("leave excess budget unused when the pool or budget runs out", () => {
  for (const [budget, count, unspent] of [
    [0, 0, 0],
    [4, 0, 4],
    [5, 1, 0],
    [100, 8, 60],
  ]) {
    const plan = planFollowUps({ ...trial, audits: 0, budget });
    assert.equal(plan.targeted.length, count);
    assert.equal(plan.random.length, count);
    assert.equal(plan.unspent, unspent);
  }
});

test("reject duplicate units, invalid charges and infeasible audit requests", () => {
  for (const changes of [
    { candidates: [...candidates, candidates[0]] },
    {
      candidates: [
        ...candidates,
        { ...candidates[0], id: " " + candidates[0].id },
      ],
    },
    { budget: -1 },
    { costPerReview: 0 },
    { costPerReview: 0.5 },
    { audits: 4, budget: 50 },
    { audits: 2, budget: 5 },
  ]) {
    assert.throws(() => planFollowUps({ ...trial, ...changes }));
  }
});

test("vary audits and arm order while keeping dispatch independent of selection", () => {
  const first = new Set<string>();
  const audits = new Set<string>();
  const orders = new Set<string>();
  // All three audits, both starting arms and a tie break against unit-0.
  for (const seed of ["pair-1", "pair-8", "pair-12", "pair-15"]) {
    const pair = { ...trial, seed };
    const original = planFollowUps(pair);
    const [audit] = original.audits;
    first.add(original.first);
    audits.add(audit);
    assert.equal(original.allocated, 15);
    assert.equal(original.targeted[1], "unit-0");
    for (const arm of [original.targeted, original.random]) {
      assert.equal(arm[0], audit);
      assert.equal(arm.length, 3);
      assert.equal(new Set(arm).size, 3);
    }

    const randomized = { ...pair, dispatchOrder: "randomized" as const };
    const full = planFollowUps({ ...randomized, budget: 40 });
    const control = { ...pair, budget: 40, candidates: unlabeled, audits: 0 };
    assert.deepEqual(full.targeted, full.random);
    assert.notDeepEqual(full.random, planFollowUps(control).random);
    assert.deepEqual(
      planFollowUps({ ...control, dispatchOrder: "randomized" }).targeted,
      full.targeted,
    );
    orders.add(full.targeted.join(","));

    // Each smaller sample follows the same order, even for shared audits.
    const plan = planFollowUps(randomized);
    assert.deepEqual(plan, {
      ...original,
      dispatchOrder: "randomized",
      targeted: full.targeted.filter((id) => original.targeted.includes(id)),
      random: full.random.filter((id) => original.random.includes(id)),
    });
    assert.deepEqual(
      planFollowUps({ ...randomized, candidates: [...candidates].reverse() }),
      plan,
    );
  }
  assert.deepEqual(first, new Set(["random", "targeted"]));
  assert.deepEqual(audits, new Set(["unit-5", "unit-6", "unit-7"]));
  assert.ok(orders.size > 1);
});
