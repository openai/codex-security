import assert from "node:assert/strict";
import test from "node:test";
import {
  planFollowUps,
  compareFollowUpSpend,
  compareFollowUpCharges,
} from "./follow-up.mts";

const plan = planFollowUps({
  seed: "pair-1",
  candidates: ["audit", "review"].map((id) => ({
    id,
    lowRisk: id === "audit",
    deferred: id === "review",
    boundaryChanged: false,
    similarToMiss: false,
  })),
  budget: 11,
  costPerReview: 5,
  audits: 1,
});

const attempts = (["targeted", "random"] as const).flatMap((arm) =>
  plan[arm].map((id) => ({ arm, id, attemptId: arm + id, cost: 5 })),
);

test("a failed attempt before a retry can put only one arm over budget", () => {
  const failed = { ...attempts[1], attemptId: "failed", cost: 2 };
  const result = compareFollowUpSpend(plan, [failed, ...attempts]);
  assert.equal(result.equalSpend, false);
  assert.deepEqual(result.targeted, {
    attempts: 3,
    knownCost: 12,
    missingCosts: 0,
    missingUnits: [],
    totalCost: 12,
    overBudget: true,
  });
  assert.equal(result.random.totalCost, 10);
  assert.equal(result.random.overBudget, false);
});

test("charge independent audits in both arms and count measured zero", () => {
  const result = compareFollowUpSpend(
    plan,
    attempts.map((attempt) => ({
      ...attempt,
      cost: attempt.id === "audit" ? 0 : 11,
    })),
  );
  assert.equal(result.equalSpend, true);
  assert.equal(result.random.overBudget, false);
  assert.equal(result.targeted.totalCost, 11);
});

test("missing audit and unpriced retry leave the comparison unknown", () => {
  const retry = { ...attempts[1], attemptId: "retry", cost: null };
  const result = compareFollowUpSpend(plan, [
    ...attempts.slice(0, 2),
    attempts[3],
    retry,
  ]);
  assert.equal(result.equalSpend, null);
  assert.equal(result.targeted.knownCost, 10);
  assert.equal(result.targeted.totalCost, null);
  assert.equal(result.targeted.missingCosts, 1);
  assert.deepEqual(result.random.missingUnits, ["audit"]);
  assert.equal(result.random.overBudget, null);
  assert.equal(result.random.totalCost, null);
});

test("reject replayed charges, unplanned work and invalid amounts", () => {
  for (const change of [
    { attemptId: attempts[0].attemptId },
    { attemptId: "" },
    { id: "other" },
    { cost: -1 },
    { cost: 0.5 },
    { cost: Number.MAX_SAFE_INTEGER },
  ]) {
    assert.throws(() =>
      compareFollowUpSpend(plan, [
        ...attempts,
        { ...attempts[3], attemptId: "extra", ...change },
      ]),
    );
  }
});

test("known charges can prove an overrun despite an unpriced attempt", () => {
  const result = compareFollowUpSpend(plan, [
    ...attempts,
    { ...attempts[0], attemptId: "retry", cost: 2 },
    { ...attempts[0], attemptId: "last", cost: null },
  ]);
  assert.equal(result.targeted.overBudget, true);
  assert.equal(result.targeted.totalCost, null);
  assert.equal(result.equalSpend, null);
});

test("a padded replay cannot make unequal charges look equal", () => {
  const charges = attempts.map((attempt) => ({
    ...attempt,
    cost: attempt.arm === "random" && attempt.id === "review" ? 10 : 5,
  }));
  assert.equal(compareFollowUpSpend(plan, charges).equalSpend, false);
  const replay = { ...charges[1], attemptId: charges[1].attemptId + " " };
  assert.throws(
    () => compareFollowUpSpend(plan, [...charges, replay]),
    /unique ID/,
  );
});

test("a priced retry cannot hide a missing bill for the first attempt", () => {
  const failed = {
    arm: "targeted" as const,
    id: "review",
    attemptId: "failed",
  };
  const executions = [
    failed,
    ...attempts.map(({ arm, id, attemptId }) => ({ arm, id, attemptId })),
  ];
  const bills = attempts
    .map(({ attemptId, cost }) => ({ attemptId, cost }))
    .reverse();
  assert.equal(compareFollowUpSpend(plan, attempts).equalSpend, true);
  const partial = compareFollowUpCharges(plan, executions, bills);
  assert.equal(partial.equalSpend, null);
  assert.equal(partial.targeted.attempts, 3);
  assert.equal(partial.targeted.missingCosts, 1);
  assert.equal(partial.targeted.knownCost, 10);
  assert.equal(partial.random.totalCost, 10);

  for (const cost of [0, 2]) {
    const result = compareFollowUpCharges(plan, executions, [
      ...bills,
      { attemptId: "failed", cost },
    ]);
    assert.deepEqual(
      result,
      compareFollowUpSpend(plan, [{ ...failed, cost }, ...attempts]),
    );
  }
});

test("reject duplicate bills, unmatched bills and duplicate executions", () => {
  const bill = { attemptId: attempts[0].attemptId, cost: 5 };
  assert.throws(
    () => compareFollowUpCharges(plan, attempts, [bill, bill]),
    /Duplicate/,
  );
  assert.throws(
    () =>
      compareFollowUpCharges(plan, attempts, [{ ...bill, attemptId: "other" }]),
    /matching execution/,
  );
  assert.throws(
    () => compareFollowUpCharges(plan, [...attempts, attempts[0]], [bill]),
    /unique ID/,
  );
});
