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
  plan[arm].map((id) => ({ arm, id, attemptId: arm + "-" + id, cost: 5 })),
);

test("match bills by attempt ID, including failed attempts before a retry", () => {
  const failed = { ...attempts[1], attemptId: "failed" };
  const bills = [
    { attemptId: "random-review", cost: 6 },
    { attemptId: "random-audit", cost: 3 },
    { attemptId: "targeted-review", cost: 8 },
    { attemptId: "targeted-audit", cost: 2 },
  ];
  for (const [cost, total, overBudget] of [
    [null, null, null],
    [0, 10, false],
    [2, 12, true],
  ] as const) {
    const charges =
      cost === null ? bills : [...bills, { attemptId: "failed", cost }];
    const result = compareFollowUpCharges(plan, [failed, ...attempts], charges);
    assert.deepEqual(result.targeted, {
      attempts: 3,
      knownCost: total ?? 10,
      missingCosts: cost === null ? 1 : 0,
      missingUnits: [],
      totalCost: total,
      overBudget,
    });
    assert.equal(result.random.totalCost, 9);
    assert.equal(result.random.overBudget, false);
    assert.equal(result.equalSpend, cost === null ? null : false);
  }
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
  for (const id of [plan.targeted[0], plan.targeted[0] + " "]) {
    assert.throws(
      () =>
        compareFollowUpSpend(
          { ...plan, targeted: [...plan.targeted, id] },
          attempts,
        ),
      /Duplicate follow-up unit/,
    );
  }
  // Trim only for duplicate detection. Charges must match the original ID.
  const padded = { ...plan, targeted: ["audit", " review "] };
  assert.throws(() => compareFollowUpSpend(padded, attempts), /Unplanned/);
  const exact = attempts.map((attempt) =>
    attempt.arm === "targeted" && attempt.id === "review"
      ? { ...attempt, id: " review " }
      : attempt,
  );
  assert.equal(compareFollowUpSpend(padded, exact).equalSpend, true);

  for (const change of [
    { attemptId: attempts[0].attemptId },
    { attemptId: attempts[0].attemptId + " " },
    { attemptId: " extra" },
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
