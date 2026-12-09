import assert from "node:assert/strict";
import test from "node:test";
import { summarizeDelivery, type DeliveryPair } from "./delivery.mts";

function review(issueId: string, visibleMs = 10, confirmed = true) {
  return { issueId, confirmed, visibleMs, reviewMinutes: 2 };
}

function pair(pairId = "1"): DeliveryPair {
  return {
    repository: "sample",
    revision: "a",
    pairId,
    known: [
      { issueId: "a", severity: "critical" },
      { issueId: "b", severity: "high" },
      { issueId: "c", severity: "medium" },
      { issueId: "d", severity: "low" },
      { issueId: "e", severity: "low" },
    ],
    baseline: {
      completedMs: 11,
      costsUsd: [1],
      reviews: ["a", "b", "c", "d"].map((id) => review(id)),
    },
    candidate: {
      completedMs: 9,
      costsUsd: [1],
      reviews: ["a", "b", "c", "d", "e"].map((id) => review(id, 8)),
    },
  };
}

test("zero critical losses can still leave substantial uncertainty", () => {
  const pairs = Array.from({ length: 12 }, (_, i) => ({
    ...pair(),
    repository: `sample-${i}`,
  }));
  const { criticalRetention } = summarizeDelivery(pairs, 10);
  assert.equal(criticalRetention.baselineDetections, 12);
  assert.equal(criticalRetention.losses, 0);
  assert.equal(criticalRetention.repositories, 12);
  const upper = criticalRetention.zeroLossUpper95IfIndependent;
  assert.ok(upper !== null);
  assert.equal(upper.toFixed(4), "0.2209");
  assert.ok(Math.abs((1 - upper) ** 12 - 0.05) < 1e-12);
});

test("repetitions across revisions do not strengthen the bound", () => {
  const repeat = pair("2");
  repeat.revision = "b";
  assert.deepEqual(summarizeDelivery([pair(), repeat], 10).criticalRetention, {
    baselineDetections: 2,
    losses: 0,
    repositories: 1,
    zeroLossUpper95IfIndependent: null,
  });
  repeat.repository += " ";
  assert.throws(
    () => summarizeDelivery([pair(), repeat], 10),
    /trimmed identifier/,
  );
});

test("a new critical detection cannot offset a late critical result", () => {
  const input = pair();
  input.known.push({ issueId: "new", severity: "critical" });
  input.candidate.reviews = [review("a", 11), review("new")];
  const result = summarizeDelivery([input], 10);
  assert.equal(
    result.candidate.critical.recall,
    result.baseline.critical.recall,
  );
  assert.deepEqual(result.criticalRetention, {
    baselineDetections: 1,
    losses: 1,
    repositories: 1,
    zeroLossUpper95IfIndependent: null,
  });
  assert.equal(
    summarizeDelivery([input], 9).criticalRetention
      .zeroLossUpper95IfIndependent,
    null,
  );
});

test("a failed second scan reverses the completed-pair advantage and adds retry costs", () => {
  const second = pair("2");
  second.candidate = { completedMs: null, costsUsd: [1, 0.6], reviews: [] };
  const { baseline, candidate, losses } = summarizeDelivery(
    [pair(), second],
    12,
  );
  assert.equal(baseline.overall.recall, 0.8);
  assert.deepEqual(candidate.overall, { found: 5, expected: 10, recall: 0.5 });
  assert.equal(baseline.costPerConfirmedUsd, 0.25);
  assert.equal(candidate.costPerConfirmedUsd, 0.52);
  assert.equal(candidate.attempts, 3);
  assert.equal(candidate.completed, 1);
  assert.equal(candidate.meanCompletionMs, 9);
  assert.equal(candidate.high.recall, 0.5);
  assert.equal(candidate.critical.recall, 0.5);
  assert.deepEqual(
    losses.filter((x) => x.severity === "critical"),
    [
      {
        repository: "sample",
        revision: "a",
        pairId: "2",
        issueId: "a",
        severity: "critical",
      },
    ],
  );
});

test("verified partial deliveries count once by the deadline, including new confirmations in precision", () => {
  const input = pair();
  input.candidate = {
    completedMs: null,
    costsUsd: [0.5, null],
    reviews: [
      review("a"),
      review("a", 7),
      review("a", 11),
      review("b", 11),
      review("new", 9),
      review("noise", 2, false),
    ],
  };
  const { candidate } = summarizeDelivery([input], 10);
  assert.equal(candidate.overall.found, 1);
  assert.equal(candidate.critical.recall, 1);
  assert.equal(candidate.high.recall, 0);
  assert.equal(candidate.precision, 2 / 3);
  assert.equal(candidate.reviewMinutes, 12);
  assert.equal(candidate.confirmed, 2);
  assert.equal(candidate.meanFirstConfirmedMs, 7);
  assert.equal(candidate.meanCompletionMs, null);
  assert.equal(candidate.knownCostUsd, 0.5);
  assert.equal(candidate.missingCosts, 1);
  assert.equal(candidate.costPerConfirmedUsd, null);

  input.candidate.reviews.push(review("a ", 9));
  assert.throws(() => summarizeDelivery([input], 10), /trimmed identifier/);
});

test("separate repositories retain empty controls and unknown ratios", () => {
  const control = pair();
  control.repository = "control";
  control.known = [];
  control.candidate.reviews = [];
  const result = summarizeDelivery([pair(), control], 10);
  const empty = result.byRepository.control.candidate;
  assert.equal(empty.overall.recall, null);
  assert.equal(empty.precision, null);
  assert.equal(empty.meanFirstConfirmedMs, null);
  assert.equal(empty.costPerConfirmedUsd, null);
  assert.equal(result.candidate.overall.recall, 1);
  assert.equal(result.candidate.costPerConfirmedUsd, 2 / 5);
});

test("reject duplicate pairs and cases, conflicting verdicts and invalid measurements", () => {
  assert.throws(
    () => summarizeDelivery([pair(), pair()], 10),
    /Duplicate delivery pair/,
  );
  const known = pair();
  known.known[0].issueId = " a";
  assert.throws(() => summarizeDelivery([known], 10), /trimmed identifier/);
  assert.throws(
    () => summarizeDelivery([pair(), pair("1 ")], 10),
    /trimmed identifier/,
  );

  const input = pair();
  input.known.push(input.known[0]);
  assert.throws(() => summarizeDelivery([input], 10), /Duplicate known issue/);
  input.known.pop();
  input.candidate.reviews.push(review("a", 2, false));
  assert.throws(() => summarizeDelivery([input], 10), /conflicting/);
  input.candidate.reviews.pop();
  input.candidate.costsUsd = [NaN];
  assert.throws(() => summarizeDelivery([input], 10), /measurement/);
  assert.throws(() => summarizeDelivery([pair()], -1), /measurement/);
});
