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

test("repeated scans can reverse the cost comparison across revisions", () => {
  const pairs = ["1", "2", "3", "4"].map(pair);
  for (const input of pairs) input.candidate.costsUsd = [0.5];
  pairs[3].revision = "b";
  pairs[3].candidate = { completedMs: null, costsUsd: [1, 1], reviews: [] };
  const result = summarizeDelivery(pairs, 12);
  assert.equal(result.baseline.knownCostUsd, 4);
  assert.equal(result.candidate.knownCostUsd, 3.5);
  const costs = result.equalRevisionCost;
  assert.equal(costs.baselineMeanUsd, 1);
  assert.equal(costs.candidateMeanUsd, 1.25);
  assert.equal(costs.changeFraction, 0.25);
  assert.equal(result.baseline.costPerConfirmedUsd, 0.25);
  assert.equal(result.candidate.costPerConfirmedUsd, 3.5 / 15);
  assert.equal(costs.baselinePerConfirmedUsd, 0.25);
  assert.equal(costs.candidatePerConfirmedUsd, 0.5);
  assert.deepEqual(costs.omissions, [
    { repository: "sample", revision: "a", pairs: 3, changeWithoutRevision: 1 },
    {
      repository: "sample",
      revision: "b",
      pairs: 1,
      changeWithoutRevision: -0.5,
    },
  ]);
});

test("separate repositories with the same revision and keep missing retry costs unknown", () => {
  const other = pair();
  other.repository = "other";
  other.candidate.costsUsd = [1, null];
  const result = summarizeDelivery([pair(), other], 12);
  assert.equal(result.candidate.knownCostUsd, 2);
  assert.equal(result.equalRevisionCost.baselineMeanUsd, 1);
  assert.equal(result.equalRevisionCost.candidateMeanUsd, null);
  assert.equal(result.equalRevisionCost.changeFraction, null);
  assert.equal(result.equalRevisionCost.baselinePerConfirmedUsd, 0.25);
  assert.equal(result.equalRevisionCost.candidatePerConfirmedUsd, null);
  assert.equal(result.equalRevisionCost.omissions.length, 2);
  assert.equal(
    result.equalRevisionCost.omissions[0].changeWithoutRevision,
    null,
  );
  assert.equal(result.equalRevisionCost.omissions[1].changeWithoutRevision, 0);
});

test("a single free control has no relative change or sensitivity estimate", () => {
  const input = pair();
  input.baseline.costsUsd = [0];
  input.candidate.reviews = [review("a", 13), review("noise", 2, false)];
  const costs = summarizeDelivery([input], 12).equalRevisionCost;
  assert.equal(costs.baselineMeanUsd, 0);
  assert.equal(costs.baselinePerConfirmedUsd, 0);
  assert.equal(costs.candidatePerConfirmedUsd, null);
  assert.equal(costs.changeFraction, null);
  assert.equal(costs.omissions[0].changeWithoutRevision, null);
});

test("a padded revision cannot split a repeated workload", () => {
  const pairs = [pair(), pair("2"), pair("3")];
  pairs[2].revision = "b";
  pairs[2].candidate.costsUsd = [4];
  assert.equal(
    summarizeDelivery(pairs, 10).equalRevisionCost.changeFraction,
    1.5,
  );
  pairs[1].revision = "a ";
  assert.throws(() => summarizeDelivery(pairs, 10), /trimmed identifier/);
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
