import assert from "node:assert/strict";
import test from "node:test";
import { summarizeDelivery } from "./delivery.mts";
import { compareHourlySpend } from "./hourly-spend.mts";

const idle = { hourId: "second", baseline: [], candidate: [] };
const busy = {
  hourId: "first",
  baseline: [{ scanId: "a", costsUsd: [2, 3] }],
  candidate: [
    { scanId: "b", costsUsd: [4] },
    { scanId: "c", costsUsd: [4] },
  ],
};

test("cheaper starts can cost more per hour even including retries and idle hours", () => {
  const result = compareHourlySpend([busy, idle]);
  assert.equal(result.differentStartCounts, 1);
  assert.deepEqual(result.baseline, {
    starts: 1,
    attempts: 2,
    startsPerHour: 0.5,
    knownUsd: 5,
    missingCosts: 0,
    usdPerStart: 5,
    usdPerHour: 2.5,
  });
  assert.equal(result.candidate.usdPerStart, 4);
  assert.equal(result.candidate.usdPerHour, 4);
});

test("equal overall frequency can hide different hourly start counts", () => {
  const result = compareHourlySpend([
    { ...busy, candidate: [] },
    { ...idle, candidate: [{ scanId: "b", costsUsd: [0] }] },
  ]);
  assert.equal(result.differentStartCounts, 2);
  assert.equal(result.candidate.startsPerHour, result.baseline.startsPerHour);
  assert.equal(result.candidate.usdPerStart, 0);
});

test("keep partial spend separate from idle hours and measured zero", () => {
  const { baseline, candidate } = compareHourlySpend([
    { ...idle, baseline: [{ scanId: "a", costsUsd: [1, null] }] },
  ]);
  assert.equal(baseline.missingCosts, 1);
  assert.equal(baseline.knownUsd, 1);
  assert.equal(baseline.usdPerStart, null);
  assert.equal(baseline.usdPerHour, null);
  assert.equal(candidate.usdPerStart, null);
  assert.equal(candidate.usdPerHour, 0);
});

test("reject duplicate hours, repeated scans and invalid attempt costs", () => {
  assert.throws(() => compareHourlySpend([]), /matched hours/);
  assert.throws(() => compareHourlySpend([idle, idle]), /distinct/);
  assert.throws(
    () => compareHourlySpend([busy, { ...busy, hourId: "second" }]),
    /distinct/,
  );
  assert.throws(
    () => compareHourlySpend([busy, { ...idle, hourId: "first " }]),
    /whitespace/,
  );
  assert.throws(
    () =>
      compareHourlySpend([
        { ...idle, baseline: [{ scanId: " a", costsUsd: [1] }] },
      ]),
    /whitespace/,
  );
  for (const costsUsd of [
    [],
    [-1],
    [NaN],
    [Infinity],
    [{ partialUsd: -1 }],
    [{ partialUsd: NaN }],
    [{ partialUsd: Infinity }],
    [1e308, 1e308],
    [1e308, { partialUsd: 1e308 }],
  ]) {
    assert.throws(
      () =>
        compareHourlySpend([
          { ...idle, baseline: [{ scanId: "a", costsUsd }] },
        ]),
      /cost/,
    );
  }
});

test("padding cannot count a matched hour or a scan twice", () => {
  assert.throws(
    () => compareHourlySpend([busy, { ...idle, hourId: "first " }]),
    /distinct/,
  );
  assert.throws(
    () =>
      compareHourlySpend([
        busy,
        { ...idle, baseline: [{ scanId: " a", costsUsd: [2, 3] }] },
      ]),
    /distinct/,
  );
});

test("both scorers count a partial charge once and withhold full rates", () => {
  const costsUsd = [{ partialUsd: 4 }];
  const { baseline } = compareHourlySpend([
    { ...idle, baseline: [{ scanId: "a", costsUsd }] },
  ]);
  const arm = {
    costsUsd,
    completedMs: 10,
    reviews: [
      { issueId: "a", confirmed: true, visibleMs: 5, reviewMinutes: 1 },
    ],
  };
  const { baseline: delivery } = summarizeDelivery(
    [
      {
        pairId: "1",
        repository: "sample",
        revision: "a",
        known: [{ issueId: "a", severity: "high" }],
        baseline: arm,
        candidate: arm,
      },
    ],
    10,
  );
  assert.equal(baseline.attempts, 1);
  assert.equal(baseline.knownUsd, 4);
  assert.equal(baseline.missingCosts, 1);
  assert.equal(baseline.usdPerStart, null);
  assert.equal(baseline.usdPerHour, null);
  assert.equal(delivery.confirmed, 1);
  assert.equal(delivery.attempts, 1);
  assert.equal(delivery.knownCostUsd, 4);
  assert.equal(delivery.missingCosts, 1);
  assert.equal(delivery.costPerConfirmedUsd, null);
});

test("a partly priced retry contributes its subtotal without adding an attempt", () => {
  const { baseline, candidate } = compareHourlySpend([
    {
      ...busy,
      baseline: [{ scanId: "a", costsUsd: [2, { partialUsd: 3 }] }],
      candidate: [{ scanId: "b", costsUsd: [{ partialUsd: 0 }, null] }],
    },
    idle,
  ]);
  assert.deepEqual(baseline, {
    starts: 1,
    attempts: 2,
    startsPerHour: 0.5,
    knownUsd: 5,
    missingCosts: 1,
    usdPerStart: null,
    usdPerHour: null,
  });
  assert.equal(candidate.attempts, 2);
  assert.equal(candidate.missingCosts, 2);
  assert.equal(candidate.knownUsd, 0);
  assert.equal(candidate.usdPerHour, null);
});
