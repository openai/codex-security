import assert from "node:assert/strict";
import test from "node:test";
import { summarizeExperiment, summarizeRuns } from "./summary.mts";
import { createFixture } from "./fixtures.mts";
import { gradeResult } from "./grade.mts";
import type { CompletedRunRecord, RunReport, Variant } from "./experiment.mts";

function attempt(pair: number, variant: Variant) {
  return {
    pair,
    variant,
    elapsedMs: 100,
    startedAt: "2026-01-01T00:00:00.000Z",
    advisoryBudgetMinutes: null,
    promptSha256: null,
    usage: null,
  };
}

const emptyReport = gradeResult({ findings: [] }, createFixture());

function completed(
  pair: number,
  variant: Variant,
  overrides: Partial<RunReport> = {},
): CompletedRunRecord {
  return {
    ...attempt(pair, variant),
    status: "completed",
    usage: { input_tokens: 100, cached_input_tokens: 40, output_tokens: 20 },
    report: {
      ...emptyReport,
      expectedCount: 2,
      ...overrides,
    },
  };
}

test("arm subtotals count measured tokens without filling gaps in paired results", () => {
  const { arms, paired } = summarizeRuns([
    completed(1, "baseline"),
    {
      ...completed(2, "baseline", {
        expectedCount: 5,
        foundCount: 1,
        recall: 0.2,
      }),
      usage: {
        coverage: "partial",
        // Stale top-level totals must not supersede the explicit subtotal.
        input_tokens: 5,
        output_tokens: 4,
        cached_input_tokens: 1,
        knownUsage: {
          input_tokens: 1000,
          cached_input_tokens: 400,
          output_tokens: 200,
        },
        missingThreadCount: 1,
      },
    },
    {
      ...completed(2, "time-aware"),
      usage: {
        coverage: "unavailable",
        knownUsage: null,
        missingThreadCount: 2,
      },
    },
  ]);
  assert.equal(arms.baseline.delivery.recall, 1 / 7);
  assert.equal(arms.baseline.delivery.tokensPerFound, null);
  assert.equal(arms.baseline.usage.known_tokens, 1320);
  assert.equal(arms.baseline.usage.total_tokens, null);
  assert.equal(arms.baseline.usage.missingUsageRuns, 1);
  assert.equal(arms["time-aware"].usage.known_tokens, null);
  assert.equal(paired.meanDelta.total_tokens, null);
});

test("an unlabeled known subtotal does not imply complete usage", () => {
  const { arms } = summarizeRuns([
    {
      ...completed(1, "baseline"),
      usage: { knownUsage: { input_tokens: 17, output_tokens: 5 } },
    },
  ]);
  assert.equal(arms.baseline.usage.known_tokens, 22);
  assert.equal(arms.baseline.usage.total_tokens, null);
});

test("non-finite token counts leave the other measurements usable", () => {
  const { arms, paired } = summarizeRuns([
    {
      ...completed(1, "baseline"),
      usage: { input_tokens: 100, cached_input_tokens: NaN, output_tokens: 20 },
    },
    {
      ...completed(1, "time-aware"),
      usage: {
        input_tokens: Infinity,
        cached_input_tokens: 40,
        output_tokens: 30,
      },
    },
  ]);
  assert.equal(arms.baseline.usage.cached_input_tokens, null);
  assert.equal(arms.baseline.usage.total_tokens, 120);
  assert.equal(arms.baseline.usage.missingUsageRuns, 1);
  assert.equal(arms["time-aware"].usage.input_tokens, null);
  assert.equal(arms["time-aware"].usage.known_tokens, 30);
  assert.equal(arms["time-aware"].usage.total_tokens, null);
  assert.equal(paired.meanDelta.total_tokens, null);
  assert.equal(paired.meanDelta.output_tokens, 10);
});

test("measured zero differs from absent usage", () => {
  const { arms } = summarizeRuns([
    {
      ...completed(1, "baseline"),
      usage: { input_tokens: 0, output_tokens: 0 },
    },
    { ...completed(2, "baseline"), usage: null },
  ]);
  assert.equal(arms.baseline.usage.known_tokens, 0);
  assert.equal(arms["time-aware"].usage.known_tokens, null);
});

test("treatment deltas include only completed pairs, while arm totals include orphans", () => {
  const matched = { recall: 1, foundCount: 2 };
  const unknown = {
    findingIndex: 0,
    title: "unmatched",
    reason: "unknown source",
  };
  const { arms, paired } = summarizeRuns([
    completed(2, "time-aware", matched),
    completed(3, "baseline", matched),
    completed(1, "baseline", { recall: 0.5, foundCount: 1 }),
    completed(2, "baseline"),
    {
      ...completed(1, "time-aware", {
        safeControlFindings: 3,
        unmatchedFindings: [unknown],
        evidenceErrors: [
          { reason: "bad source" },
          { reason: "missing evidence" },
        ],
      }),
      elapsedMs: 300,
      usage: { input_tokens: 180, cached_input_tokens: 60, output_tokens: 60 },
    },
  ]);
  assert.equal(arms.baseline.foundCount, 3);
  assert.partialDeepStrictEqual(arms["time-aware"], {
    attempted: 2,
    successRate: 1,
    meanElapsedMs: 200,
    meanRecall: 0.5,
    foundCount: 2,
    expectedCount: 4,
    safeControlFindings: 3,
    unmatchedFindings: 1,
    evidenceErrors: 2,
    usage: {
      input_tokens: 280,
      cached_input_tokens: 100,
      output_tokens: 80,
      total_tokens: 360,
      missingUsageRuns: 0,
    },
  });
  assert.partialDeepStrictEqual(paired, {
    totalPairs: 3,
    completedPairs: 2,
    excludedPairs: 1,
    meanDelta: {
      recall: 0.25,
      elapsedMs: 100,
      foundCount: 0.5,
      safeControlFindings: 1.5,
      unmatchedFindings: 0.5,
      evidenceErrors: 1,
      input_tokens: 40,
      cached_input_tokens: 10,
      output_tokens: 20,
      total_tokens: 60,
    },
  });
});

test("show missing results even when every recorded pair finished", () => {
  const first = [completed(1, "baseline"), completed(1, "time-aware")];
  const initial = summarizeExperiment([], 2);
  assert.deepEqual(initial.progress, {
    plannedPairs: 2,
    missingResults: { baseline: 2, "time-aware": 2 },
  });
  const partial = summarizeExperiment(first, 2);
  assert.equal(partial.paired.excludedPairs, 0);
  assert.deepEqual(partial.progress.missingResults, {
    baseline: 1,
    "time-aware": 1,
  });
  const failed = {
    ...attempt(2, "time-aware"),
    status: "failed" as const,
    expectedCount: 2,
    error: "interrupted",
  };
  const interrupted = summarizeExperiment([...first, failed], 2);
  assert.equal(interrupted.arms["time-aware"].failed, 1);
  assert.deepEqual(interrupted.progress.missingResults, {
    baseline: 1,
    "time-aware": 0,
  });
  const final = summarizeExperiment(
    [...first, failed, completed(2, "baseline")],
    2,
  );
  assert.deepEqual(final.progress.missingResults, {
    baseline: 0,
    "time-aware": 0,
  });
  assert.equal(final.paired.excludedPairs, 1);
});

test("a failed run contributes known tokens and latency, and an unmetered success contributes recall", () => {
  const { arms, paired } = summarizeRuns([
    completed(1, "baseline"),
    {
      ...completed(1, "time-aware", { recall: 1, foundCount: 2 }),
      usage: null,
    },
    completed(2, "baseline", { recall: 0.5, foundCount: 1 }),
    completed(2, "time-aware"),
    {
      ...attempt(3, "baseline"),
      status: "failed",
      expectedCount: 2,
      error: "scan failed",
      elapsedMs: 700,
      usage: { input_tokens: 10, output_tokens: 5 },
    },
    completed(3, "time-aware"),
  ]);
  assert.partialDeepStrictEqual(arms.baseline, {
    attempted: 3,
    completed: 2,
    failed: 1,
    successRate: 2 / 3,
    meanElapsedMs: 300,
    meanRecall: 0.25,
    expectedCount: 4,
    usage: {
      input_tokens: 210,
      cached_input_tokens: null,
      output_tokens: 45,
      total_tokens: 255,
      known_tokens: 255,
      missingUsageRuns: 1,
    },
  });
  assert.equal(arms["time-aware"].delivery.tokensPerFound, null);
  assert.deepEqual(arms["time-aware"].usage, {
    input_tokens: null,
    cached_input_tokens: null,
    output_tokens: null,
    total_tokens: null,
    known_tokens: 240,
    missingUsageRuns: 1,
  });
  assert.partialDeepStrictEqual(paired, {
    completedPairs: 2,
    excludedPairs: 1,
    meanDelta: { recall: 0.25, elapsedMs: 0, total_tokens: null },
  });
});

test("full recall still identifies reports that need adjudication by arm", () => {
  const full = { recall: 1, foundCount: 2 };
  const { arms } = summarizeRuns([
    completed(1, "baseline", full),
    completed(1, "time-aware", { ...full, needsAdjudication: true }),
    completed(2, "time-aware", full),
    completed(3, "baseline", { ...full, needsAdjudication: true }),
  ]);

  assert.deepEqual(arms.baseline.pairsNeedingAdjudication, [3]);
  assert.deepEqual(arms["time-aware"].pairsNeedingAdjudication, [1]);
  assert.equal(arms["time-aware"].meanRecall, 1);
});

test("an empty arm and an entirely failed arm have distinct success rates and no measured quality", () => {
  const { arms, paired } = summarizeRuns([
    {
      ...attempt(1, "time-aware"),
      status: "failed",
      expectedCount: 2,
      error: "scan failed",
    },
  ]);
  assert.partialDeepStrictEqual(arms.baseline, {
    delivery: {
      reportQuality: null,
      expectedCount: 0,
      recall: null,
      tokensPerFound: null,
    },
    attempted: 0,
    successRate: null,
    meanElapsedMs: null,
    usage: { total_tokens: null },
  });
  assert.partialDeepStrictEqual(arms["time-aware"], {
    delivery: {
      reportQuality: null,
      foundCount: 0,
      expectedCount: 2,
      recall: 0,
      tokensPerFound: null,
    },
    successRate: 0,
    meanRecall: null,
    safeControlFindings: null,
    usage: { total_tokens: null, missingUsageRuns: 1 },
  });
  assert.partialDeepStrictEqual(paired, {
    completedPairs: 0,
    excludedPairs: 1,
    meanDelta: { recall: null, elapsedMs: null },
  });
  assert.equal(summarizeRuns([]).paired.totalPairs, 0);
});

test("duplicate arms cannot silently bias results", () => {
  assert.throws(
    () => summarizeRuns([completed(1, "baseline"), completed(1, "baseline")]),
    /Duplicate run for pair 1\/baseline/,
  );
});

test("delivery counts failed attempts even when completed pairs favor treatment", () => {
  const both = { foundCount: 2, recall: 1 };
  const { arms, paired } = summarizeRuns([
    completed(1, "baseline", { foundCount: 1, recall: 0.5 }),
    completed(2, "baseline", both),
    completed(1, "time-aware", both),
    {
      ...attempt(2, "time-aware"),
      status: "failed",
      expectedCount: 2,
      error: "scan failed",
      usage: { input_tokens: 140, cached_input_tokens: 40, output_tokens: 20 },
    },
  ]);
  assert.equal(paired.completedPairs, 1);
  assert.equal(paired.meanDelta.recall, 0.5);
  const clean = {
    needsAdjudication: 0,
    safeControlFindings: 0,
    duplicateFindings: 0,
    unmatchedFindings: 0,
    evidenceErrors: 0,
  };
  assert.deepEqual(arms.baseline.delivery, {
    reportQuality: { ...clean, reports: 2 },
    foundCount: 3,
    expectedCount: 4,
    recall: 0.75,
    tokensPerFound: 80,
  });
  assert.deepEqual(arms["time-aware"].delivery, {
    reportQuality: { ...clean, reports: 1 },
    foundCount: 2,
    expectedCount: 4,
    recall: 0.5,
    tokensPerFound: 140,
  });
});

test("cleanup failures retain archived grades only in delivery totals", () => {
  const one = completed(1, "baseline", {
    foundCount: 1,
    recall: 0.5,
    safeControlFindings: 1,
  });
  const { arms } = summarizeRuns([
    one,
    {
      ...attempt(2, "baseline"),
      status: "failed",
      error: "cleanup failed",
      expectedCount: 2,
      report: {
        ...one.report,
        needsAdjudication: true,
        foundCount: 2,
        recall: 1,
        safeControlFindings: 2,
        duplicateFindings: 3,
        unmatchedFindings: [
          { findingIndex: 0, title: "new", reason: "unknown" },
        ],
        evidenceErrors: [{ reason: "missing evidence" }],
      },
      usage: one.usage,
    },
  ]);
  assert.partialDeepStrictEqual(arms.baseline, {
    completed: 1,
    failed: 1,
    pairsNeedingAdjudication: [2],
    meanRecall: 0.5,
    foundCount: 1,
    safeControlFindings: 1,
    delivery: {
      reportQuality: {
        reports: 2,
        needsAdjudication: 1,
        safeControlFindings: 3,
        duplicateFindings: 3,
        unmatchedFindings: 1,
        evidenceErrors: 1,
      },
      foundCount: 3,
      expectedCount: 4,
      recall: 0.75,
      tokensPerFound: 80,
    },
  });
});
