import { expect, test } from "bun:test";
import {
  combineMeasurements,
  measuredScanCost,
  measurementFromUsage,
} from "../src/scan-measurement.js";

const usage = { input_tokens: 10, output_tokens: 2 };

test("combined usage retains its newest observation through delayed reconciliation", () => {
  const model = "synthetic-unpriced-model";
  const base = measurementFromUsage(usage, model);
  const older = { ...base, observedAt: "2026-11-20T13:15:25.000001+01:00" };
  const newer = { ...base, observedAt: "2026-11-20T12:15:25.000002Z" };

  for (const stages of [
    [older, newer],
    [newer, older],
  ]) {
    const combined = combineMeasurements(stages);
    expect(measuredScanCost(combined)?.usage).toMatchObject({
      observedAt: newer.observedAt,
    });
  }
});

test("disjoint stage measurements retain the union of known coverage scopes", () => {
  const first = {
    ...measurementFromUsage(usage, "synthetic-unpriced-model"),
    coverageScope: ["thread:first", "worker-attempt:first"],
    warnings: ["cost_estimate_covers_earlier_usage"],
  };
  const second = {
    ...measurementFromUsage(usage, "synthetic-unpriced-model"),
    coverage: "partial" as const,
    missingThreadCount: 1,
    coverageScope: ["thread:second", "thread:missing", "worker-attempt:second"],
    warnings: ["turn_in_progress", "cost_estimate_covers_earlier_usage"],
  };
  const combined = combineMeasurements([first, second]);
  expect(combined.coverageScope).toEqual([
    "thread:first",
    "thread:missing",
    "thread:second",
    "worker-attempt:first",
    "worker-attempt:second",
  ]);
  expect(measuredScanCost(combined)?.usage.warnings).toEqual([
    "cost_estimate_covers_earlier_usage",
    "turn_in_progress",
  ]);
  expect(combined.coverage).toBe("partial");
  expect(combined.usage?.total_tokens).toBe(24);
  expect(
    combineMeasurements([
      first,
      measurementFromUsage(usage, "synthetic-unpriced-model"),
    ]),
  ).not.toHaveProperty("coverageScope");
});

test("reports overflow in individual stage receipts and their sum", () => {
  const model = "gpt-5.6-sol";
  const unsafe = { input_tokens: Number.MAX_SAFE_INTEGER, output_tokens: 2 };
  expect(measurementFromUsage(unsafe, model).warnings).toEqual([
    "token_usage_overflow",
  ]);
  const stages = [
    { input_tokens: Number.MAX_SAFE_INTEGER, output_tokens: 0 },
    { input_tokens: 0, output_tokens: 2 },
    { input_tokens: 0, output_tokens: 1 },
  ].map((value) => measurementFromUsage(value, model));
  const combined = combineMeasurements(stages);
  expect(combined).toMatchObject({
    usage: null,
    cost: null,
    coverage: "unavailable",
    threadCount: 3,
    missingThreadCount: 0,
    warnings: ["token_usage_overflow"],
  });
});

test("distinguishes a missing stage from unpriced measured usage", () => {
  const priced = measurementFromUsage(usage, "gpt-5.6-sol");
  const missing = measurementFromUsage(null, "gpt-5.6-sol");
  const partial = combineMeasurements([missing, priced]);
  expect(partial.coverage).toBe("partial");
  expect(partial.cost).toEqual(priced.cost);
  expect(partial.missingThreadCount).toBe(1);
  const unpriced = measurementFromUsage(usage, "synthetic-unpriced-model");
  expect(combineMeasurements([priced, unpriced]).cost).toBeNull();
});

test("a legacy stage keeps the baseline but leaves the upper estimate unknown", () => {
  const priced = measurementFromUsage(
    { ...usage, cache_write_input_tokens: 0 },
    "gpt-5.6-sol",
  );
  const stage = measurementFromUsage(usage, "gpt-5.6-sol");
  const legacy = { ...stage, cost: { ...stage.cost! } };
  delete legacy.cost.estimatedUsdRange;
  const baseline = priced.cost!.estimatedUsd + legacy.cost.estimatedUsd;
  for (const stages of [
    [legacy, priced],
    [priced, legacy],
  ]) {
    expect(combineMeasurements(stages).cost).toMatchObject({
      estimatedUsd: baseline,
      estimatedUsdRange: { min: baseline, max: null, context: "unknown" },
      cacheWriteInputTokensReported: false,
    });
  }
});
