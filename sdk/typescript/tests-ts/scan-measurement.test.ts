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
    const combined = combineMeasurements(stages, model);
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
  const combined = combineMeasurements(
    [first, second],
    "synthetic-unpriced-model",
  );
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
    combineMeasurements(
      [first, measurementFromUsage(usage, "synthetic-unpriced-model")],
      "synthetic-unpriced-model",
    ),
  ).not.toHaveProperty("coverageScope");
});

test("reports overflow in individual stage receipts and their sum", () => {
  const model = "synthetic-unpriced-model";
  const unsafe = { input_tokens: Number.MAX_SAFE_INTEGER, output_tokens: 2 };
  expect(measurementFromUsage(unsafe, model).warnings).toEqual([
    "token_usage_overflow",
  ]);
  const stages = [
    { input_tokens: Number.MAX_SAFE_INTEGER, output_tokens: 0 },
    { input_tokens: 0, output_tokens: 2 },
    { input_tokens: 0, output_tokens: 1 },
  ].map((value) => measurementFromUsage(value, model));
  const combined = combineMeasurements(stages, model);
  expect(combined).toMatchObject({
    usage: null,
    cost: null,
    coverage: "unavailable",
    threadCount: 3,
    missingThreadCount: 0,
    warnings: ["token_usage_overflow"],
  });
});
