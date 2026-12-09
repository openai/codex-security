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
    expect(measuredScanCost(combined)?.usage.observedAt).toBe(newer.observedAt);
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

test("a stage with unknown cache writes only widens its own cost bound", () => {
  const model = "gpt-5.6-sol";
  const known = measurementFromUsage(
    { input_tokens: 100_000, cache_write_input_tokens: 0, output_tokens: 0 },
    model,
  );
  const unknown = measurementFromUsage(
    { input_tokens: 100, output_tokens: 0 },
    model,
  );
  expect(
    combineMeasurements([known, unknown], model).cost?.estimatedUsdRange,
  ).toMatchObject({ min: 0.5005, max: 1.00125 });
});

test("flat prices give identical policy cost bounds even with unknown writes", () => {
  const model = "gpt-oss-120b-maas";
  const pricing = { provider: "gcp" } as const;
  const stages = [2003, 3003, 4003].map((input_tokens) =>
    measurementFromUsage({ input_tokens, output_tokens: 100 }, model, pricing),
  );
  const { cost } = combineMeasurements(stages, model, pricing);
  expect(cost?.estimatedUsdRange).toMatchObject({
    min: 0.00091881,
    max: 0.00091881,
  });
});
