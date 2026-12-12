import { expect, test } from "bun:test";
import {
  combineMeasurements,
  measuredScanCost,
  measurementFromUsage,
} from "../src/scan-measurement.js";

const usage = { input_tokens: 10, output_tokens: 2 };

test("older workbenches get their original envelope without changing the SDK measurement", () => {
  const base = measurementFromUsage(usage, "gpt-6-sol");
  const measured = {
    ...base,
    pricedProvider: "openai",
    observedRuntime: {
      parent: {
        models: ["gpt-6-sol"],
        providers: ["openai"],
        efforts: ["high"],
        cyberAccessPrograms: ["unknown"],
      },
    },
  };
  expect(measuredScanCost(measured, false)).toEqual(measuredScanCost(base));
  expect(measuredScanCost(measured)?.usage).toMatchObject({
    observedRuntime: measured.observedRuntime,
    pricedProvider: "openai",
  });
  const warnings = [
    "pricing_model_mismatch",
    "pricing_route_unknown",
    "turn_in_progress",
  ];
  const conflict = {
    ...measured,
    coverage: "partial" as const,
    cost: null,
    warnings,
  };
  const legacy = measuredScanCost(conflict, false);
  expect(legacy?.usage.warnings).toEqual(["turn_in_progress"]);
  expect(legacy).not.toHaveProperty("cost");
  expect(measuredScanCost(conflict)?.usage.warnings).toEqual(warnings);
});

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
    combineMeasurements([known, unknown]).cost?.estimatedUsdRange,
  ).toMatchObject({ min: 0.5005, max: 1.00125 });
});

test("flat prices give identical policy cost bounds even with unknown writes", () => {
  const model = "gpt-oss-120b-maas";
  const pricing = { provider: "gcp" } as const;
  const stages = [2003, 3003, 4003].map((input_tokens) =>
    measurementFromUsage({ input_tokens, output_tokens: 100 }, model, pricing),
  );
  const { cost } = combineMeasurements(stages);
  expect(cost?.estimatedUsdRange).toMatchObject({
    min: 0.00091881,
    max: 0.00091881,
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
