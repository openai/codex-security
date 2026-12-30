import { expect, test } from "bun:test";
import * as fc from "fast-check";
import {
  estimateScanCost,
  formatScanCost,
  formatScanCosts,
  formatScanCostTokens,
  formatTokenUsage,
  formatUsd,
  subtractTokenUsage,
  sumScanCostRanges,
  tokenUsage,
} from "../src/cost-model.js";
import type { Prices } from "../src/token-prices.js";
import { propertyOptions } from "./support/property.js";

const mixedUsage = {
  input_tokens: 1_000_000,
  cached_input_tokens: 200_000,
  cache_write_input_tokens: 300_000,
  output_tokens: 100_000,
  reasoning_output_tokens: 40_000,
};

function rates([input, cacheRead, cacheWrite, output]: Prices) {
  return { input, cacheRead, cacheWrite, output };
}
// Standard prices per million: input, cache reads, cache writes, output.
test.each([
  ["gpt-5.5", [5, 0.5, 5, 30], [10, 1, 10, 45]],
  ["gpt-5.5-2026-04-23", [5, 0.5, 5, 30], [10, 1, 10, 45]],
  ["gpt-6-sol", [2, 0.2, 2.5, 10], [4, 0.4, 5, 15]],
  ["gpt-6.1-sol", [2, 0.1, 2.5, 10], [4, 0.2, 5, 15]],
  ["gpt-6.2-sol", [2, 0.1, 2.5, 10], [4, 0.2, 5, 15]],
  ["gpt-6-astra", [10, 1, 12.5, 50], [20, 2, 25, 75]],
  ["gpt-6.2-astra", [8, 0.4, 10, 40], [16, 0.8, 20, 60]],
  ["gpt-6.3-astra", [8, 0.4, 10, 40], [16, 0.8, 20, 60]],
  ["gpt-6.1-terra", [1, 0.05, 1.25, 5], [2, 0.1, 2.5, 7.5]],
  ["gpt-6-luna", [0.1, 0.01, 0.125, 0.5], [0.2, 0.02, 0.25, 0.75]],
  ["gpt-5.6", [5, 0.5, 6.25, 30], [10, 1, 12.5, 45]],
  ["gpt-5.6-sol", [5, 0.5, 6.25, 30], [10, 1, 12.5, 45]],
  ["gpt-5.6-terra", [2, 0.2, 2.5, 12], [4, 0.4, 5, 18]],
  ["gpt-5.6-luna", [0.2, 0.02, 0.25, 1.2], [0.4, 0.04, 0.5, 1.8]],
  ["gpt-5.6-cyber", [12.5, 1.25, 15.625, 75], null],
  ["gpt-6-cyber", [20, 2, 25, 100], [40, 4, 50, 150]],
  ["gpt-6.2-cyber", [40, 2, 50, 200], [80, 4, 100, 300]],
  ["openai.gpt-5.6-sol", [5.5, 0.55, 6.875, 33], [11, 1.1, 13.75, 49.5]],
  ["us.openai.gpt-5.6-sol", [5.5, 0.55, 6.875, 33], [11, 1.1, 13.75, 49.5]],
  ["global.openai.gpt-5.6-sol", [5, 0.5, 6.25, 30], [10, 1, 12.5, 45]],
  ["openai.gpt-6-sol", [2.2, 0.22, 2.75, 11], [4.4, 0.44, 5.5, 16.5]],
  ["openai.gpt-6.1-sol", [2.2, 0.11, 2.75, 11], [4.4, 0.22, 5.5, 16.5]],
  ["global.openai.gpt-6-sol", [2, 0.2, 2.5, 10], [4, 0.4, 5, 15]],
  [
    "openai.gpt-daybreak-blue-5.6-sol",
    [4.4, 0.44, 5.5, 22],
    [8.8, 0.88, 11, 33],
  ],
  ["openai.gpt-5.6-cyber", [13.75, 1.375, 17.1875, 82.5], null],
  [
    "openai.gpt-daybreak-blue-6-sol",
    [2.2, 0.22, 2.75, 11],
    [4.4, 0.44, 5.5, 16.5],
  ],
  [
    "openai.gpt-daybreak-blue-6-luna",
    [0.11, 0.011, 0.1375, 0.55],
    [0.22, 0.022, 0.275, 0.825],
  ],
  ["openai.gpt-6-cyber", [22, 2.2, 27.5, 110], [44, 4.4, 55, 165]],
  ["openai.gpt-6.2-sol", [2.2, 0.11, 2.75, 11], [4.4, 0.22, 5.5, 16.5]],
  ["openai.gpt-6.2-astra", [8.8, 0.44, 11, 44], [17.6, 0.88, 22, 66]],
  ["openai.gpt-6.3-astra", [8.8, 0.44, 11, 44], [17.6, 0.88, 22, 66]],
  ["openai.gpt-6.2-cyber", [44, 2.2, 55, 220], [88, 4.4, 110, 330]],
  ["global.openai.gpt-6.2-cyber", [40, 2, 50, 200], [80, 4, 100, 300]],
] as const)(
  "returns the published standard rates for %s",
  (model, short, long) => {
    const pricing = estimateScanCost(model, mixedUsage)?.pricing;
    expect(pricing?.source).toStartWith("https://");
    expect(pricing?.asOf).toMatch(/^\d{4}-\d{2}-\d{2}$/u);
    expect(pricing?.usdPerMillionTokens).toEqual(rates(short));
    expect(pricing?.longContextUsdPerMillionTokens).toEqual(
      long ? rates(long) : undefined,
    );
  },
);

const openai = "https://developers.openai.com/api/docs";
const bedrock =
  "https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-openai-gpt";
test.each([
  ["gpt-6-astra", 13.95, 25.4, "2026-12-04", openai + "/pricing"],
  ["gpt-6-sol", 2.79, 5.08, "2026-12-04", undefined],
  ["gpt-6.2-sol", 2.77, 5.04, "2026-12-06", undefined],
  ["gpt-6.2-astra", 11.08, 20.16, "2026-12-24", undefined],
  ["gpt-6.3-astra", 11.08, 20.16, "2026-12-24", undefined],
  ["gpt-6.1-terra", 1.385, 2.52, "2026-12-24", undefined],
  ["gpt-5.6-cyber", 18.6875, null, "2026-12-04", openai + "/pricing"],
  ["gpt-6-cyber", 27.9, 50.8, "2026-12-04", openai + "/pricing"],
  ["gpt-6.2-cyber", 55.4, 100.8, "2026-12-24", undefined],
  [
    "openai.gpt-daybreak-blue-5.6-sol",
    6.138,
    11.176,
    "2026-12-04",
    bedrock + "-daybreak-blue-56-sol.html",
  ],
  [
    "openai.gpt-5.6-cyber",
    20.55625,
    null,
    "2026-12-04",
    bedrock + "-56-cyber.html",
  ],
  [
    "openai.gpt-6-cyber",
    30.69,
    55.88,
    "2026-12-04",
    "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonBedrockFoundationModels/20261203074512/index.json",
  ],
  [
    "openai.gpt-6.3-astra",
    12.188,
    22.176,
    "2026-12-26",
    bedrock + "-6-3-astra.html",
  ],
] as const)(
  "bounds mixed token charges and cites the pricing source for %s",
  (model, min, max, asOf, source = openai + "/models/" + model) => {
    expect(estimateScanCost(model, mixedUsage)).toMatchObject({
      model,
      inputTokens: 1_000_000,
      cachedInputTokens: 200_000,
      cacheWriteInputTokens: 300_000,
      outputTokens: 100_000,
      estimatedUsd: min,
      estimatedUsdRange: { min, max, context: "unknown" },
      pricing: { asOf, source, serviceTier: "standard", context: "short" },
    });
  },
);

test("prices fractional-nanodollar Bedrock rates exactly across token mixes", () => {
  const count = fc.integer({ min: 0, max: 1_000_000_000 });
  return fc.assert(
    fc.property(
      count,
      count,
      count,
      count,
      (uncached, cached, written, output) => {
        const usage = {
          input_tokens: uncached + cached + written,
          cached_input_tokens: cached,
          cache_write_input_tokens: written,
          output_tokens: output,
          reasoning_output_tokens: output,
        };
        expect(tokenUsage(usage)).toEqual({
          ...usage,
          total_tokens: usage.input_tokens + output,
        });
        const halfNanodollars =
          BigInt(uncached) * 27_500n +
          BigInt(cached) * 2_750n +
          BigInt(written) * 34_375n +
          BigInt(output) * 165_000n;
        expect(
          estimateScanCost("openai.gpt-5.6-cyber", usage)?.estimatedUsd,
        ).toBe(Number(halfNanodollars) / 2_000_000_000);
      },
    ),
    propertyOptions(),
  );
});

const usage = { input_tokens: 100, cached_input_tokens: 40, output_tokens: 20 };
test.each([
  [undefined, undefined, null, null],
  [undefined, 15, 45, 15],
  [0, undefined, 60, 0],
  [0, 60, 0, 60], // SDK placeholder, legacy writes account for the remaining input.
  [0, 61, 60, 0],
  [5, 12, 55, 5],
] as const)(
  "formats usage with canonical %p and legacy %p cache writes",
  (canonical, legacy, uncached, written) => {
    const cost = estimateScanCost("gpt-6-astra", {
      ...usage,
      cache_write_input_tokens: canonical,
      cache_write_tokens: legacy,
    });
    expect(cost?.cacheWriteInputTokens).toBe(written ?? 0);
    expect(formatScanCostTokens(cost!)).toBe(
      `${uncached ?? "unavailable"} uncached input, 40 cache reads, ${written ?? "unavailable"} cache writes, 20 output, 120 total`,
    );
  },
);

test("rejects incomplete or inconsistent token accounting", () => {
  for (const invalid of [
    null,
    { input_tokens: 1 },
    { ...usage, input_tokens: 99.5, output_tokens: 20.5 },
    { ...usage, cached_input_tokens: -1 },
    { ...usage, cache_write_input_tokens: false, cache_write_tokens: 1 },
    { ...usage, output_tokens: Number.MAX_SAFE_INTEGER + 1 },
    { ...usage, reasoning_output_tokens: "1" },
    { ...usage, cache_write_input_tokens: 61 },
    { ...usage, reasoning_output_tokens: 21 },
  ]) {
    expect(tokenUsage(invalid)).toBeNull();
    expect(formatTokenUsage(invalid)).toBeNull();
  }
  expect(estimateScanCost("gpt-5.6-sol", {})).toBeNull();
});

test("rejects token totals that would lose integer precision", () => {
  const max = Number.MAX_SAFE_INTEGER;
  expect(tokenUsage({ input_tokens: max - 2, output_tokens: 2 })).toMatchObject(
    { total_tokens: max },
  );
  for (const [input_tokens, output_tokens] of [
    [max, 2],
    [max, 1],
    [1, max],
  ])
    expect(tokenUsage({ input_tokens, output_tokens })).toBeNull();
});

test("does not infer a price from an alias or inherited property", () => {
  for (const model of [
    undefined,
    "constructor",
    "openai.__proto__",
    "gpt-daybreak-blue-5.6-sol",
    "gpt-daybreak-blue-latest",
    "openai.gpt-daybreak-blue-latest",
    "gpt-daybreak-red-latest",
    "openai.gpt-daybreak-red-latest",
  ])
    expect(estimateScanCost(model, usage)).toBeNull();
});

test("stops pricing input when the nanodollar total exceeds safe integer precision", () => {
  const cost = (input_tokens: number) =>
    estimateScanCost("gpt-5.6-sol", { input_tokens, output_tokens: 0 });
  expect(cost(1_801_439_850_948)).toMatchObject({
    estimatedUsd: 9_007_199.25474,
    estimatedUsdRange: { max: null },
  });
  expect(cost(1_801_439_850_949)).toBeNull();
});

test("formats costs from a nanodollar to thousands of dollars", () => {
  expect(formatUsd(0)).toBe("$0.00");
  expect(formatUsd(0.000000001)).toBe("$0.000000001");
  expect(formatUsd(1234.5)).toBe("$1,234.50");
});

const million = { input_tokens: 1_000_000, output_tokens: 0 };
function withWrites(writes?: number) {
  return estimateScanCost("gpt-5.6-sol", {
    ...million,
    cached_input_tokens: 200_000,
    cache_write_input_tokens: writes,
  })!;
}

test("unreported writes widen the upper estimate compared with a reported zero", () => {
  expect(withWrites().estimatedUsdRange).toMatchObject({
    min: 4.1,
    max: 10.2,
  });
  expect(withWrites(0).estimatedUsdRange).toMatchObject({
    min: 4.1,
    max: 8.2,
  });
});

test("charges the fork for writes that could not have come from its parent", () => {
  // The parent's 200,000 reads leave at most 800,000 inherited writes.
  const parent = tokenUsage({
    ...mixedUsage,
    cache_write_input_tokens: undefined,
  })!;
  const cumulative = tokenUsage({
    ...mixedUsage,
    input_tokens: 2_000_000,
    cached_input_tokens: 400_000,
    cache_write_input_tokens: 1_100_000,
  })!;
  const partial = estimateScanCost(
    "gpt-5.6-sol",
    subtractTokenUsage(cumulative, parent),
  )!;
  expect(partial).toMatchObject({
    cacheWriteInputTokens: 300_000,
    estimatedUsdRange: { min: 4.475, max: 10.2 },
  });
  expect(formatScanCostTokens(partial)).toContain(
    "at least 300,000 cache writes",
  );
});

test("component totals carry uncertainty from any scan, including legacy charges", () => {
  const heavy = estimateScanCost("gpt-5.6-sol", {
    input_tokens: 150_000_000,
    cached_input_tokens: 138_000_000,
    cache_write_input_tokens: 11_700_000,
    output_tokens: 900_000,
  })!;
  expect(heavy.estimatedUsd).toBe(170.625);
  expect(heavy.estimatedUsdRange).toEqual({
    min: 170.625,
    max: 327.75,
    context: "unknown",
  });
  expect(formatScanCost(heavy)).toBe(
    "$170.625–$327.75 (standard, context unknown)",
  );
  expect(formatScanCosts([heavy, withWrites()])).toBe(
    "$174.725–$337.95 (standard, context unknown, cache writes unknown)",
  );
  const cyber = estimateScanCost("gpt-5.6-cyber", {
    ...million,
    cache_write_input_tokens: 0,
  })!;
  expect(formatScanCosts([heavy, cyber])).toBe(
    "at least $183.125 (standard, upper estimate unavailable)",
  );
  const { estimatedUsdRange: _range, pricing: _pricing, ...legacy } = heavy;
  legacy.estimatedUsd = 3;
  expect(sumScanCostRanges([legacy, heavy])).toEqual({
    min: 173.625,
    max: null,
    context: "unknown",
  });
  expect(formatScanCosts([heavy, legacy, cyber])).toBe(
    "$186.125 (includes legacy estimate, upper estimate unavailable)",
  );
  expect(formatScanCosts([legacy, withWrites()])).toBe(
    "$7.10 (includes legacy estimate, upper estimate unavailable, cache writes unknown)",
  );
  expect(formatScanCost(legacy)).toBe(
    "$3.00 (legacy estimate, context unknown)",
  );
});
