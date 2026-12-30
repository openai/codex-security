import { expect, test } from "bun:test";
import * as fc from "fast-check";
import {
  addTokenUsage,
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

const pricingPage = "https://developers.openai.com/api/docs/pricing";
const docs = "https://developers.openai.com/api/docs/models/";
const aws =
  "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonBedrockFoundationModels/20261203074512/index.json";
const card =
  "https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-openai-gpt-";
const astra62Card = card + "6-2-astra.html";
const astra63Card = card + "6-3-astra.html";
const cyber62Card = card + "6-2-cyber.html";
const dec24 = "2026-12-24";
const dec26 = "2026-12-26";

function rates([input, cacheRead, cacheWrite, output]: Prices) {
  return { input, cacheRead, cacheWrite, output };
}

// Standard short- and long-context prices per million tokens.
function prices(short: Prices, long?: Prices) {
  return [rates(short), long && rates(long)] as const;
}

const gpt55 = prices([5, 0.5, 5, 30], [10, 1, 10, 45]);
const gpt6Sol = prices([2, 0.2, 2.5, 10], [4, 0.4, 5, 15]);
const gpt61Sol = prices([2, 0.1, 2.5, 10], [4, 0.2, 5, 15]);
const gpt6Astra = prices([10, 1, 12.5, 50], [20, 2, 25, 75]);
const gpt62Astra = prices([8, 0.4, 10, 40], [16, 0.8, 20, 60]);
const gpt61Terra = prices([1, 0.05, 1.25, 5], [2, 0.1, 2.5, 7.5]);
const gpt6Luna = prices([0.1, 0.01, 0.125, 0.5], [0.2, 0.02, 0.25, 0.75]);
const gpt56 = prices([5, 0.5, 6.25, 30], [10, 1, 12.5, 45]);
const gpt56Terra = prices([2, 0.2, 2.5, 12], [4, 0.4, 5, 18]);
const gpt56Luna = prices([0.2, 0.02, 0.25, 1.2], [0.4, 0.04, 0.5, 1.8]);
const gpt56Cyber = prices([12.5, 1.25, 15.625, 75]);
const gpt6Cyber = prices([20, 2, 25, 100], [40, 4, 50, 150]);
const gpt62Cyber = prices([40, 2, 50, 200], [80, 4, 100, 300]);
const aws56Sol = prices([5.5, 0.55, 6.875, 33], [11, 1.1, 13.75, 49.5]);
const aws6Sol = prices([2.2, 0.22, 2.75, 11], [4.4, 0.44, 5.5, 16.5]);
const aws61Sol = prices([2.2, 0.11, 2.75, 11], [4.4, 0.22, 5.5, 16.5]);
const awsBlue56Sol = prices([4.4, 0.44, 5.5, 22], [8.8, 0.88, 11, 33]);
const aws56Cyber = prices([13.75, 1.375, 17.1875, 82.5]);
const awsBlue6Luna = prices(
  [0.11, 0.011, 0.1375, 0.55],
  [0.22, 0.022, 0.275, 0.825],
);
const aws6Cyber = prices([22, 2.2, 27.5, 110], [44, 4.4, 55, 165]);
const awsAstra = prices([8.8, 0.44, 11, 44], [17.6, 0.88, 22, 66]);
const aws62Cyber = prices([44, 2.2, 55, 220], [88, 4.4, 110, 330]);

// Minimum and maximum USD for mixedUsage. Reasoning is included in output.
for (const [model, [short, long], min, max, source, asOf = "2026-12-04"] of [
  ["gpt-5.5", gpt55, 7.1, 12.7, docs + "gpt-5.5"],
  ["gpt-5.5-2026-04-23", gpt55, 7.1, 12.7, docs + "gpt-5.5"],
  ["gpt-6-sol", gpt6Sol, 2.79, 5.08, docs + "gpt-6-sol"],
  ["gpt-6.1-sol", gpt61Sol, 2.77, 5.04, pricingPage],
  ["gpt-6.2-sol", gpt61Sol, 2.77, 5.04, docs + "gpt-6.2-sol", "2026-12-06"],
  ["gpt-6-astra", gpt6Astra, 13.95, 25.4, pricingPage],
  ["gpt-6.2-astra", gpt62Astra, 11.08, 20.16, docs + "gpt-6.2-astra", dec24],
  ["gpt-6.3-astra", gpt62Astra, 11.08, 20.16, docs + "gpt-6.3-astra", dec24],
  ["gpt-6.1-terra", gpt61Terra, 1.385, 2.52, docs + "gpt-6.1-terra", dec24],
  ["gpt-6-luna", gpt6Luna, 0.1395, 0.254, pricingPage],
  ["gpt-5.6", gpt56, 7.475, 13.45, docs + "gpt-5.6-sol"],
  ["gpt-5.6-sol", gpt56, 7.475, 13.45, docs + "gpt-5.6-sol"],
  ["gpt-5.6-terra", gpt56Terra, 2.99, 5.38, pricingPage],
  ["gpt-5.6-luna", gpt56Luna, 0.299, 0.538, pricingPage],
  ["gpt-5.6-cyber", gpt56Cyber, 18.6875, null, pricingPage],
  ["gpt-6-cyber", gpt6Cyber, 27.9, 50.8, pricingPage],
  ["gpt-6.2-cyber", gpt62Cyber, 55.4, 100.8, docs + "gpt-6.2-cyber", dec24],
  ["openai.gpt-5.6-sol", aws56Sol, 8.2225, 14.795, aws],
  ["us.openai.gpt-5.6-sol", aws56Sol, 8.2225, 14.795, aws],
  ["global.openai.gpt-5.6-sol", gpt56, 7.475, 13.45, aws],
  ["openai.gpt-6-sol", aws6Sol, 3.069, 5.588, card + "6-sol.html"],
  ["openai.gpt-6.1-sol", aws61Sol, 3.047, 5.544, card + "6-1-sol.html"],
  ["global.openai.gpt-6-sol", gpt6Sol, 2.79, 5.08, card + "6-sol.html"],
  [
    "openai.gpt-daybreak-blue-5.6-sol",
    awsBlue56Sol,
    6.138,
    11.176,
    card + "daybreak-blue-56-sol.html",
  ],
  ["openai.gpt-5.6-cyber", aws56Cyber, 20.55625, null, card + "56-cyber.html"],
  ["openai.gpt-daybreak-blue-6-sol", aws6Sol, 3.069, 5.588, aws],
  ["openai.gpt-daybreak-blue-6-luna", awsBlue6Luna, 0.15345, 0.2794, aws],
  ["openai.gpt-6-cyber", aws6Cyber, 30.69, 55.88, aws],
  ["openai.gpt-6.2-sol", aws61Sol, 3.047, 5.544, card + "6-2-sol.html", dec26],
  ["openai.gpt-6.2-astra", awsAstra, 12.188, 22.176, astra62Card, dec26],
  ["openai.gpt-6.3-astra", awsAstra, 12.188, 22.176, astra63Card, dec26],
  ["openai.gpt-6.2-cyber", aws62Cyber, 60.94, 110.88, cyber62Card, dec26],
  ["global.openai.gpt-6.2-cyber", gpt62Cyber, 55.4, 100.8, cyber62Card, dec26],
] as const) {
  test(`quotes Standard rates and mixed token charges for ${model}`, () => {
    const cost = estimateScanCost(model, mixedUsage);
    expect(cost?.pricing?.usdPerMillionTokens).toEqual(short);
    expect(cost?.pricing?.longContextUsdPerMillionTokens).toEqual(long);
    expect(cost).toMatchObject({
      model,
      inputTokens: 1_000_000,
      cachedInputTokens: 200_000,
      cacheWriteInputTokens: 300_000,
      outputTokens: 100_000,
      estimatedUsd: min,
      estimatedUsdRange: { min, max, context: "unknown" },
      pricing: { asOf, source, serviceTier: "standard", context: "short" },
    });
  });
}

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

test("accumulated token usage stays unknown after exceeding the safe integer range", () => {
  const max = Number.MAX_SAFE_INTEGER;
  const first = tokenUsage({ input_tokens: max - 4, output_tokens: 2 });
  const next = tokenUsage({ input_tokens: 2, output_tokens: 0 })!;
  const full = addTokenUsage(first, next);
  expect(full?.total_tokens).toBe(max);
  const overflow = addTokenUsage(full, next); // max input + 2 output
  expect(overflow).toBeNull();
  expect(addTokenUsage(overflow, next)).toBeNull();
  expect(tokenUsage({ input_tokens: 1, output_tokens: max })).toBeNull();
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
