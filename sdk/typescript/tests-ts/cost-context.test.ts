import { expect, test } from "bun:test";
import { formatScanCost, estimateScanCost } from "../src/cost-model.js";

// USD per million tokens in the AWS Standard short-context tables.
test.each([
  ["us.openai.gpt-5.4", "us-east-2", 2.75, 0.275, 2.75, 16.5],
  ["us.openai.gpt-5.5", "us-east-1", 5.5, 0.55, 5.5, 33],
  ["openai.gpt-5.4", "us-gov-west-1", 3.375, 0.3375, 3.375, 20.25],
  ["openai.gpt-5.6-cyber", "us-gov-east-1", 16.875, 1.6875, 21.09375, 101.25],
  ["openai.gpt-5.6-terra", "us-gov-west-1", 2.7, 0.27, 3.375, 16.2],
  ["us-gov.openai.gpt-5.6-luna", "us-gov-east-1", 0.27, 0.027, 0.3375, 1.62],
  ["openai.gpt-6.1-sol", "us-east-1", 2.2, 0.11, 2.75, 11],
  ["us.openai.gpt-6.1-sol", "us-east-1", 2.2, 0.11, 2.75, 11],
  ["global.openai.gpt-6.1-sol", "us-east-1", 2, 0.1, 2.5, 10],
] as const)(
  "uses the Standard rates for %s in %s",
  (model, region, input, cacheRead, cacheWrite, output) => {
    const cost = estimateScanCost(
      model,
      {
        input_tokens: 3,
        cached_input_tokens: 1,
        cache_write_input_tokens: 1,
        output_tokens: 1,
      },
      region,
    );
    expect(cost?.pricing?.usdPerMillionTokens).toEqual({
      input,
      cacheRead,
      cacheWrite,
      output,
    });
    expect(cost?.estimatedUsd).toBeCloseTo(
      (input + cacheRead + cacheWrite + output) / 1_000_000,
      15,
    );
  },
);

test("a Bedrock context preserves regional pricing and unknown-region ambiguity", () => {
  const usage = { input_tokens: 1_000_000, output_tokens: 0 };
  const model = "openai.gpt-5.4";
  const price = (region: string | null) =>
    estimateScanCost(model, usage, { provider: "amazon-bedrock", region });
  expect(price("us-gov-west-1")).toEqual(
    estimateScanCost(model, usage, "us-gov-west-1"),
  );
  expect(price(null)).toBeNull();
  expect(estimateScanCost(model, usage)?.estimatedUsd).toBe(2.75);
});

test("keeps unverified Bedrock IDs, regions, and long-context rates unpriced", () => {
  const usage = { input_tokens: 1_000_000, output_tokens: 0 };
  for (const [model, region] of [
    ["global.openai.gpt-5.5", "us-east-1"],
    ["openai.gpt-6-cyber", "us-east-2"],
    ["global.openai.gpt-6-cyber", "us-east-1"],
    ["us.openai.gpt-daybreak-blue-6-sol", "us-east-1"],
    ["openai.gpt-daybreak-blue-6-luna", "us-east-2"],
    ["gpt-5.6-cyber", "us-gov-east-1"],
    ["openai.gpt-5.5-2026-04-23", "us-east-1"],
    ["openai.gpt-5.6-cyber", "us-gov-west-1"],
    ["openai.gpt-daybreak-blue-5.6-sol", "us-gov-east-1"],
    ["global.openai.gpt-5.6-terra", "us-gov-west-1"],
  ] as const) {
    expect(estimateScanCost(model, usage, region)).toBeNull();
  }
  expect(
    estimateScanCost("openai.gpt-5.4", usage, "us-gov-west-1")
      ?.estimatedUsdRange,
  ).toEqual({ min: 3.375, max: null, context: "unknown" });
  expect(
    estimateScanCost(
      "openai.gpt-5.6-luna",
      { ...usage, cache_write_input_tokens: 0 },
      "us-gov-west-1",
    )?.estimatedUsdRange,
  ).toEqual({ min: 0.27, max: 0.54, context: "unknown" });
});

test.each([false, true])(
  "attributed model totals retain context bounds and partial coverage (%p)",
  (unknownUpper) => {
    const first = {
      model: "gpt-5.6-sol",
      input_tokens: 1_000_000,
      cached_input_tokens: 0,
      cache_write_input_tokens: 0,
      output_tokens: 0,
    };
    const second = {
      ...first,
      model: unknownUpper ? "openai.gpt-5.6-cyber" : "gpt-5.6-terra",
    };
    const cost = estimateScanCost("gpt-6-astra", {
      input_tokens: 2_000_000,
      cached_input_tokens: 0,
      cache_write_input_tokens: 0,
      output_tokens: 0,
      modelUsage: [first, second],
      coverage: "partial",
    })!;
    expect(cost.coverage).toBe("partial");
    expect(cost.modelCosts?.map((part) => part.model)).toEqual([
      first.model,
      second.model,
    ]);
    expect(cost.estimatedUsd).toBe(unknownUpper ? 18.75 : 7);
    expect(cost.estimatedUsdRange).toEqual({
      min: cost.estimatedUsd,
      max: unknownUpper ? null : 14,
      context: "unknown",
    });
    expect(formatScanCost(cost)).toContain(
      unknownUpper ? "upper estimate unavailable" : "context unknown",
    );
  },
);
