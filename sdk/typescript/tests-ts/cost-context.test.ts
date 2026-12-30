import { expect, test } from "bun:test";
import { estimateScanCost } from "../src/cost-model.js";

// USD per million tokens in the AWS Standard short-context tables.
const govCyber = [16.875, 1.6875, 21.09375, 101.25] as const;
test.each([
  ["us.openai.gpt-5.4", "us-east-2", 2.75, 0.275, 2.75, 16.5],
  ["us.openai.gpt-5.5", "us-east-1", 5.5, 0.55, 5.5, 33],
  ["openai.gpt-5.4", "us-gov-west-1", 3.375, 0.3375, 3.375, 20.25],
  ["openai.gpt-5.6-cyber", "us-gov-east-1", ...govCyber],
  ["us-gov.openai.gpt-5.6-cyber", "us-gov-east-1", ...govCyber],
  ["us-gov.openai.gpt-5.6-cyber", "us-gov-west-1", ...govCyber],
  ["openai.gpt-5.6-terra", "us-gov-west-1", 2.7, 0.27, 3.375, 16.2],
  ["us-gov.openai.gpt-5.6-luna", "us-gov-east-1", 0.27, 0.027, 0.3375, 1.62],
  ["openai.gpt-daybreak-blue-5.6-sol", "us-east-2", 4.4, 0.44, 5.5, 22],
  ["openai.gpt-daybreak-blue-6-sol", "us-east-1", 2.2, 0.22, 2.75, 11],
  ["openai.gpt-daybreak-blue-6-luna", "us-east-1", 0.11, 0.011, 0.1375, 0.55],
  ["openai.gpt-6-cyber", "us-east-1", 22, 2.2, 27.5, 110],
  ["openai.gpt-6.1-sol", "us-east-1", 2.2, 0.11, 2.75, 11],
  ["us.openai.gpt-6.1-sol", "us-east-1", 2.2, 0.11, 2.75, 11],
  ["global.openai.gpt-6.1-sol", "us-east-1", 2, 0.1, 2.5, 10],
  ["us.openai.gpt-6.2-sol", "ca-west-1", 2.2, 0.11, 2.75, 11],
  ["global.openai.gpt-6.2-sol", "eu-west-1", 2, 0.1, 2.5, 10],
  ["us.openai.gpt-6.2-astra", "us-west-2", 8.8, 0.44, 11, 44],
  ["global.openai.gpt-6.2-astra", "mx-central-1", 8, 0.4, 10, 40],
  ["us.openai.gpt-6.3-astra", "us-east-2", 8.8, 0.44, 11, 44],
  ["global.openai.gpt-6.3-astra", "ap-northeast-1", 8, 0.4, 10, 40],
  ["us.openai.gpt-6.2-cyber", "us-east-1", 44, 2.2, 55, 220],
  ["global.openai.gpt-6.2-cyber", "sa-east-1", 40, 2, 50, 200],
] as const)(
  "uses the Standard rates for %s in %s",
  (model, region, input, cacheRead, cacheWrite, output) => {
    const cost = estimateScanCost(
      model,
      {
        input_tokens: 1_000_000,
        cache_write_input_tokens: 1_000_000,
        output_tokens: 0,
      },
      { provider: "amazon-bedrock", region },
    );
    expect(cost?.pricing?.usdPerMillionTokens).toEqual({
      input,
      cacheRead,
      cacheWrite,
      output,
    });
    expect(cost?.estimatedUsd).toBe(cacheWrite);
  },
);

test("a Bedrock context preserves regional pricing and unknown-region ambiguity", () => {
  const usage = { input_tokens: 1_000_000, output_tokens: 0 };
  const model = "openai.gpt-5.4";
  const price = (region: string | null) =>
    estimateScanCost(model, usage, { provider: "amazon-bedrock", region });
  expect(price("us-gov-west-1")?.estimatedUsd).toBe(3.375);
  expect(price(null)).toBeNull();
  expect(estimateScanCost(model, usage)?.estimatedUsd).toBe(2.75);
});

test("keeps unverified Bedrock IDs, regions, and long-context rates unpriced", () => {
  const usage = { input_tokens: 1_000_000, output_tokens: 0 };
  for (const [model, region] of [
    ["global.openai.gpt-5.5", "us-east-1"],
    ["openai.gpt-6-cyber", "us-east-2"],
    ["global.openai.gpt-6-cyber", "us-east-1"],
    ["openai.gpt-6.3-astra", "us-east-2"],
    ["us.openai.gpt-6.2-cyber", "eu-west-1"],
    ["global.openai.gpt-6.2-astra", "me-south-1"],
    ["us.openai.gpt-daybreak-blue-6-sol", "us-east-1"],
    ["openai.gpt-daybreak-blue-6-luna", "us-east-2"],
    ["gpt-5.6-cyber", "us-gov-east-1"],
    ["openai.gpt-5.5-2026-04-23", "us-east-1"],
    ["openai.gpt-5.6-cyber", "us-gov-west-1"],
    ["us-gov.openai.gpt-5.6-cyber", "us-east-2"],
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
