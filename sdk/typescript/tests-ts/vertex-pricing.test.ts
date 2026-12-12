import { expect, test } from "bun:test";
import {
  estimateScanCost,
  estimateScanCostLowerBound,
  formatScanCost,
} from "../src/cost-model.js";

const usage = {
  input_tokens: 16_000,
  cached_input_tokens: 8_000,
  cache_write_input_tokens: 2_000,
  output_tokens: 1_000,
};

test.each([
  ["gpt-oss-20b-maas", 0.07, 0.007, 0.25, 0.000866],
  ["openai/gpt-oss-120b-maas", 0.09, 0.09, 0.36, 0.0018],
] as const)(
  "estimates Vertex Standard usage for %s",
  (model, input, cacheRead, output, cost) => {
    const estimate = estimateScanCost(model, usage, { provider: "gcp" });
    expect(formatScanCost(estimate!)).toBe(
      `$${cost} (standard, context unknown)`,
    );
    expect(estimate).toMatchObject({
      model,
      estimatedUsd: cost,
      estimatedUsdRange: { min: cost, max: cost },
      pricing: {
        source: "https://cloud.google.com/model-garden/partner-models/pricing",
        serviceTier: "standard",
        usdPerMillionTokens: { input, cacheRead, cacheWrite: input, output },
      },
    });
  },
);

test.each([
  undefined,
  "gpt-oss-20b",
  "gpt-oss-20b-maas:latest",
  "meta/gpt-oss-20b-maas",
  "gpt-6-sol",
  "openai.gpt-5.6-cyber",
])("leaves GCP usage for %s unpriced", (model) => {
  expect(estimateScanCost(model, usage, { provider: "gcp" })).toBeNull();
});

test("requires a managed Vertex billing context for MaaS prices", () => {
  expect(estimateScanCost("openai/gpt-oss-120b-maas", usage)).toBeNull();
  expect(
    estimateScanCost("openai/gpt-oss-120b-maas", usage, {
      provider: "gcp",
      managedEndpoint: false,
    }),
  ).toBeNull();
  expect(
    estimateScanCost("openai/gpt-oss-20b-maas", usage, "us-east-1"),
  ).toBeNull();
});

test("uses Vertex prices for attributed models and a partially priced budget", () => {
  const model = "gpt-oss-20b-maas";
  const context = { provider: "gcp" } as const;
  const first = { model, ...usage };
  const second = { ...first, model: "openai/gpt-oss-120b-maas" };
  const total = {
    input_tokens: 32_000,
    cached_input_tokens: 16_000,
    cache_write_input_tokens: 4_000,
    output_tokens: 2_000,
    modelUsage: [first, second],
  };
  expect(estimateScanCost(model, total, context)?.estimatedUsd).toBeCloseTo(
    0.000866 + 0.0018,
    12,
  );
  const mixed = {
    ...total,
    modelUsage: [first, { ...second, model: "unpriced" }],
  };
  expect(estimateScanCost(model, mixed, context)).toBeNull();
  expect(estimateScanCostLowerBound(model, mixed, context)).toMatchObject({
    coverage: "partial",
    estimatedUsd: 0.000866,
  });
});
