import { expect, test } from "bun:test";
import { ScanCostLimitExceededError } from "../src/errors.js";
import { recoveredScanCost } from "../src/scan-cost-schema.js";
import { recoveredUsage, workflowReceipt } from "../src/workflow-receipts.js";

const base = {
  inputTokens: 10,
  outputTokens: 5,
  cachedInputTokens: 4,
  cacheWriteInputTokens: 2,
  model: "model",
  estimatedUsd: 1,
};

test("budget recovery keeps the base price when optional legacy fields are malformed", () => {
  const cost = recoveredScanCost.parse({
    ...base,
    estimatedUsdRange: { context: "unknown", min: "bad", max: null },
    pricing: {
      asOf: "today",
      source: "test",
      serviceTier: "standard",
      context: "short",
      usdPerMillionTokens: { input: 1, cacheRead: 2, cacheWrite: 3, output: 4 },
      longContextUsdPerMillionTokens: { input: -1 },
    },
  });
  expect(cost.estimatedUsdRange).toBeUndefined();
  expect(cost.pricing?.usdPerMillionTokens.output).toBe(4);
  expect(cost.pricing?.longContextUsdPerMillionTokens).toBeUndefined();
  expect(new ScanCostLimitExceededError(0.5, cost, "scan").message).toContain(
    "Scan stopped",
  );
  for (const estimatedUsdRange of [
    { context: "unknown", min: 3, max: 2 },
    { context: "unknown", min: 1 },
  ]) {
    expect(
      recoveredScanCost.parse({ ...base, estimatedUsdRange }).estimatedUsdRange,
    ).toBeUndefined();
  }
  expect(
    recoveredScanCost.safeParse({ ...base, cachedInputTokens: 9 }).success,
  ).toBe(false);
});

test("cost recovery keeps valid per-model estimates including unknown prices", () => {
  const byModel = [
    { model: "parent", estimatedUsd: 1 },
    { model: "worker", estimatedUsd: null },
  ];
  expect(recoveredScanCost.parse({ ...base, byModel }).byModel).toEqual(
    byModel,
  );
  expect(
    recoveredScanCost.parse({
      ...base,
      byModel: [{ model: "worker", estimatedUsd: -1 }],
    }).byModel,
  ).toBeUndefined();
});

test("workflow replay validates bindings and distinguishes unpriced from absent cost", () => {
  const pending = { status: "pending" };
  const saved = {
    id: "w",
    stages: { scan: pending, publish: pending, dedupe: pending },
  };
  for (const invalid of [
    { repositoryPath: 99 },
    { scope: { allRepositories: false } },
    { scope: { repositoryId: "r", allRepositories: true } },
    { recordedCost: "usd" },
  ]) {
    expect(workflowReceipt.safeParse({ ...saved, ...invalid }).success).toBe(
      false,
    );
  }
  expect(workflowReceipt.parse(saved)).not.toHaveProperty("recordedCost");
  expect(
    workflowReceipt.parse({ ...saved, recordedCost: null }).recordedCost,
  ).toBeNull();
  expect(
    workflowReceipt.parse({ ...saved, recordedCost: base }).recordedCost,
  ).toEqual(base);
  const partial = {
    coverage: "partial" as const,
    warnings: ["older"],
    extra: { threads: 2 },
  };
  expect(recoveredUsage.parse(partial)).toEqual(partial);
  expect(
    recoveredUsage.safeParse({ coverage: "complete", warnings: "older" })
      .success,
  ).toBe(false);
});
