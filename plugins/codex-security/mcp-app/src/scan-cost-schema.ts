import { z } from "zod";

const count = z.int().nonnegative();
const amount = z.number().nonnegative();
export const costCounts = {
  inputTokens: count,
  cachedInputTokens: count,
  cacheWriteInputTokens: count,
  outputTokens: count,
};

export function withinInput(value: {
  inputTokens: number;
  cachedInputTokens: number;
  cacheWriteInputTokens: number;
}) {
  return (
    value.cachedInputTokens + value.cacheWriteInputTokens <= value.inputTokens
  );
}

// Workbench writes retain extensions, including optional pricing metadata.
export const scanCostEstimate = z
  .looseObject({
    ...costCounts,
    model: z.string().min(1),
    estimatedUsd: amount,
  })
  .refine(withinInput);

export const costRange = z
  .object({
    context: z.literal("unknown"),
    min: amount,
    max: amount.nullable(),
  })
  .refine(({ min, max }) => max === null || min <= max);

export const tokenRates = z.object({
  input: amount,
  cacheRead: amount,
  cacheWrite: amount,
  output: amount,
});

export const pricingFields = {
  asOf: z.string(),
  source: z.string(),
  context: z.literal("short"),
  serviceTier: z.literal("standard"),
};

// Legacy saved records can have independently unusable pricing and range fields.
export const recoveredScanCost = scanCostEstimate.strip().safeExtend({
  cacheWriteInputTokensReported: z.boolean().optional().catch(undefined),
  byModel: z
    .array(
      z.object({ model: z.string().min(1), estimatedUsd: amount.nullable() }),
    )
    .optional()
    .catch(undefined),
  estimatedUsdRange: costRange.optional().catch(undefined),
  pricing: z
    .object({
      ...pricingFields,
      usdPerMillionTokens: tokenRates,
      longContextUsdPerMillionTokens: tokenRates.optional().catch(undefined),
    })
    .optional()
    .catch(undefined),
});
