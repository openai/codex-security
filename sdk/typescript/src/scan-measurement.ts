import type { ScanUsageMeasurement } from "./cost.js";
import {
  estimateScanCost,
  parseTokenUsage,
  type ScanPricingContext,
  TokenUsageSum,
  sumScanCostRanges,
  type ScanCost,
} from "./cost-model.js";
import { compareTimestamps } from "./timestamps.js";
import { unitsToUsd, usdUnits } from "./usd.js";

export function measurementFromUsage(
  value: unknown,
  model: string,
  pricingContext?: ScanPricingContext,
): ScanUsageMeasurement {
  const parsed = parseTokenUsage(value);
  const usage = parsed === "overflow" ? null : parsed;
  return {
    usage,
    ...(parsed === "overflow" && { warnings: ["token_usage_overflow"] }),
    cost: estimateScanCost(model, usage, pricingContext),
    coverage: usage === null ? "unavailable" : "complete",
    observedAt: new Date().toISOString(),
    threadCount: usage === null ? 0 : 1,
    missingThreadCount: usage === null ? 1 : 0,
  };
}

export function addScanCosts(
  previous: Readonly<ScanCost> | null,
  current: Readonly<ScanCost>,
): ScanCost | null {
  if (previous === null) return { ...current };
  const inputTokens = previous.inputTokens + current.inputTokens;
  const outputTokens = previous.outputTokens + current.outputTokens;
  if (!Number.isSafeInteger(inputTokens + outputTokens)) return null;
  return {
    ...current,
    inputTokens,
    cachedInputTokens: previous.cachedInputTokens + current.cachedInputTokens,
    cacheWriteInputTokens:
      previous.cacheWriteInputTokens + current.cacheWriteInputTokens,
    outputTokens,
    estimatedUsd: unitsToUsd(
      usdUnits(previous.estimatedUsd) + usdUnits(current.estimatedUsd),
    ),
    ...(previous.cacheWriteInputTokensReported === false
      ? { cacheWriteInputTokensReported: false }
      : {}),
    estimatedUsdRange: sumScanCostRanges([previous, current]),
  };
}

/** Only for disjoint stage invocations, not cumulative observations of one thread. */
export function combineMeasurements(
  values: readonly Readonly<ScanUsageMeasurement>[],
): ScanUsageMeasurement {
  const total = new TokenUsageSum();
  let cost: ScanCost | null = null;
  let unpriced = false;
  for (const stage of values) {
    if (stage.usage === null) continue;
    total.add(stage.usage);
    // Keep each stage's price range when only some stages report cache writes.
    if (stage.cost === null) unpriced = true;
    else cost = addScanCosts(cost, stage.cost);
  }
  const usage = total.usage;
  const warnings = new Set(values.flatMap((value) => value.warnings ?? []));
  if (total.overflowed) warnings.add("token_usage_overflow");
  return {
    usage,
    cost: usage === null || unpriced ? null : cost,
    ...(warnings.size ? { warnings: [...warnings].sort() } : {}),
    coverage:
      usage === null
        ? "unavailable"
        : values.every((value) => value.coverage === "complete")
          ? "complete"
          : "partial",
    observedAt:
      values.length === 0
        ? new Date().toISOString()
        : values.reduce((latest, stage) =>
            compareTimestamps(stage.observedAt, latest.observedAt) > 0
              ? stage
              : latest,
          ).observedAt,
    threadCount: values.reduce((sum, value) => sum + value.threadCount, 0),
    missingThreadCount: values.reduce(
      (sum, value) => sum + value.missingThreadCount,
      0,
    ),
    ...(values.every((value) => value.coverageScope !== undefined)
      ? {
          coverageScope: [
            ...new Set(values.flatMap((value) => value.coverageScope!)),
          ].sort(),
        }
      : {}),
  };
}

/** Workbench envelope keeps usage even when the selected model has no price. */
export function measuredScanCost(
  measurement: Readonly<ScanUsageMeasurement> | null,
) {
  if (measurement === null) return null;
  const tokens = measurement.usage;
  // The workbench accepts up to 32 diagnostic codes across all stages.
  const warnings = measurement.warnings?.slice(0, 32);
  if (tokens === null) {
    if (!warnings?.includes("token_usage_overflow")) return null;
    // An unavailable receipt prevents a stale rollout from restoring a finite total.
    return {
      usage: {
        source: "codex_runtime",
        coverage: "unavailable",
        threadCount: 0,
        warnings,
      },
    };
  }
  return {
    usage: {
      source: "codex_runtime",
      coverage: measurement.coverage,
      observedAt: measurement.observedAt,
      threadCount: measurement.threadCount,
      missingThreadCount: measurement.missingThreadCount,
      ...(warnings?.length ? { warnings } : {}),
      ...(measurement.coverageScope === undefined
        ? {}
        : { coverageScope: measurement.coverageScope }),
      inputTokens: tokens.input_tokens,
      cachedInputTokens: tokens.cached_input_tokens,
      cacheWriteInputTokens: tokens.cache_write_input_tokens,
      ...(tokens.cache_write_input_tokens_reported === undefined
        ? {}
        : {
            cacheWriteInputTokensReported:
              tokens.cache_write_input_tokens_reported,
          }),
      outputTokens: tokens.output_tokens,
      reasoningOutputTokens: tokens.reasoning_output_tokens,
      totalTokens: tokens.total_tokens,
    },
    ...(measurement.cost === null ? {} : { cost: measurement.cost }),
  };
}
