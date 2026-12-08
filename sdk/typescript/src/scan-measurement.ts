import type { ScanUsageMeasurement } from "./cost.js";
import {
  estimateScanCost,
  parseTokenUsage,
  type ScanPricingContext,
  TokenUsageSum,
} from "./cost-model.js";
import { compareTimestamps } from "./timestamps.js";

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

/** Only for disjoint stage invocations, not cumulative observations of one thread. */
export function combineMeasurements(
  values: readonly Readonly<ScanUsageMeasurement>[],
  model: string,
  pricingContext?: ScanPricingContext,
): ScanUsageMeasurement {
  const total = new TokenUsageSum();
  for (const value of values) total.add(value.usage);
  const usage = total.usage;
  const warnings = new Set(values.flatMap((value) => value.warnings ?? []));
  if (total.overflowed) warnings.add("token_usage_overflow");
  return {
    ...measurementFromUsage(usage, model, pricingContext),
    ...(warnings.size ? { warnings: [...warnings].sort() } : {}),
    coverage:
      usage === null
        ? "unavailable"
        : values.every((value) => value.coverage === "complete")
          ? "complete"
          : "partial",
    ...(values.length > 0 && {
      observedAt: values.reduce((latest, stage) =>
        compareTimestamps(stage.observedAt, latest.observedAt) > 0
          ? stage
          : latest,
      ).observedAt,
    }),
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
