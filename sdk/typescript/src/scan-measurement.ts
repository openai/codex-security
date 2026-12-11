import { addTokenUsage, type ScanUsageMeasurement } from "./cost.js";
import {
  estimateScanCost,
  sumScanCostRanges,
  tokenUsage,
  type ScanPricingContext,
  type ScanCost,
  type ScanTokenUsage,
} from "./cost-model.js";
import { compareTimestamps } from "./timestamps.js";
import { observedRuntime } from "./observed-runtime.js";
import { unitsToUsd, usdUnits } from "./usd.js";

export function measurementFromUsage(
  value: unknown,
  model: string,
  pricingContext?: ScanPricingContext,
): ScanUsageMeasurement {
  const usage = tokenUsage(value);
  return {
    usage,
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
): ScanCost {
  if (previous === null) return { ...current };
  return {
    ...current,
    inputTokens: previous.inputTokens + current.inputTokens,
    cachedInputTokens: previous.cachedInputTokens + current.cachedInputTokens,
    cacheWriteInputTokens:
      previous.cacheWriteInputTokens + current.cacheWriteInputTokens,
    outputTokens: previous.outputTokens + current.outputTokens,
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
  let usage: ScanTokenUsage | null = null;
  let cost: ScanCost | null = null;
  let unpriced = false;
  for (const stage of values) {
    if (stage.usage === null) continue;
    usage = addTokenUsage(usage, stage.usage);
    // Repricing the combined tokens would treat known inputs in every stage
    // as possible cache writes if just one stage lacked write counts.
    if (stage.cost === null) unpriced = true;
    else cost = addScanCosts(cost, stage.cost);
  }
  const warnings = [
    ...new Set(values.flatMap((value) => value.warnings ?? [])),
  ].sort();
  const runtime = observedRuntime(
    ...values.map((value) => value.observedRuntime),
  );
  return {
    usage,
    ...(runtime && { observedRuntime: runtime }),
    cost: unpriced ? null : cost,
    ...(warnings.length ? { warnings } : {}),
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
  supportsRuntimeLabels = true,
) {
  if (measurement?.usage == null) return null;
  const tokens = measurement.usage;
  const warnings = supportsRuntimeLabels
    ? measurement.warnings
    : measurement.warnings?.filter(
        (code) =>
          code !== "pricing_model_mismatch" && code !== "pricing_route_unknown",
      );
  return {
    usage: {
      source: "codex_runtime",
      coverage: measurement.coverage,
      observedAt: measurement.observedAt,
      threadCount: measurement.threadCount,
      missingThreadCount: measurement.missingThreadCount,
      ...(supportsRuntimeLabels &&
        measurement.pricedProvider && {
          pricedProvider: measurement.pricedProvider,
        }),
      ...(supportsRuntimeLabels &&
        measurement.observedRuntime && {
          observedRuntime: measurement.observedRuntime,
        }),
      // The workbench accepts up to 32 diagnostic codes across all stages.
      ...(warnings?.length ? { warnings: warnings.slice(0, 32) } : {}),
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
