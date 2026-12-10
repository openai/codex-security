import { vertexModelPricing } from "./vertex-pricing.js";
import { bedrockModelPricing } from "./bedrock-pricing.js";
import {
  parseTokenCounters,
  type ScanTokenUsage,
  type TokenCounters,
} from "./token-usage.js";
export { parseTokenCounters } from "./token-usage.js";
export type { ScanTokenUsage } from "./token-usage.js";

export type ScanPricingContext =
  | { provider: "amazon-bedrock"; region: string | null }
  | { provider: "gcp"; managedEndpoint?: boolean };

export interface ScanCost {
  model: string;
  inputTokens: number;
  cachedInputTokens: number;
  cacheWriteInputTokens: number;
  cacheWriteInputTokensReported?: boolean;
  outputTokens: number;
  /** Short-context baseline retained for compatibility and spending limits. */
  estimatedUsd: number;
  /** Standard token-cost bounds for the observed usage, not a billing total. */
  estimatedUsdRange?: {
    min: number;
    /** null when a verified upper estimate is unavailable. */
    max: number | null;
    context: "unknown";
  };
  pricing?: {
    source: string;
    asOf: string;
    serviceTier: "standard";
    context: "short";
    /** Short-context rates used by estimatedUsd and the range minimum. */
    usdPerMillionTokens: TokenPrices;
    longContextUsdPerMillionTokens?: TokenPrices;
  };
}

type TokenPrices = ReturnType<typeof usdPerMillionTokens>;

type ModelPricing = readonly [
  input: number,
  cachedInput: number,
  cacheWriteInput: number,
  output: number,
];

// Direct Standard rates in nanodollars per token. Omit the long-context
// rate when there is no verified upper estimate for a model.
function directRate(
  asOf: string,
  short: ModelPricing,
  long?: ModelPricing,
  source = "https://developers.openai.com/api/docs/pricing",
) {
  return { short, long, unitsPerUsd: 1_000_000_000, source, asOf };
}

const gpt55 = directRate(
  "2026-12-04",
  [5_000, 500, 5_000, 30_000],
  [10_000, 1_000, 10_000, 45_000],
  "https://developers.openai.com/api/docs/models/gpt-5.5",
);
const gpt56Sol = directRate(
  "2026-12-04",
  [5_000, 500, 6_250, 30_000],
  [10_000, 1_000, 12_500, 45_000],
  "https://developers.openai.com/api/docs/models/gpt-5.6-sol",
);
const solRates = [
  [2_000, 100, 2_500, 10_000],
  [4_000, 200, 5_000, 15_000],
] as const;
const directPricing: Readonly<Record<string, ReturnType<typeof directRate>>> = {
  "gpt-5.5": gpt55,
  "gpt-5.5-2026-04-23": gpt55,
  "gpt-6-sol": directRate(
    "2026-12-04",
    [2_000, 200, 2_500, 10_000],
    [4_000, 400, 5_000, 15_000],
    "https://developers.openai.com/api/docs/models/gpt-6-sol",
  ),
  "gpt-6.1-sol": directRate("2026-12-04", ...solRates),
  "gpt-6.2-sol": directRate(
    "2026-12-06",
    ...solRates,
    "https://developers.openai.com/api/docs/models/gpt-6.2-sol",
  ),
  "gpt-6-astra": directRate(
    "2026-12-04",
    [10_000, 1_000, 12_500, 50_000],
    [20_000, 2_000, 25_000, 75_000],
  ),
  "gpt-6-luna": directRate(
    "2026-12-04",
    [100, 10, 125, 500],
    [200, 20, 250, 750],
  ),
  "gpt-5.6": gpt56Sol,
  "gpt-5.6-sol": gpt56Sol,
  "gpt-5.6-terra": directRate(
    "2026-12-04",
    [2_000, 200, 2_500, 12_000],
    [4_000, 400, 5_000, 18_000],
  ),
  "gpt-5.6-luna": directRate(
    "2026-12-04",
    [200, 20, 250, 1_200],
    [400, 40, 500, 1_800],
  ),
  "gpt-5.6-cyber": directRate("2026-12-04", [12_500, 1_250, 15_625, 75_000]),
  "gpt-6-cyber": directRate(
    "2026-12-04",
    [20_000, 2_000, 25_000, 100_000],
    [40_000, 4_000, 50_000, 150_000],
  ),
};

function usdPerMillionTokens(pricing: ModelPricing, unitsPerUsd: number) {
  const [input, cacheRead, cacheWrite, output] = pricing;
  const unitsPerMillion = unitsPerUsd / 1_000_000;
  return {
    input: input / unitsPerMillion,
    cacheRead: cacheRead / unitsPerMillion,
    cacheWrite: cacheWrite / unitsPerMillion,
    output: output / unitsPerMillion,
  };
}

export function nativeTokenCounters(counts: Record<string, unknown>) {
  return {
    input_tokens: counts["inputTokens"],
    cached_input_tokens: counts["cachedInputTokens"],
    cache_write_input_tokens: counts["cacheWriteInputTokens"],
    output_tokens: counts["outputTokens"],
    reasoning_output_tokens: counts["reasoningOutputTokens"],
  };
}

export function tokenUsage(value: unknown): ScanTokenUsage | null {
  const usage = parseTokenUsage(value);
  return usage === "overflow" ? null : usage;
}

export function parseTokenUsage(
  value: unknown,
): ScanTokenUsage | "overflow" | null {
  return checkedTotal(parseTokenCounters(value));
}

function checkedTotal(counters: ReturnType<typeof parseTokenCounters>) {
  if (counters === null || counters === "overflow") return counters;
  const total = counters.input_tokens + counters.output_tokens;
  if (!Number.isSafeInteger(total)) return "overflow";
  return { ...counters, total_tokens: total };
}

function combineTokenCounters(
  left: TokenCounters,
  right: TokenCounters,
  combine: (a: number, b: number) => number,
) {
  const result = { ...left };
  for (const key of [
    "input_tokens",
    "cached_input_tokens",
    "cache_write_input_tokens",
    "output_tokens",
    "reasoning_output_tokens",
  ] as const) {
    result[key] = combine(left[key], right[key]);
  }
  if (right.cache_write_input_tokens_reported === false)
    result.cache_write_input_tokens_reported = false;
  return result;
}

/** A sum of disjoint receipts cannot become exact again after overflow. */
export class TokenUsageSum {
  #total: ScanTokenUsage | "overflow" | null = null;

  get usage() {
    return this.#total === "overflow" ? null : this.#total;
  }
  get overflowed() {
    return this.#total === "overflow";
  }

  read(value: unknown) {
    const usage = parseTokenUsage(value);
    if (usage !== "overflow") return usage;
    this.#total = usage;
    return null;
  }

  readDifference(usage: TokenCounters, baseline: TokenCounters) {
    const delta = combineTokenCounters(usage, baseline, (a, b) => a - b);
    if (delta.cache_write_input_tokens_reported === false) {
      // A fork can only claim writes beyond the parent's maximum possible count.
      const parentWrites =
        baseline.cache_write_input_tokens_reported === false
          ? baseline.input_tokens - baseline.cached_input_tokens
          : baseline.cache_write_input_tokens;
      delta.cache_write_input_tokens = Math.max(
        0,
        usage.cache_write_input_tokens - parentWrites,
      );
    }
    return this.read(delta);
  }

  addCumulativeDelta(current: ScanTokenUsage, previous?: ScanTokenUsage) {
    let delta: ScanTokenUsage | null = current;
    if (previous) {
      // A cumulative update supplies its own cache-write reporting status.
      const { cache_write_input_tokens_reported: _, ...baseline } = previous;
      delta = this.readDifference(current, baseline);
    }
    if (delta && delta.total_tokens > 0) this.add(delta);
  }

  add(value: unknown) {
    if (this.#total === "overflow") return null;
    const next = parseTokenCounters(value);
    if (next === null) return null;
    this.#total = checkedTotal(
      this.#total === null || next === "overflow"
        ? next
        : combineTokenCounters(this.#total, next, (a, b) => a + b),
    );
    return this.usage;
  }
}

export function providerModelPricing(
  model: string,
  context?: ScanPricingContext | string | null,
) {
  if (context === undefined && Object.hasOwn(directPricing, model))
    return directPricing[model];
  if (context == null || typeof context === "string") {
    return bedrockModelPricing(model, context);
  }
  if (context.provider === "amazon-bedrock") {
    return bedrockModelPricing(model, context.region);
  }
  if (context.provider === "gcp" && context.managedEndpoint !== false) {
    return vertexModelPricing(model);
  }
  return undefined;
}

/**
 * Estimates Standard token costs using the selected provider's published rates.
 * A string (or null for an unknown region) selects Bedrock for compatibility.
 * Model-only Bedrock frontier estimates use the commercial in-region price.
 */
export function estimateScanCost(
  model: string | undefined,
  usage: unknown,
  context?: ScanPricingContext | string | null,
): ScanCost | null {
  if (model === undefined) return null;
  const rate = providerModelPricing(model, context);
  const normalized = tokenUsage(usage);
  if (rate === undefined || normalized === null) return null;
  const { short, long, unitsPerUsd, source, asOf } = rate;
  const {
    input_tokens: inputTokens,
    cached_input_tokens: cachedInputTokens,
    cache_write_input_tokens: cacheWriteInputTokens,
    output_tokens: outputTokens,
  } = normalized;

  const uncachedTokens =
    inputTokens - cachedInputTokens - cacheWriteInputTokens;

  function priceInUsd(
    [input, read, write, output]: ModelPricing,
    unknownWrites: boolean,
  ) {
    // Unclassified input may include writes. Account for them only in the upper bound.
    const units =
      uncachedTokens * (unknownWrites ? Math.max(input, write) : input) +
      cachedInputTokens * read +
      cacheWriteInputTokens * write +
      outputTokens * output;
    return Number.isSafeInteger(units) ? units / unitsPerUsd : null;
  }
  const estimatedUsd = priceInUsd(short, false);
  if (estimatedUsd === null) return null;
  const unknownWrites = normalized.cache_write_input_tokens_reported === false;

  return {
    model,
    inputTokens,
    cachedInputTokens,
    cacheWriteInputTokens,
    ...(unknownWrites ? { cacheWriteInputTokensReported: false } : {}),
    outputTokens,
    estimatedUsd,
    estimatedUsdRange: {
      min: estimatedUsd,
      max: long === undefined ? null : priceInUsd(long, unknownWrites),
      context: "unknown",
    },
    pricing: {
      source,
      asOf,
      serviceTier: "standard",
      context: "short",
      usdPerMillionTokens: usdPerMillionTokens(short, unitsPerUsd),
      ...(long === undefined
        ? {}
        : {
            longContextUsdPerMillionTokens: usdPerMillionTokens(
              long,
              unitsPerUsd,
            ),
          }),
    },
  };
}

export function formatTokenUsage(
  value: unknown,
  totalLabel: "total" | "subtotal" = "total",
): string | null {
  const usage = tokenUsage(value);
  if (usage === null) return null;
  const writes = usage.cache_write_input_tokens;
  const partialWrites = usage.cache_write_input_tokens_reported === false;
  const format = (count: number) => count.toLocaleString("en-US");
  const uncached = partialWrites
    ? "unavailable"
    : format(usage.input_tokens - usage.cached_input_tokens - writes);
  const writeCount = partialWrites
    ? writes > 0
      ? `at least ${format(writes)}`
      : "unavailable"
    : format(writes);
  return [
    `${uncached} uncached input`,
    `${format(usage.cached_input_tokens)} cache reads`,
    `${writeCount} cache writes`,
    `${format(usage.output_tokens)} output`,
    `${format(usage.total_tokens)} ${totalLabel}`,
  ].join(", ");
}

export function formatScanCostTokens(cost: Readonly<ScanCost>): string {
  return formatTokenUsage({
    input_tokens: cost.inputTokens,
    cached_input_tokens: cost.cachedInputTokens,
    cache_write_input_tokens: cost.cacheWriteInputTokens,
    cache_write_input_tokens_reported: cost.cacheWriteInputTokensReported,
    output_tokens: cost.outputTokens,
  })!;
}

export function formatScanCost(cost: Readonly<ScanCost>): string {
  return formatScanCosts([cost]);
}

export function sumScanCostRanges(costs: readonly Readonly<ScanCost>[]) {
  let min = 0;
  let max: number | null = 0;
  for (const cost of costs) {
    const range = cost.estimatedUsdRange;
    min += range?.min ?? cost.estimatedUsd;
    max = max === null || range?.max == null ? null : max + range.max;
  }
  return { context: "unknown" as const, min, max };
}

export function formatScanCosts(costs: readonly Readonly<ScanCost>[]): string {
  const cacheWrites = costs.some(
    (cost) => cost.cacheWriteInputTokensReported === false,
  )
    ? ", cache writes unknown"
    : "";
  if (costs.some((cost) => cost.estimatedUsdRange === undefined)) {
    const baseline = costs.reduce((sum, cost) => sum + cost.estimatedUsd, 0);
    const label = costs.some((cost) => cost.estimatedUsdRange !== undefined)
      ? "includes legacy estimate, upper estimate unavailable"
      : "legacy estimate, context unknown";
    return `${formatUsd(baseline)} (${label}${cacheWrites})`;
  }
  const { min: minimum, max: maximum } = sumScanCostRanges(costs);
  if (maximum === null) {
    return `at least ${formatUsd(minimum)} (standard, upper estimate unavailable${cacheWrites})`;
  }
  const amount =
    minimum === maximum
      ? formatUsd(minimum)
      : `${formatUsd(minimum)}–${formatUsd(maximum)}`;
  return `${amount} (standard, context unknown${cacheWrites})`;
}

export function formatUsd(value: number): string {
  return new Intl.NumberFormat("en-US", {
    style: "currency",
    currency: "USD",
    minimumFractionDigits: 2,
    maximumFractionDigits: 9,
  }).format(value);
}
