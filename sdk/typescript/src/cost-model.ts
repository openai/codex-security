import { contextPrices, type Prices } from "./token-prices.js";
import { vertexModelPricing } from "./vertex-pricing.js";
import { bedrockModelPricing } from "./bedrock-pricing.js";
import { isRecord } from "./record.js";
import { normalizeTokenUsage, type ScanTokenUsage } from "./token-usage.js";
import { unitsToUsd, usdUnits } from "./usd.js";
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
  /**
   * Present when several models used the tokens. A null amount means the model
   * has no known price. Its tokens are left out of estimatedUsd and the range
   * has no maximum.
   */
  byModel?: { model: string; estimatedUsd: number | null }[];
}

/** Measured tokens by the model that produced them. */
export type ModelTokenUsage = Map<string, ScanTokenUsage | null>;

type TokenPrices = ReturnType<typeof usdPerMillionTokens>;

// Direct Standard rates in nanodollars per token. Omit the long-context
// rate when there is no verified upper estimate for a model.
function directRate(
  short: Prices,
  longOutput?: number,
  model?: string,
  asOf = "2026-12-04",
) {
  return {
    ...contextPrices(short, longOutput),
    unitsPerUsd: 1_000_000_000,
    source: model
      ? `https://developers.openai.com/api/docs/models/${model}`
      : "https://developers.openai.com/api/docs/pricing",
    asOf,
  };
}

const gpt55 = directRate([5_000, 500, 5_000, 30_000], 45_000, "gpt-5.5");
const gpt56Sol = directRate([5_000, 500, 6_250, 30_000], 45_000, "gpt-5.6-sol");
const solRates = [[2_000, 100, 2_500, 10_000], 15_000] as const;
const astraRates = [[8_000, 400, 10_000, 40_000], 60_000] as const;
const directPricing: Readonly<Record<string, ReturnType<typeof directRate>>> = {
  "gpt-5.5": gpt55,
  "gpt-5.5-2026-04-23": gpt55,
  "gpt-6-sol": directRate([2_000, 200, 2_500, 10_000], 15_000, "gpt-6-sol"),
  "gpt-6.1-sol": directRate(...solRates),
  "gpt-6.2-sol": directRate(...solRates, "gpt-6.2-sol", "2026-12-06"),
  "gpt-6-astra": directRate([10_000, 1_000, 12_500, 50_000], 75_000),
  "gpt-6.2-astra": directRate(...astraRates, "gpt-6.2-astra", "2026-12-24"),
  "gpt-6.3-astra": directRate(...astraRates, "gpt-6.3-astra", "2026-12-24"),
  "gpt-6.1-terra": directRate(
    [1_000, 50, 1_250, 5_000],
    7_500,
    "gpt-6.1-terra",
    "2026-12-24",
  ),
  "gpt-6-luna": directRate([100, 10, 125, 500], 750),
  "gpt-5.6": gpt56Sol,
  "gpt-5.6-sol": gpt56Sol,
  "gpt-5.6-terra": directRate([2_000, 200, 2_500, 12_000], 18_000),
  "gpt-5.6-luna": directRate([200, 20, 250, 1_200], 1_800),
  "gpt-5.6-cyber": directRate([12_500, 1_250, 15_625, 75_000]),
  "gpt-6-cyber": directRate([20_000, 2_000, 25_000, 100_000], 150_000),
  "gpt-6.2-cyber": directRate(
    [40_000, 2_000, 50_000, 200_000],
    300_000,
    "gpt-6.2-cyber",
    "2026-12-24",
  ),
};

function usdPerMillionTokens(pricing: Prices, unitsPerUsd: number) {
  const [input, cacheRead, cacheWrite, output] = pricing;
  const unitsPerMillion = unitsPerUsd / 1_000_000;
  return {
    input: input / unitsPerMillion,
    cacheRead: cacheRead / unitsPerMillion,
    cacheWrite: cacheWrite / unitsPerMillion,
    output: output / unitsPerMillion,
  };
}

export function tokenUsage(value: unknown): ScanTokenUsage | null {
  return isRecord(value) ? normalizeTokenUsage(value) : null;
}

export function subtractTokenUsage(
  usage: ScanTokenUsage,
  inherited: ScanTokenUsage,
  // Only writes above the previous upper bound are known to be new.
  parentWrites = inherited.cache_write_input_tokens_reported === false
    ? inherited.input_tokens - inherited.cached_input_tokens
    : inherited.cache_write_input_tokens,
): ScanTokenUsage | null {
  const unknownWrites =
    usage.cache_write_input_tokens_reported === false ||
    inherited.cache_write_input_tokens_reported === false;
  const writes = usage.cache_write_input_tokens - parentWrites;
  return tokenUsage({
    input_tokens: usage.input_tokens - inherited.input_tokens,
    cached_input_tokens:
      usage.cached_input_tokens - inherited.cached_input_tokens,
    cache_write_input_tokens: unknownWrites ? Math.max(0, writes) : writes,
    ...(unknownWrites ? { cache_write_input_tokens_reported: false } : {}),
    output_tokens: usage.output_tokens - inherited.output_tokens,
    reasoning_output_tokens:
      usage.reasoning_output_tokens - inherited.reasoning_output_tokens,
  });
}

// When checking a subset of a total, only subtract recorded writes.
// Inherited prefixes use a more conservative bound in subtractTokenUsage.
export function subtractRecordedUsage(
  total: ScanTokenUsage,
  receipt: ScanTokenUsage,
) {
  const writes = receipt.cache_write_input_tokens;
  return writes > total.cache_write_input_tokens
    ? null
    : subtractTokenUsage(total, receipt, writes);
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

function costCounts(usage: ScanTokenUsage) {
  return {
    inputTokens: usage.input_tokens,
    cachedInputTokens: usage.cached_input_tokens,
    cacheWriteInputTokens: usage.cache_write_input_tokens,
    ...(usage.cache_write_input_tokens_reported === false
      ? { cacheWriteInputTokensReported: false }
      : {}),
    outputTokens: usage.output_tokens,
  };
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
  const counts = costCounts(normalized);
  const {
    inputTokens,
    cachedInputTokens,
    cacheWriteInputTokens,
    outputTokens,
  } = counts;

  const uncachedTokens =
    inputTokens - cachedInputTokens - cacheWriteInputTokens;

  function priceInUsd(
    [input, read, write, output]: Prices,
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
    ...counts,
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

/**
 * Prices each model's measured tokens at that model's own rate. Tokens without
 * a recorded model use the scan model's rate.
 */
export function estimateScanCostByModel(
  model: string,
  usage: ScanTokenUsage | null,
  models: ModelTokenUsage | undefined,
  context?: ScanPricingContext | null,
): ScanCost | null {
  const fallback = () => estimateScanCost(model, usage, context);
  if (!usage || !models?.size) return fallback();
  let rest: ScanTokenUsage | null = usage;
  const groups: { model: string; cost: ScanCost | null }[] = [];
  for (const [name, tokens] of models) {
    if (name === model || tokens?.total_tokens === 0) continue;
    // Counters that disagree with the total cannot be split reliably.
    rest = tokens && subtractRecordedUsage(rest, tokens);
    if (!rest) return fallback();
    groups.push({ model: name, cost: estimateScanCost(name, tokens, context) });
  }
  if (!groups.length) return fallback();
  const own = models.get(model);
  if (own) {
    const extra = subtractRecordedUsage(rest, own);
    if (!extra) return fallback();
    // Missing writes on another model do not weaken a fully measured group.
    if (!extra.total_tokens) rest = own;
  }
  if (rest.total_tokens)
    groups.unshift({ model, cost: estimateScanCost(model, rest, context) });
  const priced = groups.flatMap(({ cost }) => cost ?? []);
  if (groups.length === 1 && priced.length) return priced[0]!;
  if (!priced.length && !fallback()) return null;
  const range = sumScanCostRanges(priced);
  return {
    model,
    ...costCounts(usage),
    estimatedUsd: range.min,
    estimatedUsdRange:
      priced.length === groups.length ? range : { ...range, max: null },
    byModel: groups.map(({ model, cost }) => ({
      model,
      estimatedUsd: cost?.estimatedUsd ?? null,
    })),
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

export function scanCostTokens(cost: Readonly<ScanCost>) {
  return {
    input_tokens: cost.inputTokens,
    cached_input_tokens: cost.cachedInputTokens,
    cache_write_input_tokens: cost.cacheWriteInputTokens,
    cache_write_input_tokens_reported:
      cost.cacheWriteInputTokensReported !== false,
    output_tokens: cost.outputTokens,
  };
}

export function formatScanCostTokens(cost: Readonly<ScanCost>): string {
  return formatTokenUsage(scanCostTokens(cost))!;
}

export function formatScanCost(cost: Readonly<ScanCost>): string {
  return formatScanCosts([cost]);
}

export function sumScanCostRanges(costs: readonly Readonly<ScanCost>[]) {
  let min = 0n;
  let max: bigint | null = 0n;
  for (const cost of costs) {
    const range = cost.estimatedUsdRange;
    min += usdUnits(range?.min ?? cost.estimatedUsd);
    max = max === null || range?.max == null ? null : max + usdUnits(range.max);
  }
  return {
    context: "unknown" as const,
    min: unitsToUsd(min),
    max: max === null ? null : unitsToUsd(max),
  };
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

export function addModelTokenUsage(
  models: ModelTokenUsage,
  model: string,
  usage: ScanTokenUsage | null,
): void {
  models.set(model, usage && addTokenUsage(models.get(model), usage));
}

/** Start from undefined. Null means the total passed the safe integer range. */
export function addTokenUsage(
  previous: ScanTokenUsage | null | undefined,
  next: ScanTokenUsage,
): ScanTokenUsage | null {
  if (previous === undefined) return next;
  if (previous === null) return null;
  return tokenUsage({
    input_tokens: previous.input_tokens + next.input_tokens,
    cached_input_tokens:
      previous.cached_input_tokens + next.cached_input_tokens,
    cache_write_input_tokens:
      previous.cache_write_input_tokens + next.cache_write_input_tokens,
    ...(previous.cache_write_input_tokens_reported === false ||
    next.cache_write_input_tokens_reported === false
      ? { cache_write_input_tokens_reported: false }
      : {}),
    output_tokens: previous.output_tokens + next.output_tokens,
    reasoning_output_tokens:
      previous.reasoning_output_tokens + next.reasoning_output_tokens,
  });
}
