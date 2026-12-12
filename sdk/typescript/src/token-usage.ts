/* Generated from plugin token-usage.ts. Run `pnpm generate:models`. */
import { isRecord } from "./record.ts";

export interface ScanTokenUsage {
  input_tokens: number;
  cached_input_tokens: number;
  cache_write_input_tokens: number;
  cache_write_input_tokens_reported?: boolean;
  output_tokens: number;
  reasoning_output_tokens: number;
  total_tokens: number;
}

/** @internal */
export function isSafeNonNegativeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

export type TokenCounters = Omit<ScanTokenUsage, "total_tokens">;

export function parseTokenCounters(
  value: unknown,
  cacheWritesMayBeDefaulted = false,
): TokenCounters | "overflow" | null {
  if (!isRecord(value)) return null;
  const input = value["input_tokens"];
  const cached = value["cached_input_tokens"] ?? 0;
  const canonicalCacheWrite = value["cache_write_input_tokens"];
  const legacyCacheWrite = value["cache_write_tokens"];
  const cacheWrite = canonicalCacheWrite ?? legacyCacheWrite ?? 0;
  const output = value["output_tokens"];
  const reasoning = value["reasoning_output_tokens"] ?? 0;
  if (
    !isSafeNonNegativeInteger(input) ||
    !isSafeNonNegativeInteger(cached) ||
    !isSafeNonNegativeInteger(cacheWrite) ||
    !isSafeNonNegativeInteger(output) ||
    !isSafeNonNegativeInteger(reasoning)
  ) {
    if (
      [input, cached, cacheWrite, output, reasoning].some(
        (n) => typeof n === "number" && n > Number.MAX_SAFE_INTEGER,
      )
    )
      return "overflow";
    return null;
  }
  if (cached + cacheWrite > input || reasoning > output) {
    if (
      !Number.isSafeInteger(cached + cacheWrite) ||
      !Number.isSafeInteger(input + output)
    )
      return "overflow";
    return null;
  }
  // Some legacy rollouts store zero as a placeholder alongside the write count.
  const hasLegacyCount =
    isSafeNonNegativeInteger(legacyCacheWrite) &&
    cached + legacyCacheWrite <= input;
  // The SDK defaults missing writes to zero. Legacy counters still count as evidence.
  const reported = value["cache_write_input_tokens_reported"];
  const missingWrites =
    !hasLegacyCount &&
    (canonicalCacheWrite == null ||
      (cacheWritesMayBeDefaulted && reported == null && cacheWrite === 0));
  return {
    input_tokens: input,
    cached_input_tokens: cached,
    cache_write_input_tokens:
      canonicalCacheWrite === 0 && hasLegacyCount
        ? legacyCacheWrite
        : cacheWrite,
    ...(input !== cached && (reported === false || missingWrites)
      ? { cache_write_input_tokens_reported: false as const }
      : {}),
    output_tokens: output,
    reasoning_output_tokens: reasoning,
  };
}

export function parseTokenUsage(
  value: unknown,
): ScanTokenUsage | "overflow" | null {
  return checkedTotal(parseTokenCounters(value));
}

export function checkedTotal(counters: ReturnType<typeof parseTokenCounters>) {
  if (counters === null || counters === "overflow") return counters;
  const total = counters.input_tokens + counters.output_tokens;
  if (!Number.isSafeInteger(total)) return "overflow";
  return { ...counters, total_tokens: total };
}
