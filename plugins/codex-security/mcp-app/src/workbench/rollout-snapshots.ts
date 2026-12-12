import { isRecord } from "../record";
import { isSafeNonNegativeInteger, normalizeTokenUsage } from "../token-usage";
import {
  addTokens,
  emptyTokens,
  tokenFields,
  uncachedInput,
  UsageRequiresPython,
  type RolloutUsage,
  type Tokens,
} from "./usage-values";

export function usageCounts(usage: unknown): Tokens | undefined {
  if (
    !isRecord(usage) ||
    !isSafeNonNegativeInteger(usage.total_tokens) ||
    usage.cached_input_tokens === null ||
    usage.cache_write_input_tokens === null ||
    (!("cache_write_input_tokens" in usage) &&
      usage.cache_write_tokens === null)
  )
    return;
  // Rollouts can report reasoning above output. Only legacy deltas clamp it.
  const { reasoning_output_tokens: reasoning = 0 } = usage;
  if (!isSafeNonNegativeInteger(reasoning)) return;
  const counts = normalizeTokenUsage({ ...usage, reasoning_output_tokens: 0 });
  if (!counts) return;
  if (!Number.isSafeInteger(counts.total_tokens))
    throw new UsageRequiresPython();
  return {
    inputTokens: counts.input_tokens,
    cachedInputTokens: counts.cached_input_tokens,
    cacheWriteInputTokens: counts.cache_write_input_tokens,
    outputTokens: counts.output_tokens,
    reasoningOutputTokens: reasoning,
    totalTokens: counts.total_tokens,
    ...(counts.cache_write_input_tokens_reported === false
      ? { cacheWriteInputTokensReported: false }
      : {}),
  };
}

const caches = ["cacheWriteInputTokens", "cachedInputTokens"] as const;
type Cache = (typeof caches)[number];

function snapshot(payload: Record<string, unknown>) {
  const usage = isRecord(payload.info)
    ? payload.info.total_token_usage
    : undefined;
  if (!isRecord(usage)) return;
  const counts = usageCounts(usage);
  if (!counts) return;
  const missing: Cache[] = [];
  if (!("cached_input_tokens" in usage)) missing.push("cachedInputTokens");
  if (!("cache_write_input_tokens" in usage || "cache_write_tokens" in usage))
    missing.push("cacheWriteInputTokens");
  return { counts, missing };
}

function baseline(previous: Tokens, counts: Tokens, missing: Cache[]) {
  if (
    counts.inputTokens < previous.inputTokens ||
    counts.outputTokens < previous.outputTokens
  )
    return counts;
  const next = { ...counts };
  for (const key of missing) next[key] = previous[key];
  if (uncachedInput(next) < 0) return;
  if (
    next.inputTokens === previous.inputTokens &&
    next.outputTokens === previous.outputTokens &&
    caches.some((key) => next[key] < previous[key])
  )
    return previous;
  return next;
}

// Cumulative counters can reset, omit cache fields, or classify tokens from
// earlier turns. Keep the replayed prefix separate from measured legacy turns.
export class LegacyCounters {
  private previous = emptyTokens();
  private writesReported = true;
  private prefixUnclassified = 0;
  private prefixMissing: Cache[] = [];
  private ambiguous = false;
  private current = emptyTokens();
  private completed = emptyTokens();
  private firstReplayCounter = true;

  constructor(private result: RolloutUsage) {}

  beginReplay() {
    this.firstReplayCounter = true;
  }

  inherit(payload: Record<string, unknown>) {
    const read = snapshot(payload);
    if (!read) return;
    if (this.firstReplayCounter) {
      this.previous = emptyTokens();
      this.firstReplayCounter = false;
    } else if (read.counts.totalTokens < this.previous.totalTokens) return;
    const retained = baseline(this.previous, read.counts, read.missing);
    if (!retained) {
      this.result.warnings.add("token_breakdown_unavailable");
      return;
    }
    this.previous = retained;
    this.prefixUnclassified = uncachedInput(retained);
    this.prefixMissing = read.missing;
  }

  finishTurn(receipts?: Tokens) {
    addTokens(this.result.tokens, receipts ?? this.current);
    if (!receipts) {
      addTokens(this.completed, this.current);
      if (this.ambiguous)
        this.result.warnings.add("token_breakdown_unavailable");
    }
    this.ambiguous = false;
    this.current = emptyTokens();
  }

  // Whether this event measured a turn, even for a zero or pre-scan delta.
  observe(
    payload: Record<string, unknown>,
    window: "before" | "during" | "after",
    hasReceipts: boolean,
  ) {
    const read = snapshot(payload);
    if (!read) {
      this.result.warnings.add("token_record_invalid");
      return false;
    }
    const { counts, missing } = read;
    const previous = this.previous;
    const reset = counts.totalTokens < previous.totalTokens;
    if (reset) this.prefixUnclassified = 0;
    const retained = baseline(previous, counts, missing);
    if (!retained) {
      if (window !== "after")
        this.result.warnings.add("token_breakdown_unavailable");
      return false;
    }
    const reported =
      !missing.includes("cacheWriteInputTokens") &&
      (retained !== previous || this.writesReported);
    const refines =
      retained.inputTokens >= previous.inputTokens &&
      retained.outputTokens >= previous.outputTokens &&
      caches.every((key) => retained[key] >= previous[key]) &&
      ((!this.writesReported && reported) ||
        caches.some((key) => retained[key] > previous[key]));
    this.writesReported = reported;
    this.previous = retained;
    if (window === "after") return false;
    if (window === "before") {
      this.prefixUnclassified = uncachedInput(retained);
      this.prefixMissing = missing;
      return true;
    }
    const delta = emptyTokens();
    for (const key of tokenFields)
      delta[key] =
        !reset && counts[key] >= previous[key]
          ? counts[key] - previous[key]
          : counts[key];
    if (
      counts.cacheWriteInputTokensReported === false ||
      previous.cacheWriteInputTokensReported === false
    )
      delta.cacheWriteInputTokensReported = false;
    delta.totalTokens = delta.inputTokens + delta.outputTokens;
    if (!delta.totalTokens && !refines) return true;

    let currentCapacity =
      delta.inputTokens + (refines ? uncachedInput(this.current) : 0);
    let completedCapacity =
      refines && !hasReceipts ? uncachedInput(this.completed) : 0;
    if (
      refines &&
      this.prefixUnclassified > 0 &&
      (this.prefixMissing.some((key) => delta[key] > 0) ||
        delta.cachedInputTokens + delta.cacheWriteInputTokens >
          currentCapacity + completedCapacity)
    )
      this.ambiguous = true;
    for (const key of caches) {
      const current = Math.min(delta[key], currentCapacity);
      const completed = Math.min(delta[key] - current, completedCapacity);
      if (completed && this.ambiguous)
        this.result.warnings.add("token_breakdown_unavailable");
      delta[key] = current;
      currentCapacity -= current;
      completedCapacity -= completed;
      this.completed[key] += completed;
      this.result.tokens[key] += completed;
    }
    delta.reasoningOutputTokens = Math.min(
      delta.reasoningOutputTokens,
      delta.outputTokens,
    );
    addTokens(this.current, delta);
    return true;
  }
}
