import { isRecord } from "../record";
import { isSafeNonNegativeInteger, normalizeTokenUsage } from "../token-usage";
import {
  addTokens,
  emptyTokens,
  tokenFields,
  uncachedInput,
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
type ReceiptBaseline = { counts: Tokens; prefixMissing?: Cache[] };

function snapshot(payload: Record<string, unknown>) {
  const usage = isRecord(payload.info)
    ? payload.info.total_token_usage
    : undefined;
  if (!isRecord(usage)) return;
  const counts = usageCounts(usage);
  if (!counts) return;
  return { counts, missing: missingCaches(usage) };
}

function missingCaches(usage: Record<string, unknown>) {
  const missing: Cache[] = [];
  if (!("cached_input_tokens" in usage)) missing.push("cachedInputTokens");
  if (!("cache_write_input_tokens" in usage || "cache_write_tokens" in usage))
    missing.push("cacheWriteInputTokens");
  return missing;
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
  // Unreported cache fields in a prefix with unclassified input tokens.
  private prefixMissing?: Cache[];
  private ambiguous = false;
  private current = emptyTokens();
  // Only legacy turns leave input available for later cache classification.
  private completedUncached = 0;
  private firstReplayCounter = true;
  private pending?: ReceiptBaseline;
  private prefixes: Tokens[] | undefined = [];
  // A real snapshot supersedes the receipt-only baseline.
  private candidate?: ReceiptBaseline | null;
  private replayed?: Tokens;

  constructor(private result: RolloutUsage) {}

  beginReplay() {
    this.firstReplayCounter = true;
  }

  // Native thread totals can include compaction or exclude an inherited
  // prefix. Extend the legacy baseline by individual response increments.
  receipt(
    usage: Tokens,
    responses: Tokens | undefined,
    cumulative: Tokens | undefined,
    prefix?: Record<string, unknown>,
  ) {
    // A counter may precede or follow the responses it covers. Keep only
    // prefixes followed by a continuation without a reset in this turn.
    if (responses?.totalTokens) {
      if (
        cumulative &&
        cumulative.inputTokens >= responses.inputTokens + usage.inputTokens &&
        cumulative.outputTokens >= responses.outputTokens + usage.outputTokens
      )
        this.prefixes?.push({ ...responses });
      else if (this.prefixes) this.prefixes.length = 0;
    }
    if (this.candidate === null) return;
    this.extend(usage, prefix);
  }

  private extend(usage: Tokens, prefix?: Record<string, unknown>) {
    const candidate = this.candidate ?? {
      counts: { ...(this.pending?.counts ?? this.previous) },
      prefixMissing: this.pending?.prefixMissing ?? this.prefixMissing,
    };
    this.candidate = candidate;
    if (
      tokenFields.some(
        (key) => !Number.isSafeInteger(candidate.counts[key] + usage[key]),
      )
    ) {
      this.candidate = null;
      return;
    }
    addTokens(candidate.counts, usage);
    if (prefix && uncachedInput(usage) > 0) {
      const missing = new Set(candidate.prefixMissing);
      for (const key of missingCaches(prefix)) missing.add(key);
      candidate.prefixMissing = [...missing];
    }
  }

  compacted() {
    this.prefixes = undefined;
    this.pending = undefined;
    this.candidate = null;
  }

  replayReceipt(usage: Tokens) {
    this.replayed = usage;
  }

  finishTurn(receipts: Tokens | undefined, responses: Tokens) {
    // Suppress a matching same-turn replay without hiding fresh increments.
    const replay = this.replayed;
    if (
      replay &&
      this.previous.totalTokens === replay.totalTokens &&
      tokenFields.every((key) => replay[key] === this.current[key])
    )
      receipts ??= emptyTokens();
    this.replayed = undefined;
    // Advance only by the responses missing from the last real snapshot.
    if (
      this.prefixes?.some((p) =>
        tokenFields.every((key) => p[key] === this.current[key]),
      )
    ) {
      const tail = { ...responses };
      for (const key of tokenFields) tail[key] -= this.current[key];
      this.extend(tail);
    }
    this.prefixes = [];
    if (this.candidate) this.pending = this.candidate;
    this.candidate = undefined;
    addTokens(this.result.tokens, receipts ?? this.current);
    if (!receipts) {
      this.completedUncached += uncachedInput(this.current);
      if (this.ambiguous)
        this.result.warnings.add("token_breakdown_unavailable");
    }
    this.ambiguous = false;
    const delta = this.current;
    this.current = emptyTokens();
    if (!receipts && delta.totalTokens) return delta;
  }

  // Whether this event measured a turn, even for a zero or pre-scan delta.
  observe(
    payload: Record<string, unknown>,
    window: "replay" | "before" | "during" | "after",
    hasReceipts = false,
  ) {
    const read = snapshot(payload);
    if (!read) {
      if (window !== "replay") this.result.warnings.add("token_record_invalid");
      return false;
    }
    const { counts, missing } = read;
    if (window === "replay" && this.firstReplayCounter) {
      this.previous = emptyTokens();
      this.firstReplayCounter = false;
    }
    this.candidate = null;
    // A real counter in the same turn wins in either event order. A
    // subsequent reset may also put the counter below the inferred total.
    const pending = this.pending;
    this.pending = undefined;
    if (pending) {
      // Even an unchanged total can represent a new response after a reset.
      const last = isRecord(payload.info)
        ? usageCounts(payload.info.last_token_usage)
        : undefined;
      if (
        counts.inputTokens - pending.counts.inputTokens >=
          (last?.inputTokens ?? 0) &&
        counts.outputTokens - pending.counts.outputTokens >=
          (last?.outputTokens ?? 0) &&
        // Inferred cache fields must fit the actual counter after a reset.
        baseline(pending.counts, counts, missing)
      ) {
        this.previous = pending.counts;
        this.prefixMissing = pending.prefixMissing;
      } else if (
        counts.totalTokens > this.previous.totalTokens &&
        last?.inputTokens === counts.inputTokens &&
        last.outputTokens === counts.outputTokens
      ) {
        // The entire growing counter belongs to the latest response.
        // Subtracting the real pre-receipt counter would lose that usage.
        this.previous = emptyTokens();
        this.prefixMissing = undefined;
      }
    }
    const previous = this.previous;
    const reset = counts.totalTokens < previous.totalTokens;
    if (reset && window === "replay") return false;
    if (reset) this.prefixMissing = undefined;
    const retained = baseline(previous, counts, missing);
    if (!retained) {
      if (window !== "after")
        this.result.warnings.add("token_breakdown_unavailable");
      return false;
    }
    this.previous = retained;
    if (window === "replay" || window === "before")
      this.prefixMissing = uncachedInput(retained) > 0 ? missing : undefined;
    if (window === "replay") return false;

    const wasReported = this.writesReported;
    this.writesReported =
      !missing.includes("cacheWriteInputTokens") &&
      (retained !== previous || wasReported);
    if (window !== "during") return window === "before";

    const refines =
      retained.inputTokens >= previous.inputTokens &&
      retained.outputTokens >= previous.outputTokens &&
      caches.every((key) => retained[key] >= previous[key]) &&
      ((!wasReported && this.writesReported) ||
        caches.some((key) => retained[key] > previous[key]));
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
    const completedCapacity = () =>
      refines && !hasReceipts ? this.completedUncached : 0;
    if (
      refines &&
      this.prefixMissing &&
      (this.prefixMissing.some((key) => delta[key] > 0) ||
        delta.cachedInputTokens + delta.cacheWriteInputTokens >
          currentCapacity + completedCapacity())
    )
      this.ambiguous = true;
    for (const key of caches) {
      const current = Math.min(delta[key], currentCapacity);
      const completed = Math.min(delta[key] - current, completedCapacity());
      if (completed && this.ambiguous)
        this.result.warnings.add("token_breakdown_unavailable");
      delta[key] = current;
      currentCapacity -= current;
      this.completedUncached -= completed;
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
