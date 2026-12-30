import { isDeepStrictEqual } from "node:util";
import { compareCodePoints } from "../helpers/json";
import { isRecord } from "../record";
import { isSafeNonNegativeInteger } from "../token-usage";
import { receiptScope, scanStartKey } from "./scan-summary";
import { costWarning } from "./usage-schema";
export { encodeScanCost, parseScanCost } from "./usage-schema";
import { tokenFields, UsageError } from "./usage-values";

type Fields = Record<string, unknown>;

const time = (value: unknown) => scanStartKey(value) ?? "";

function count(value: unknown) {
  if (!isSafeNonNegativeInteger(value)) throw new UsageError();
  return value;
}

function strings(value: unknown): string[] {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string"))
    throw new UsageError();
  return value;
}
function union(a: string[], b: string[]) {
  return [...new Set([...a, ...b])].sort(compareCodePoints);
}
function hasCoverage(value: Fields) {
  return value.coverage === "complete" || value.coverage === "partial";
}

function mergeCoverage(previous: Fields, observed: Fields): Fields {
  if (isDeepStrictEqual(previous, observed)) return observed;
  const earlier = time(previous.observedAt),
    later = time(observed.observedAt);
  if (earlier && later && earlier > later)
    [previous, observed] = [observed, previous];
  const scope = ({ coverageScope }: Fields) =>
    coverageScope == null ? undefined : receiptScope(strings(coverageScope));
  const before = scope(previous),
    after = scope(observed);
  // Replaying the same session receipts without the index supplies no new
  // coverage evidence against an earlier complete SDK observation.
  if (
    previous.coverage === "complete" &&
    before &&
    after &&
    isDeepStrictEqual(before, after) &&
    isDeepStrictEqual(
      new Set(strings(observed.warnings ?? [])),
      new Set(["codex_state_unavailable", "session_rollout_usage_incomplete"]),
    ) &&
    count(observed.totalTokens) <= count(previous.totalTokens)
  )
    return previous;
  const selected = new Set(after);
  if (after?.some((id) => id.startsWith("worker-attempt:")))
    selected.add("worker-receipts");
  const gap = before && after && before.filter((id) => !selected.has(id));
  const unresolved = gap ? gap.length > 0 : previous.coverage === "partial";
  const merged = { ...observed };
  if (unresolved) {
    merged.coverage = "partial";
    merged.missingThreadCount = Math.max(
      count(previous.missingThreadCount ?? 0),
      count(observed.missingThreadCount ?? 0),
    );
    const warnings = union(strings(previous.warnings ?? []), [
      ...strings(observed.warnings ?? []),
      ...(gap ? ["usage_scope_incomplete"] : []),
    ]);
    if (warnings.length) merged.warnings = warnings;
    if (
      isRecord(previous.completion) &&
      previous.completion.finalized === false
    )
      merged.completion = previous.completion;
  }
  if (gap && after) merged.coverageScope = union(gap, after);
  else if (before && observed.coverage === "complete")
    merged.coverageScope = before;
  else if (unresolved) delete merged.coverageScope;
  return merged;
}

const total = (value: Fields) =>
  "totalTokens" in value ? count(value.totalTokens) : -1;

export function compareTokenQuality(a: Fields, b: Fields) {
  const quality =
    total(a) - total(b) ||
    Number(a.cacheWriteInputTokensReported !== false) -
      Number(b.cacheWriteInputTokensReported !== false);
  if (quality || a.cacheWriteInputTokensReported !== false) return quality;
  // Partial counts for the same usage are lower bounds. If another counter
  // changed, let the timestamps resolve the correction instead.
  const sameUsage = tokenFields.every(
    (key) => key === "cacheWriteInputTokens" || a[key] === b[key],
  );
  return sameUsage
    ? count(a.cacheWriteInputTokens) - count(b.cacheWriteInputTokens)
    : 0;
}

// Rank the subtotal independently of coverage. A fresh read of an older
// rollout event must not undo a previously observed cache correction.
function best(readings: Fields[]) {
  // A third reading with different counters can tie both partial counts.
  // Exclude the weaker reading before comparing timestamps.
  const tied = readings.filter((item) =>
    readings.every((other) => compareTokenQuality(other, item) <= 0),
  );
  const latest = tied
    .map((item) => time(item.tokensUpdatedAt))
    .sort()
    .pop();
  return tied
    .filter(
      (item) =>
        !time(item.tokensUpdatedAt) || time(item.tokensUpdatedAt) === latest,
    )
    .reduce((a, b) => (time(a.observedAt) > time(b.observedAt) ? a : b));
}

function priceMatches(cost: Fields, usage: Fields) {
  const inputs = count(cost.inputTokens),
    outputs = count(cost.outputTokens);
  if (
    inputs + outputs !== usage.totalTokens ||
    inputs !== usage.inputTokens ||
    outputs !== usage.outputTokens ||
    count(cost.cachedInputTokens) !== usage.cachedInputTokens
  )
    return false;
  const writes = count(cost.cacheWriteInputTokens);
  return usage.cacheWriteInputTokensReported === false
    ? writes >= count(usage.cacheWriteInputTokens)
    : writes === usage.cacheWriteInputTokens;
}

function selectCost(observations: Fields[], usage: Fields) {
  const estimates = observations.flatMap((item) => {
    if (!isRecord(item.cost)) return [];
    const at =
      "costObservedAt" in item
        ? item.costObservedAt
        : isRecord(item.usage)
          ? item.usage.observedAt
          : undefined;
    const matches = Number(priceMatches(item.cost, usage));
    const tokens = count(
      count(item.cost.inputTokens) + count(item.cost.outputTokens),
    );
    return [{ cost: item.cost, at, matches, tokens }];
  });
  if (!estimates.length) return;
  return estimates.reduceRight((latest, earlier) => {
    const match = earlier.matches - latest.matches;
    const quality =
      (usage.coverage === "complete" ? match : 0) ||
      earlier.tokens - latest.tokens ||
      match;
    if (quality) return quality > 0 ? earlier : latest;
    // Without a timestamp the most recent receipt wins.
    return time(latest.at) && time(earlier.at) > time(latest.at)
      ? earlier
      : latest;
  });
}

export function mergeScanUsageFields(
  stored: Fields,
  observed: { usage: Fields },
  receipt: Fields = {},
): {
  usage: Fields;
  cost?: Fields;
  costObservedAt?: unknown;
} {
  // Only a fresh receipt can date its price from its token reading. A
  // persisted subtotal may have been refreshed independently of its price.
  const observations: Fields[] = [
    { costObservedAt: null, ...stored },
    receipt,
    observed,
  ];
  const measurements = observations.map((item) => item.usage).filter(isRecord);
  const reading = (value: Fields) =>
    "tokensObservedAt" in value
      ? { ...value, observedAt: value.tokensObservedAt }
      : value;
  const selected = best(measurements.map(reading));
  const covered = measurements.filter(hasCoverage);
  const coverage = covered.length ? covered.reduce(mergeCoverage) : undefined;
  const usage: Fields = { ...selected };
  if (coverage && coverage !== selected) {
    if (usage.observedAt != null && usage.observedAt !== coverage.observedAt)
      usage.tokensObservedAt = usage.observedAt;
    for (const field of [
      "coverage",
      "coverageScope",
      "threadCount",
      "missingThreadCount",
      "warnings",
      "observedAt",
      "completion",
      "byRole",
    ]) {
      if (field in coverage) usage[field] = coverage[field];
      else delete usage[field];
    }
    if (tokenFields.some((key) => usage[key] !== coverage[key]))
      delete usage.byRole;
  }

  // A terminal turn outcome survives fresh readings, even if no tokens
  // could be measured when the outcome was reported.
  const outcomes = measurements.flatMap((value) =>
    strings(value.warnings ?? []).filter(
      (warning) =>
        warning === "scan_turn_interrupted" || warning === "scan_turn_failed",
    ),
  );
  if (outcomes.length) {
    usage.warnings = union(outcomes, strings(usage.warnings ?? []));
    if (coverage) usage.coverage = "partial";
  }

  const limits = new Map<string, Fields>();
  for (const value of measurements) {
    const snapshots = value.accountRateLimits ?? [];
    if (!Array.isArray(snapshots)) throw new UsageError();
    for (const limit of snapshots) {
      if (!isRecord(limit) || typeof limit.limitId !== "string")
        throw new UsageError();
      if (!limit.primary && !limit.secondary) continue;
      const other = limits.get(limit.limitId);
      if (!other || time(limit.observedAt) >= time(other.observedAt))
        limits.set(limit.limitId, limit);
    }
  }
  if (limits.size) usage.accountRateLimits = [...limits.values()];

  const estimate = selectCost(observations, usage);
  if (!estimate) return { usage };
  const { cost, at: pricedAt } = estimate;
  if (hasCoverage(usage) && "totalTokens" in usage) {
    const warnings = new Set(strings(usage.warnings ?? []));
    const stale = !estimate.matches;
    if (stale !== warnings.has(costWarning)) {
      warnings.delete(costWarning);
      usage.coverage =
        warnings.size || usage.missingThreadCount ? "partial" : "complete";
      if (stale) warnings.add(costWarning);
      if (warnings.size) usage.warnings = [...warnings].sort(compareCodePoints);
      else delete usage.warnings;
    }
  }
  return {
    usage,
    cost,
    ...(time(pricedAt) ? { costObservedAt: pricedAt } : {}),
  };
}
