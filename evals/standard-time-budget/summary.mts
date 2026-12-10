import type { CompletedRunRecord, RunRecord, Variant } from "./experiment.mts";

const variants = ["baseline", "time-aware"] as const;
const usageFields = [
  "input_tokens",
  "cached_input_tokens",
  "output_tokens",
] as const;
type UsageField = (typeof usageFields)[number];

function mean(values: number[]) {
  return values.length
    ? values.reduce((total, value) => total + value, 0) / values.length
    : null;
}

function usageValue(record: Pick<RunRecord, "usage">, field: UsageField) {
  const usage = record.usage as Partial<Record<UsageField, number>> | undefined;
  const value = usage?.[field];
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function totalTokens(record: RunRecord) {
  const input = usageValue(record, "input_tokens");
  const output = usageValue(record, "output_tokens");
  return input === null || output === null ? null : input + output;
}

function knownTokens(records: RunRecord[]) {
  let subtotal: number | null = null;
  for (const { usage } of records) {
    const measured =
      usage && typeof usage === "object" && "knownUsage" in usage
        ? usage.knownUsage
        : usage;
    // Cached input is already included in input_tokens.
    for (const field of ["input_tokens", "output_tokens"] as const) {
      const value = usageValue({ usage: measured }, field);
      if (value !== null) {
        subtotal = (subtotal ?? 0) + value;
      }
    }
  }
  return subtotal;
}

function sumKnown(values: (number | null)[]) {
  return values.length &&
    values.every((value): value is number => value !== null)
    ? values.reduce((total, value) => total + value, 0)
    : null;
}

function tokenMetrics(
  aggregate: (value: (record: RunRecord) => number | null) => number | null,
) {
  return {
    input_tokens: aggregate((record) => usageValue(record, "input_tokens")),
    cached_input_tokens: aggregate((record) =>
      usageValue(record, "cached_input_tokens"),
    ),
    output_tokens: aggregate((record) => usageValue(record, "output_tokens")),
    total_tokens: aggregate(totalTokens),
  };
}

function reportQuality(records: RunRecord[]) {
  const counts = {
    reports: 0,
    needsAdjudication: 0,
    safeControlFindings: 0,
    duplicateFindings: 0,
    unmatchedFindings: 0,
    evidenceErrors: 0,
  };
  for (const { report } of records) {
    if (!report) continue;
    counts.reports++;
    if (report.needsAdjudication) counts.needsAdjudication++;
    counts.safeControlFindings += report.safeControlFindings;
    counts.duplicateFindings += report.duplicateFindings;
    counts.unmatchedFindings += report.unmatchedFindings.length;
    counts.evidenceErrors += report.evidenceErrors.length;
  }
  return counts.reports ? counts : null;
}

function summarizeArm(records: RunRecord[]) {
  const completed = records.filter(
    (record): record is CompletedRunRecord => record.status === "completed",
  );
  const quality = reportQuality(completed);
  const delivered = records.reduce(
    (total, record) => total + (record.report?.foundCount ?? 0),
    0,
  );
  const expected = records.reduce(
    (total, record) =>
      total +
      (record.status === "completed"
        ? record.report.expectedCount
        : record.expectedCount),
    0,
  );
  const usage = tokenMetrics((value) => sumKnown(records.map(value)));
  return {
    delivery: {
      reportQuality: reportQuality(records),
      foundCount: delivered,
      expectedCount: expected,
      recall: expected ? delivered / expected : null,
      tokensPerFound:
        delivered && usage.total_tokens !== null
          ? usage.total_tokens / delivered
          : null,
    },
    attempted: records.length,
    completed: completed.length,
    failed: records.length - completed.length,
    pairsNeedingAdjudication: records.flatMap(({ pair, report }) =>
      report?.needsAdjudication ? [pair] : [],
    ),
    successRate: records.length ? completed.length / records.length : null,
    meanElapsedMs: mean(records.map((record) => record.elapsedMs)),
    meanRecall: mean(completed.map((record) => record.report.recall)),
    foundCount: sumKnown(completed.map(({ report }) => report.foundCount)),
    expectedCount: sumKnown(
      completed.map(({ report }) => report.expectedCount),
    ),
    safeControlFindings: quality?.safeControlFindings ?? null,
    unmatchedFindings: quality?.unmatchedFindings ?? null,
    evidenceErrors: quality?.evidenceErrors ?? null,
    usage: {
      ...usage,
      missingUsageRuns: records.filter((record) =>
        usageFields.some((field) => usageValue(record, field) === null),
      ).length,
      known_tokens: knownTokens(records),
    },
  };
}

export function summarizeRuns(records: RunRecord[]) {
  const pairs = new Map<number, Partial<Record<Variant, RunRecord>>>();
  for (const record of records) {
    const variant = record.variant;
    const pair = pairs.get(record.pair) ?? {};
    if (pair[variant]) {
      throw new Error(
        `Duplicate run for pair ${record.pair}/${record.variant}`,
      );
    }
    pair[variant] = record;
    pairs.set(record.pair, pair);
  }
  const completedPairs = [...pairs.values()].filter(
    (pair): pair is Record<Variant, CompletedRunRecord> =>
      variants.every((variant) => pair[variant]?.status === "completed"),
  );
  const meanDelta = (
    getValue: (record: CompletedRunRecord) => number | null,
  ) => {
    const deltas = completedPairs.map((pair) => {
      const baseline = getValue(pair.baseline);
      const timeAware = getValue(pair["time-aware"]);
      return baseline === null || timeAware === null
        ? null
        : timeAware - baseline;
    });
    return deltas.every((delta): delta is number => delta !== null)
      ? mean(deltas)
      : null;
  };
  return {
    arms: Object.fromEntries(
      variants.map((variant) => [
        variant,
        summarizeArm(records.filter((record) => record.variant === variant)),
      ]),
    ),
    paired: {
      totalPairs: pairs.size,
      completedPairs: completedPairs.length,
      excludedPairs: pairs.size - completedPairs.length,
      meanDelta: {
        recall: meanDelta((record) => record.report.recall),
        elapsedMs: meanDelta((record) => record.elapsedMs),
        foundCount: meanDelta((record) => record.report.foundCount),
        safeControlFindings: meanDelta(
          (record) => record.report.safeControlFindings,
        ),
        unmatchedFindings: meanDelta(
          (record) => record.report.unmatchedFindings.length,
        ),
        evidenceErrors: meanDelta(
          (record) => record.report.evidenceErrors.length,
        ),
        ...tokenMetrics(meanDelta),
      },
    },
  };
}

export function summarizeExperiment(
  records: RunRecord[],
  plannedPairs: number,
) {
  const summary = summarizeRuns(records);
  return {
    progress: {
      plannedPairs,
      missingResults: {
        baseline: plannedPairs - summary.arms.baseline.attempted,
        "time-aware": plannedPairs - summary.arms["time-aware"].attempted,
      },
    },
    ...summary,
  };
}
