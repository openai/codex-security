import { readUsage } from "./usage.mts";
import type { SummaryRecord, Variant } from "./experiment.mts";

type CompletedSummaryRecord = Extract<SummaryRecord, { status: "completed" }>;

const variants = ["baseline", "time-aware"] as const;
const usageFields = [
  "input_tokens",
  "cached_input_tokens",
  "output_tokens",
] as const;
type UsageField = (typeof usageFields)[number];

function mean(values: (number | null)[]) {
  const total = sumKnown(values);
  return total === null ? null : total / values.length;
}

function byUsageField(read: (field: UsageField) => number | null) {
  return {
    input_tokens: read("input_tokens"),
    cached_input_tokens: read("cached_input_tokens"),
    output_tokens: read("output_tokens"),
  };
}

function usageValue(record: SummaryRecord, field: UsageField, known = false) {
  const { partial, counters, subtotal } = readUsage(record.usage);
  if (partial && !known) return null;
  const value = (known ? subtotal : counters)?.[field];
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function totalTokens(record: SummaryRecord) {
  const input = usageValue(record, "input_tokens");
  const output = usageValue(record, "output_tokens");
  return input === null || output === null ? null : input + output;
}

function knownTokens(records: SummaryRecord[]) {
  let subtotal: number | null = null;
  for (const record of records) {
    // Cached input is already included in input_tokens.
    for (const field of ["input_tokens", "output_tokens"] as const) {
      const value = usageValue(record, field, true);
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

function reportQuality(records: SummaryRecord[]) {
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

function summarizeArm(records: SummaryRecord[]) {
  const completed = records.filter(
    (record): record is CompletedSummaryRecord => record.status === "completed",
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
  const tokens = sumKnown(records.map(totalTokens));
  return {
    delivery: {
      reportQuality: reportQuality(records),
      foundCount: delivered,
      expectedCount: expected,
      recall: expected ? delivered / expected : null,
      tokensPerFound: delivered && tokens !== null ? tokens / delivered : null,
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
      ...byUsageField((field) =>
        sumKnown(records.map((record) => usageValue(record, field))),
      ),
      total_tokens: tokens,
      missingUsageRuns: records.filter((record) =>
        usageFields.some((field) => usageValue(record, field) === null),
      ).length,
      known_tokens: knownTokens(records),
    },
  };
}

export function summarizeRuns(records: SummaryRecord[]) {
  const pairs = new Map<number, Partial<Record<Variant, SummaryRecord>>>();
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
    (pair): pair is Record<Variant, CompletedSummaryRecord> =>
      variants.every((variant) => pair[variant]?.status === "completed"),
  );
  const meanDelta = (
    getValue: (record: CompletedSummaryRecord) => number | null,
  ) => {
    const deltas = completedPairs.map((pair) => {
      const baseline = getValue(pair.baseline);
      const timeAware = getValue(pair["time-aware"]);
      return baseline === null || timeAware === null
        ? null
        : timeAware - baseline;
    });
    return mean(deltas);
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
        ...byUsageField((field) =>
          meanDelta((record) => usageValue(record, field)),
        ),
        total_tokens: meanDelta(totalTokens),
      },
    },
  };
}

export function summarizeExperiment(
  records: SummaryRecord[],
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
