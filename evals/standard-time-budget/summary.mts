import type {
  CompletedRunRecord,
  RunRecord,
  RunReport,
  Variant,
} from "./experiment.mts";

export const variants = ["baseline", "time-aware"] as const;
export const usageFields = [
  "input_tokens",
  "cached_input_tokens",
  "output_tokens",
] as const;
type UsageField = (typeof usageFields)[number];

export function mapFields<K extends string, V>(
  fields: readonly K[],
  value: (field: K) => V,
) {
  return Object.fromEntries(fields.map((key) => [key, value(key)])) as Record<
    K,
    V
  >;
}

export function rate(numerator: number | null, denominator: number) {
  return numerator === null || denominator === 0
    ? null
    : numerator / denominator;
}

export function delta(base: number | null, cand: number | null) {
  return base === null || cand === null ? null : cand - base;
}

export function mean(values: (number | null)[]) {
  return rate(sumKnown(values), values.length);
}

function usageValue(record: Pick<RunRecord, "usage">, field: UsageField) {
  const usage = record.usage as Partial<Record<UsageField, number>> | undefined;
  const value = usage?.[field];
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function totalTokens(record: Pick<RunRecord, "usage">) {
  const input = usageValue(record, "input_tokens");
  const output = usageValue(record, "output_tokens");
  return input === null || output === null ? null : input + output;
}

export function sumKnown(values: (number | null)[]) {
  if (!values.length) return null;
  let total = 0;
  for (const value of values) {
    if (value === null) return null;
    total += value;
  }
  return total;
}

function summarizeUsage(records: Pick<RunRecord, "usage">[]) {
  return {
    ...mapFields(usageFields, (field) =>
      sumKnown(records.map((record) => usageValue(record, field))),
    ),
    total_tokens: sumKnown(records.map(totalTokens)),
    missingUsageRuns: records.filter((record) =>
      usageFields.some((field) => usageValue(record, field) === null),
    ).length,
  };
}

export function summarizeAttempts(
  records: Pick<RunRecord, "elapsedMs" | "usage">[],
  completed: number,
) {
  return {
    attempted: records.length,
    completed,
    failed: records.length - completed,
    successRate: rate(completed, records.length),
    meanElapsedMs: mean(records.map((record) => record.elapsedMs)),
    usage: summarizeUsage(records),
  };
}

function summarizeArm(records: RunRecord[]) {
  const completed = records.filter(
    (record): record is CompletedRunRecord => record.status === "completed",
  );
  const qualityCount = (getValue: (report: RunReport) => number) =>
    sumKnown(completed.map((record) => getValue(record.report)));
  return {
    ...summarizeAttempts(records, completed.length),
    meanRecall: mean(completed.map((record) => record.report.recall)),
    foundCount: qualityCount((report) => report.foundCount),
    expectedCount: qualityCount((report) => report.expectedCount),
    safeControlFindings: qualityCount((report) => report.safeControlFindings),
    unmatchedFindings: qualityCount(
      (report) => report.unmatchedFindings.length,
    ),
    evidenceErrors: qualityCount((report) => report.evidenceErrors.length),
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
  const meanDelta = (getValue: (record: CompletedRunRecord) => number | null) =>
    mean(
      completedPairs.map((pair) =>
        delta(getValue(pair.baseline), getValue(pair["time-aware"])),
      ),
    );
  return {
    arms: mapFields(variants, (variant) =>
      summarizeArm(records.filter((record) => record.variant === variant)),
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
        ...mapFields(usageFields, (field) =>
          meanDelta((record) => usageValue(record, field)),
        ),
        total_tokens: meanDelta(totalTokens),
      },
    },
  };
}
