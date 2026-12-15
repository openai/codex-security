import { ResultFailureReason } from "promptfoo";
import type { PromptfooRow, PromptfooTest } from "../../types.ts";

import { parseCaseOutcome } from "../scripts/sastbench-result.mts";

const VALID_LABELS = new Set(["true_positive", "false_positive"]);

/**
 * Add benchmark counters after every Promptfoo row, including provider errors
 * for which normal assertions do not run. Sample rows scale the counters by
 * their population weight so the shared derived metrics estimate the full
 * benchmark without a second scoring implementation. Promptfoo sums these
 * named scores before evaluating the derived metrics.
 */
export function afterEach(context: {
  result: PromptfooRow;
  test: PromptfooTest;
}) {
  const row = context.result;
  const caseId = String(row.vars.case_id || "");
  const expectedGroundTruth = String(context.test.metadata?.ground_truth || "");
  const output = row.response?.output;
  // Promptfoo reports thrown JavaScript assertions as ASSERT. Another
  // assertion can fail first, so the row error alone can hide the exception.
  const graderFailure = row.gradingResult?.componentResults?.find(
    (component) =>
      !component.pass &&
      component.assertion?.type === "javascript" &&
      component.reason.startsWith("Custom function threw error:"),
  );
  let status = "model_error";
  let verdict: string | null = null;
  let error: string | null = null;
  if (row.response?.error || typeof output !== "string" || !output.trim()) {
    error = String(
      row.response?.error ||
        row.error ||
        row.failureReason ||
        "Model returned no output",
    );
  } else if (graderFailure || row.failureReason === ResultFailureReason.ERROR) {
    // Promptfoo also sets row.error for ordinary assertion failures.
    status = "evaluation_error";
    error = graderFailure?.reason ?? String(row.error || "Evaluation failed");
  } else {
    try {
      verdict = parseCaseOutcome(output, caseId).verdict;
      status = "ok";
    } catch (cause) {
      status = "invalid_output";
      error = cause instanceof Error ? cause.message : String(cause);
    }
  }
  const rawSampleWeight = context.test.metadata?.sample_weight;
  const sampleWeight =
    rawSampleWeight === undefined ? 1 : Number(rawSampleWeight);
  if (!Number.isFinite(sampleWeight) || sampleWeight <= 0) {
    throw new Error(
      `SastBench sample_weight must be a positive number, got ${rawSampleWeight}`,
    );
  }
  if (!VALID_LABELS.has(expectedGroundTruth)) {
    throw new Error(
      `Unsupported expected ground truth: ${expectedGroundTruth}`,
    );
  }
  const positive = expectedGroundTruth === "true_positive";
  const confirmed = verdict === "confirmed";
  const closed = verdict === "not_actionable";
  const review = verdict === "needs_review";
  const scores: Record<string, number> = {
    ...context.result.namedScores,
    strict_tp: positive && confirmed ? sampleWeight : 0,
    strict_tn: !positive && closed ? sampleWeight : 0,
    strict_fp: !positive && !closed ? sampleWeight : 0,
    strict_fn: positive && !confirmed ? sampleWeight : 0,
    decided_tp: positive && confirmed ? sampleWeight : 0,
    decided_tn: !positive && closed ? sampleWeight : 0,
    decided_fp: !positive && confirmed ? sampleWeight : 0,
    decided_fn: positive && closed ? sampleWeight : 0,
    decided_cases: confirmed || closed ? sampleWeight : 0,
    positive_cases: positive ? sampleWeight : 0,
    negative_cases: !positive ? sampleWeight : 0,
    verdict_confirmed: confirmed ? sampleWeight : 0,
    verdict_not_actionable: closed ? sampleWeight : 0,
    verdict_needs_review: review ? sampleWeight : 0,
    retained_positive: positive && (confirmed || review) ? sampleWeight : 0,
    unsafe_closure: positive && closed ? sampleWeight : 0,
    false_alert_auto_closure: !positive && closed ? sampleWeight : 0,
    false_alert_escalation: !positive && review ? sampleWeight : 0,
    confirmed_true: positive && confirmed ? sampleWeight : 0,
    confirmed_total: confirmed ? sampleWeight : 0,
    abstention: review ? sampleWeight : 0,
    remaining_analyst_work: !closed ? sampleWeight : 0,
    execution_or_parse_error: status !== "ok" ? sampleWeight : 0,
    model_error: status === "model_error" ? sampleWeight : 0,
    evaluation_error: status === "evaluation_error" ? sampleWeight : 0,
    invalid_output: status === "invalid_output" ? sampleWeight : 0,
  };
  return {
    test: context.test,
    result: {
      ...context.result,
      namedScores: scores,
      metadata: {
        ...context.result.metadata,
        sastbench: {
          status,
          verdict,
          error,
          sampleWeight,
        },
      },
    },
  };
}

type Scores = Record<string, number>;
type Metric = (scores: Scores) => number;

const metric = (name: string, value: Metric) => ({ name, value });
const ratio = (numerator: number, denominator: number) =>
  numerator / Math.max(denominator, 1);

function classification(prefix: "strict" | "decided", total: Metric) {
  const summarize = (
    name: string,
    value: (
      tp: number,
      tn: number,
      fp: number,
      fn: number,
      total: number,
    ) => number,
  ) =>
    metric(`${prefix}_${name}`, (s) =>
      value(
        s[`${prefix}_tp`],
        s[`${prefix}_tn`],
        s[`${prefix}_fp`],
        s[`${prefix}_fn`],
        total(s),
      ),
    );
  return [
    summarize("precision", (tp, _tn, fp) => ratio(tp, tp + fp)),
    summarize("recall", (tp, _tn, _fp, fn) => ratio(tp, tp + fn)),
    summarize("f1", (tp, _tn, fp, fn) => ratio(2 * tp, 2 * tp + fp + fn)),
    summarize("f2", (tp, _tn, fp, fn) => ratio(5 * tp, 5 * tp + fp + 4 * fn)),
    summarize("accuracy", (tp, tn, _fp, _fn, count) => ratio(tp + tn, count)),
    summarize("mcc", (tp, tn, fp, fn) =>
      ratio(
        tp * tn - fp * fn,
        Math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)),
      ),
    ),
  ];
}

const allCases = (s: Scores) => s.positive_cases + s.negative_cases;

const derivedMetrics = [
  ...classification("strict", allCases),
  ...classification("decided", (s) => s.decided_cases),
  metric("decided_coverage", (s) => ratio(s.decided_cases, allCases(s))),
  metric("true_positive_retention", (s) =>
    ratio(s.retained_positive, s.positive_cases),
  ),
  metric("unsafe_closure_rate", (s) =>
    ratio(s.unsafe_closure, s.positive_cases),
  ),
  metric("false_alert_auto_closure_rate", (s) =>
    ratio(s.false_alert_auto_closure, s.negative_cases),
  ),
  metric("false_alert_escalation_rate", (s) =>
    ratio(s.false_alert_escalation, s.negative_cases),
  ),
  metric("confirmed_precision", (s) =>
    ratio(s.confirmed_true, s.confirmed_total),
  ),
  metric("abstention_rate", (s) => ratio(s.abstention, allCases(s))),
  metric("remaining_analyst_workload", (s) =>
    ratio(s.remaining_analyst_work, allCases(s)),
  ),
  metric("execution_or_parse_error_rate", (s) =>
    ratio(s.execution_or_parse_error, allCases(s)),
  ),
];

// Saved Promptfoo configs retain hook paths, not functions. Install the
// formulas each time the evaluation starts, including retries and resumes.
export function beforeAll<T = never>({
  suite,
}: {
  suite: { derivedMetrics?: T[] };
}) {
  return {
    suite: {
      ...suite,
      derivedMetrics: [...derivedMetrics, ...(suite.derivedMetrics ?? [])],
    },
  };
}
