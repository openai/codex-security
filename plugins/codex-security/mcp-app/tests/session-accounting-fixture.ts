// Saved session accounting results. Keep totals independent of the counters
// and preserve the difference between an omitted cache flag and false.
const start = "2026-01-01T00:00:00+00:00";
const oneSecondLater = "2026-01-01T00:00:01+00:00";
const parent = {
  threadId: "scan-parent",
  startedAt: start,
  completedAt: start,
};
const resumedOwner = { ...parent, resumeOwner: true };
const laterTurn = {
  ...parent,
  startedAt: oneSecondLater,
  completedAt: oneSecondLater,
};
const windowed = { ...laterTurn, completedAt: "2026-01-01T00:00:02+00:00" };
const completedTurn = { ...windowed, completedTurnId: "turn-scan-parent" };

function usage(
  inputTokens: number,
  outputTokens: number,
  totalTokens: number,
  cachedInputTokens = 0,
  cacheWriteInputTokens = 0,
) {
  return {
    updated: start,
    warnings: [] as string[],
    rates: {},
    tokens: {
      inputTokens,
      outputTokens,
      totalTokens,
      cachedInputTokens,
      cacheWriteInputTokens,
      reasoningOutputTokens: 0,
    },
  };
}

type Expected = ReturnType<typeof usage>;
const warn = (expected: Expected, ...warnings: string[]) => ({
  ...expected,
  warnings,
});
const unreported = (expected: Expected) => ({
  ...expected,
  tokens: { ...expected.tokens, cacheWriteInputTokensReported: false },
});
const cacheOnly = (input: number, cached: number, write: number) =>
  usage(input, 0, input, cached, write);
const resumed = usage(30, 5, 35);
const pending = warn(resumed, "token_record_missing", "turn_in_progress");
const allowance = usage(20, 10, 30);
const invalid = warn(allowance, "token_record_invalid");
const prior = usage(10, 1, 11);
const windowUsage = { ...prior, updated: oneSecondLater };
const unavailable = warn(windowUsage, "compaction_usage_unavailable");
const cumulative = usage(30, 3, 33);
const receipt = usage(30, 0, 30);
const badRecord = warn(prior, "token_record_invalid", "turn_in_progress");
const baseline = unreported(cacheOnly(100, 20, 30));
const refined = (cached: number, write: number) =>
  usage(150, 20, 170, cached, write);
const closed = usage(10, 2, 12);
const interrupted = warn(closed, "turn_interrupted");
const later = { ...closed, updated: oneSecondLater };

type Options = typeof parent & {
  parentThreadId?: string;
  resumeOwner?: boolean;
  completedTurnId?: string;
};
type Variant = [
  label: string,
  records: number[],
  expected: Expected,
  options?: Options,
];
function scenario(
  name: string,
  records: number[],
  expected: Expected,
  options: Options = parent,
) {
  return { name, records, expected, options };
}
function variants(name: string, cases: Variant[], defaults: Options = parent) {
  return cases.map(([label, records, expected, options = defaults]) =>
    scenario(`${name}[${label}]`, records, expected, options),
  );
}
export const sessionCases = [
  ...variants(
    "resumed owner reconciles crash and failed reconnect only with matching thread usage",
    [
      ["30", [0, 1, 2, 3, 4, 5, 6, 7], resumed],
      ["31", [0, 1, 2, 3, 4, 5, 8, 7], pending],
      ["None", [0, 1, 2, 3, 4, 5, 9, 7], pending],
    ],
    resumedOwner,
  ),
  ...variants("null usage is a valid allowance only record", [
    ["fields0-True", [0, 10, 11], invalid],
    ["fields1-False", [0, 12, 11], allowance],
    ["fields2-True", [0, 13, 11], invalid],
  ]),
  ...variants(
    "legacy compaction usage is unverifiable only inside scan window",
    [
      ["before-False-False", [0, 14, 15, 16, 17], windowUsage],
      ["counted-False-True", [0, 15, 16, 18, 17], unavailable],
      ["after-False-False", [0, 15, 16, 19, 17], windowUsage],
      [
        "completion turn-False-True",
        [0, 15, 16, 19, 17],
        unavailable,
        completedTurn,
      ],
      ["counted-True-False", [0, 15, 20, 18, 17], windowUsage],
      [
        "completion turn-True-False",
        [0, 15, 20, 19, 17],
        windowUsage,
        completedTurn,
      ],
      ["non model-False-False", [0, 15, 16, 21, 17], windowUsage],
    ],
    windowed,
  ),
  scenario(
    "legacy compaction warning survives a later native turn",
    [0, 22, 14, 23, 24, 25],
    warn(cumulative, "compaction_usage_unavailable"),
  ),
  scenario(
    "native usage respects scan window and preserves cache details",
    [0, 26, 27, 28, 29, 30, 31],
    usage(20, 2, 22, 3, 4),
    { ...parent, completedAt: oneSecondLater },
  ),
  scenario(
    "native worker usage excludes inherited totals and survives resume",
    [32, 33, 34, 35, 36, 33, 37, 25, 38, 39, 40, 25, 41, 42, 25],
    usage(60, 6, 66),
    { ...parent, threadId: "scan-worker", parentThreadId: "scan-parent" },
  ),
  scenario(
    "resumed worker receipts need no paired counters to exclude inherited usage",
    [32, 33, 34, 35, 36, 33, 25, 38, 39, 25, 41, 42, 25],
    usage(60, 6, 66),
    { ...parent, threadId: "scan-worker", parentThreadId: "scan-parent" },
  ),
  ...variants("native usage only marks receipt gaps inside scan window", [
    ["150-False", [0, 43, 44, 25, 45], receipt],
    ["151-True", [0, 43, 46, 25, 45], warn(receipt, "token_record_incomplete")],
  ]),
  scenario(
    "missing first native response is a gap",
    [0, 47],
    warn(usage(20, 2, 22), "token_record_incomplete", "turn_in_progress"),
  ),
  scenario(
    "native usage continues cumulative baseline when recovering same turn",
    [0, 48, 49, 22, 48, 50, 51, 25],
    cumulative,
  ),
  ...variants("invalid native record preserves prior tokens", [
    ["usage-value0", [0, 49, 52], badRecord],
    ["timestamp-None", [0, 49, 53], badRecord],
  ]),
  scenario(
    "incomplete last line preserves prior tokens",
    [0, 49, 54],
    warn(prior, "rollout_record_incomplete", "turn_in_progress"),
  ),
  ...variants("cache baseline survives omitted fields", [
    ["same-total", [0, 55, 56, 55], baseline],
    ["new-tokens", [0, 55, 57, 58], unreported(cacheOnly(300, 40, 60))],
    [
      "alternating-omissions",
      [0, 55, 59, 60, 61],
      unreported(cacheOnly(350, 35, 45)),
    ],
    ["epoch-reset", [0, 55, 62, 63], unreported(cacheOnly(200, 30, 45))],
    ["explicit-decrease", [0, 55, 64, 65], cacheOnly(300, 27, 42)],
    ["initial-omission", [0, 56, 55], baseline],
  ]),
  scenario(
    "legacy cache write name is an explicit snapshot",
    [0, 66, 67, 68],
    cacheOnly(300, 0, 70),
  ),
  scenario(
    "inconsistent partial cache snapshot cannot establish a baseline",
    [0, 69, 70],
    warn(cacheOnly(100, 80, 0), "token_breakdown_unavailable"),
  ),
  scenario(
    "inconsistent partial cache snapshot cannot establish a baseline on replay",
    [0, 69, 70, 71],
    warn(cacheOnly(140, 80, 60), "token_breakdown_unavailable"),
  ),
  ...variants("legacy cache refinement survives turn boundaries", [
    [
      "False-False",
      [0, 72, 73, 74, 75, 76, 77, 78],
      unreported(refined(20, 30)),
    ],
    [
      "False-True",
      [0, 72, 73, 79, 74, 75, 76, 77, 78],
      unreported(refined(7, 0)),
    ],
    [
      "True-False",
      [0, 72, 73, 74, 75, 80, 76, 77, 78],
      unreported(refined(25, 30)),
    ],
    ["True-True", [0, 72, 73, 79, 74, 75, 80, 76, 77, 78], refined(12, 0)],
  ]),
  ...variants("closed turn coverage survives later success", [
    [
      "task complete-None-warnings0",
      [0, 81, 82, 83, 84, 85],
      warn(closed, "token_record_missing"),
    ],
    [
      "turn aborted-None-warnings1",
      [0, 81, 86, 83, 84, 85],
      warn(closed, "token_record_missing", "turn_interrupted"),
    ],
    ["turn aborted-first2-warnings2", [0, 81, 87, 86, 83, 84, 85], interrupted],
    ["task complete-first3-warnings3", [0, 81, 88, 82, 83, 84, 85], closed],
  ]),
  ...variants(
    "closed turn coverage retains before window receipt evidence",
    [
      ["None", [0, 81, 89, 90, 91, 92], warn(later, "token_record_missing")],
      ["legacy", [0, 81, 93, 89, 90, 91, 92], later],
      ["native", [0, 81, 94, 89, 90, 91, 92], later],
    ],
    laterTurn,
  ),
  scenario(
    "closed turn coverage accepts delayed receipt for same turn",
    [0, 81, 82, 95],
    closed,
  ),
  scenario(
    "closed turn coverage preserves interruption after same turn resumes",
    [0, 96, 97, 96, 98, 99],
    interrupted,
  ),
  scenario(
    "closed turn coverage ignores inherited and outside window interruptions",
    [100, 101, 102, 103, 104, 105, 106, 30],
    closed,
    { ...parent, threadId: "worker", parentThreadId: "scan-parent" },
  ),
];
