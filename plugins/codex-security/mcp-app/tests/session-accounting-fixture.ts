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

const noCache = {
  cachedInputTokens: 0,
  cacheWriteInputTokens: 0,
  reasoningOutputTokens: 0,
};
const measured = { warnings: [], updated: start, rates: {} };
const resumedUsage = {
  ...measured,
  tokens: { ...noCache, inputTokens: 30, outputTokens: 5, totalTokens: 35 },
};
const allowanceUsage = {
  ...measured,
  tokens: { ...noCache, inputTokens: 20, outputTokens: 10, totalTokens: 30 },
};
const priorUsage = {
  ...measured,
  tokens: { ...noCache, inputTokens: 10, outputTokens: 1, totalTokens: 11 },
};
const windowUsage = { ...priorUsage, updated: oneSecondLater };
const cumulativeUsage = {
  ...measured,
  tokens: { ...noCache, inputTokens: 30, outputTokens: 3, totalTokens: 33 },
};
const receiptUsage = {
  ...measured,
  tokens: { ...noCache, inputTokens: 30, outputTokens: 0, totalTokens: 30 },
};
const closedTurnUsage = {
  ...measured,
  tokens: { ...noCache, inputTokens: 10, outputTokens: 2, totalTokens: 12 },
};
const laterTurnUsage = { ...closedTurnUsage, updated: oneSecondLater };

const cacheSnapshot = { outputTokens: 0, reasoningOutputTokens: 0 };
const unreported = { ...cacheSnapshot, cacheWriteInputTokensReported: false };
const baselineUsage = {
  ...measured,
  tokens: {
    ...unreported,
    inputTokens: 100,
    cachedInputTokens: 20,
    cacheWriteInputTokens: 30,
    totalTokens: 100,
  },
};
const refined = {
  inputTokens: 150,
  outputTokens: 20,
  reasoningOutputTokens: 0,
  totalTokens: 170,
};

export const sessionCases = [
  {
    name: "resumed owner reconciles crash and failed reconnect only with matching thread usage[30]",
    options: resumedOwner,
    records: [0, 1, 2, 3, 4, 5, 6, 7],
    expected: resumedUsage,
  },
  {
    name: "resumed owner reconciles crash and failed reconnect only with matching thread usage[31]",
    options: resumedOwner,
    records: [0, 1, 2, 3, 4, 5, 8, 7],
    expected: {
      ...resumedUsage,
      warnings: ["token_record_missing", "turn_in_progress"],
    },
  },
  {
    name: "resumed owner reconciles crash and failed reconnect only with matching thread usage[None]",
    options: resumedOwner,
    records: [0, 1, 2, 3, 4, 5, 9, 7],
    expected: {
      ...resumedUsage,
      warnings: ["token_record_missing", "turn_in_progress"],
    },
  },
  {
    name: "null usage is a valid allowance only record[fields0-True]",
    options: parent,
    records: [0, 10, 11],
    expected: { ...allowanceUsage, warnings: ["token_record_invalid"] },
  },
  {
    name: "null usage is a valid allowance only record[fields1-False]",
    options: parent,
    records: [0, 12, 11],
    expected: allowanceUsage,
  },
  {
    name: "null usage is a valid allowance only record[fields2-True]",
    options: parent,
    records: [0, 13, 11],
    expected: { ...allowanceUsage, warnings: ["token_record_invalid"] },
  },
  {
    name: "legacy compaction usage is unverifiable only inside scan window[before-False-False]",
    options: windowed,
    records: [0, 14, 15, 16, 17],
    expected: windowUsage,
  },
  {
    name: "legacy compaction usage is unverifiable only inside scan window[counted-False-True]",
    options: windowed,
    records: [0, 15, 16, 18, 17],
    expected: { ...windowUsage, warnings: ["compaction_usage_unavailable"] },
  },
  {
    name: "legacy compaction usage is unverifiable only inside scan window[after-False-False]",
    options: windowed,
    records: [0, 15, 16, 19, 17],
    expected: windowUsage,
  },
  {
    name: "legacy compaction usage is unverifiable only inside scan window[completion turn-False-True]",
    options: completedTurn,
    records: [0, 15, 16, 19, 17],
    expected: { ...windowUsage, warnings: ["compaction_usage_unavailable"] },
  },
  {
    name: "legacy compaction usage is unverifiable only inside scan window[counted-True-False]",
    options: windowed,
    records: [0, 15, 20, 18, 17],
    expected: windowUsage,
  },
  {
    name: "legacy compaction usage is unverifiable only inside scan window[completion turn-True-False]",
    options: completedTurn,
    records: [0, 15, 20, 19, 17],
    expected: windowUsage,
  },
  {
    name: "legacy compaction usage is unverifiable only inside scan window[non model-False-False]",
    options: windowed,
    records: [0, 15, 16, 21, 17],
    expected: windowUsage,
  },
  {
    name: "legacy compaction warning survives a later native turn",
    options: parent,
    records: [0, 22, 14, 23, 24, 25],
    expected: {
      ...cumulativeUsage,
      warnings: ["compaction_usage_unavailable"],
    },
  },
  {
    name: "native usage respects scan window and preserves cache details",
    options: { ...parent, completedAt: oneSecondLater },
    records: [0, 26, 27, 28, 29, 30, 31],
    expected: {
      ...measured,
      tokens: {
        inputTokens: 20,
        cachedInputTokens: 3,
        cacheWriteInputTokens: 4,
        outputTokens: 2,
        reasoningOutputTokens: 0,
        totalTokens: 22,
      },
    },
  },
  {
    name: "native worker usage excludes inherited totals and survives resume",
    options: {
      ...parent,
      threadId: "scan-worker",
      parentThreadId: "scan-parent",
    },
    records: [32, 33, 34, 35, 36, 33, 37, 25, 38, 39, 40, 25, 41, 42, 25],
    expected: {
      ...measured,
      tokens: { ...noCache, inputTokens: 60, outputTokens: 6, totalTokens: 66 },
    },
  },
  {
    name: "native usage only marks receipt gaps inside scan window[150-False]",
    options: parent,
    records: [0, 43, 44, 25, 45],
    expected: receiptUsage,
  },
  {
    name: "native usage only marks receipt gaps inside scan window[151-True]",
    options: parent,
    records: [0, 43, 46, 25, 45],
    expected: { ...receiptUsage, warnings: ["token_record_incomplete"] },
  },
  {
    name: "missing first native response is a gap",
    options: parent,
    records: [0, 47],
    expected: {
      ...measured,
      tokens: { ...noCache, inputTokens: 20, outputTokens: 2, totalTokens: 22 },
      warnings: ["token_record_incomplete", "turn_in_progress"],
    },
  },
  {
    name: "native usage continues cumulative baseline when recovering same turn",
    options: parent,
    records: [0, 48, 49, 22, 48, 50, 51, 25],
    expected: cumulativeUsage,
  },
  {
    name: "invalid native record preserves prior tokens[usage-value0]",
    options: parent,
    records: [0, 49, 52],
    expected: {
      ...priorUsage,
      warnings: ["token_record_invalid", "turn_in_progress"],
    },
  },
  {
    name: "invalid native record preserves prior tokens[timestamp-None]",
    options: parent,
    records: [0, 49, 53],
    expected: {
      ...priorUsage,
      warnings: ["token_record_invalid", "turn_in_progress"],
    },
  },
  {
    name: "incomplete last line preserves prior tokens",
    options: parent,
    records: [0, 49, 54],
    expected: {
      ...priorUsage,
      warnings: ["rollout_record_incomplete", "turn_in_progress"],
    },
  },
  {
    name: "cache baseline survives omitted fields[same-total]",
    options: parent,
    records: [0, 55, 56, 55],
    expected: baselineUsage,
  },
  {
    name: "cache baseline survives omitted fields[new-tokens]",
    options: parent,
    records: [0, 55, 57, 58],
    expected: {
      ...measured,
      tokens: {
        ...unreported,
        inputTokens: 300,
        cachedInputTokens: 40,
        cacheWriteInputTokens: 60,
        totalTokens: 300,
      },
    },
  },
  {
    name: "cache baseline survives omitted fields[alternating-omissions]",
    options: parent,
    records: [0, 55, 59, 60, 61],
    expected: {
      ...measured,
      tokens: {
        ...unreported,
        inputTokens: 350,
        cachedInputTokens: 35,
        cacheWriteInputTokens: 45,
        totalTokens: 350,
      },
    },
  },
  {
    name: "cache baseline survives omitted fields[epoch-reset]",
    options: parent,
    records: [0, 55, 62, 63],
    expected: {
      ...measured,
      tokens: {
        ...unreported,
        inputTokens: 200,
        cachedInputTokens: 30,
        cacheWriteInputTokens: 45,
        totalTokens: 200,
      },
    },
  },
  {
    name: "cache baseline survives omitted fields[explicit-decrease]",
    options: parent,
    records: [0, 55, 64, 65],
    expected: {
      ...measured,
      tokens: {
        ...cacheSnapshot,
        inputTokens: 300,
        cachedInputTokens: 27,
        cacheWriteInputTokens: 42,
        totalTokens: 300,
      },
    },
  },
  {
    name: "cache baseline survives omitted fields[initial-omission]",
    options: parent,
    records: [0, 56, 55],
    expected: baselineUsage,
  },
  {
    name: "legacy cache write name is an explicit snapshot",
    options: parent,
    records: [0, 66, 67, 68],
    expected: {
      ...measured,
      tokens: {
        ...cacheSnapshot,
        inputTokens: 300,
        cachedInputTokens: 0,
        cacheWriteInputTokens: 70,
        totalTokens: 300,
      },
    },
  },
  {
    name: "inconsistent partial cache snapshot cannot establish a baseline",
    options: parent,
    records: [0, 69, 70],
    expected: {
      ...measured,
      tokens: {
        ...cacheSnapshot,
        inputTokens: 100,
        cachedInputTokens: 80,
        cacheWriteInputTokens: 0,
        totalTokens: 100,
      },
      warnings: ["token_breakdown_unavailable"],
    },
  },
  {
    name: "inconsistent partial cache snapshot cannot establish a baseline on replay",
    options: parent,
    records: [0, 69, 70, 71],
    expected: {
      ...measured,
      tokens: {
        ...cacheSnapshot,
        inputTokens: 140,
        cachedInputTokens: 80,
        cacheWriteInputTokens: 60,
        totalTokens: 140,
      },
      warnings: ["token_breakdown_unavailable"],
    },
  },
  {
    name: "legacy cache refinement survives turn boundaries[False-False]",
    options: parent,
    records: [0, 72, 73, 74, 75, 76, 77, 78],
    expected: {
      ...measured,
      tokens: {
        ...refined,
        cachedInputTokens: 20,
        cacheWriteInputTokens: 30,
        cacheWriteInputTokensReported: false,
      },
    },
  },
  {
    name: "legacy cache refinement survives turn boundaries[False-True]",
    options: parent,
    records: [0, 72, 73, 79, 74, 75, 76, 77, 78],
    expected: {
      ...measured,
      tokens: {
        ...refined,
        cachedInputTokens: 7,
        cacheWriteInputTokens: 0,
        cacheWriteInputTokensReported: false,
      },
    },
  },
  {
    name: "legacy cache refinement survives turn boundaries[True-False]",
    options: parent,
    records: [0, 72, 73, 74, 75, 80, 76, 77, 78],
    expected: {
      ...measured,
      tokens: {
        ...refined,
        cachedInputTokens: 25,
        cacheWriteInputTokens: 30,
        cacheWriteInputTokensReported: false,
      },
    },
  },
  {
    name: "legacy cache refinement survives turn boundaries[True-True]",
    options: parent,
    records: [0, 72, 73, 79, 74, 75, 80, 76, 77, 78],
    expected: {
      ...measured,
      tokens: { ...refined, cachedInputTokens: 12, cacheWriteInputTokens: 0 },
    },
  },
  {
    name: "closed turn coverage survives later success[task complete-None-warnings0]",
    options: parent,
    records: [0, 81, 82, 83, 84, 85],
    expected: { ...closedTurnUsage, warnings: ["token_record_missing"] },
  },
  {
    name: "closed turn coverage survives later success[turn aborted-None-warnings1]",
    options: parent,
    records: [0, 81, 86, 83, 84, 85],
    expected: {
      ...closedTurnUsage,
      warnings: ["token_record_missing", "turn_interrupted"],
    },
  },
  {
    name: "closed turn coverage survives later success[turn aborted-first2-warnings2]",
    options: parent,
    records: [0, 81, 87, 86, 83, 84, 85],
    expected: { ...closedTurnUsage, warnings: ["turn_interrupted"] },
  },
  {
    name: "closed turn coverage survives later success[task complete-first3-warnings3]",
    options: parent,
    records: [0, 81, 88, 82, 83, 84, 85],
    expected: closedTurnUsage,
  },
  {
    name: "closed turn coverage retains before window receipt evidence[None]",
    options: laterTurn,
    records: [0, 81, 89, 90, 91, 92],
    expected: { ...laterTurnUsage, warnings: ["token_record_missing"] },
  },
  {
    name: "closed turn coverage retains before window receipt evidence[legacy]",
    options: laterTurn,
    records: [0, 81, 93, 89, 90, 91, 92],
    expected: laterTurnUsage,
  },
  {
    name: "closed turn coverage retains before window receipt evidence[native]",
    options: laterTurn,
    records: [0, 81, 94, 89, 90, 91, 92],
    expected: laterTurnUsage,
  },
  {
    name: "closed turn coverage accepts delayed receipt for same turn",
    options: parent,
    records: [0, 81, 82, 95],
    expected: closedTurnUsage,
  },
  {
    name: "closed turn coverage preserves interruption after same turn resumes",
    options: parent,
    records: [0, 96, 97, 96, 98, 99],
    expected: { ...closedTurnUsage, warnings: ["turn_interrupted"] },
  },
  {
    name: "closed turn coverage ignores inherited and outside window interruptions",
    options: { ...parent, threadId: "worker", parentThreadId: "scan-parent" },
    records: [100, 101, 102, 103, 104, 105, 106, 30],
    expected: closedTurnUsage,
  },
];
