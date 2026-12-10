interface Arm {
  costsUsd: (number | null)[];
  completedMs: number | null;
  reviews: {
    issueId: string;
    confirmed: boolean;
    visibleMs: number;
    reviewMinutes: number;
  }[];
}

export interface DeliveryPair {
  repository: string;
  revision: string;
  pairId: string;
  known: {
    issueId: string;
    severity: "critical" | "high" | "medium" | "low" | "informational";
  }[];
  baseline: Arm;
  candidate: Arm;
}

function measurement(value: number) {
  if (!Number.isFinite(value) || value < 0) {
    throw new Error("Expected a finite, nonnegative measurement");
  }
  return value;
}

function identifier(value: string) {
  if (!value || value !== value.trim())
    throw new Error("Expected a nonempty, trimmed identifier");
  return value;
}

function ratio(total: number, count: number) {
  return count ? total / count : null;
}

function evaluate(
  arm: Arm,
  deadlineMs: number,
  verdicts: Map<string, boolean>,
) {
  const delivered = new Set<string>();
  let firstMs: number | null = null;
  let reviewMinutes = 0;
  for (const review of arm.reviews) {
    const { issueId, confirmed, visibleMs } = review;
    identifier(issueId);
    if (
      typeof confirmed !== "boolean" ||
      (verdicts.has(issueId) && verdicts.get(issueId) !== confirmed)
    ) {
      throw new Error("Missing or conflicting adjudication");
    }
    verdicts.set(issueId, confirmed);
    reviewMinutes += measurement(review.reviewMinutes);
    if (measurement(visibleMs) > deadlineMs) continue;
    delivered.add(issueId);
    if (confirmed && (firstMs === null || visibleMs < firstMs)) {
      firstMs = visibleMs;
    }
  }
  return {
    delivered,
    firstMs,
    reviewMinutes,
    confirmed: [...delivered].filter((id) => verdicts.get(id)).length,
  };
}

function scorePair(pair: DeliveryPair, deadlineMs: number) {
  const verdicts = new Map<string, boolean>();
  for (const { issueId, severity } of pair.known) {
    if (verdicts.has(identifier(issueId)))
      throw new Error("Duplicate known issue");
    if (
      !["critical", "high", "medium", "low", "informational"].includes(severity)
    )
      throw new Error("Unknown severity");
    verdicts.set(issueId, true);
  }
  const baseline = evaluate(pair.baseline, deadlineMs, verdicts);
  const candidate = evaluate(pair.candidate, deadlineMs, verdicts);
  return { pair, baseline, candidate };
}

type Score = ReturnType<typeof scorePair>;

function summarizeArm(
  scores: Score[],
  key: "baseline" | "candidate",
  deadlineMs: number,
) {
  let delivered = 0;
  let confirmed = 0;
  let reviewMinutes = 0;
  let firstMs = 0;
  let withConfirmation = 0;
  let completionMs = 0;
  let completed = 0;
  let firstWaitMs = 0;
  let completionWaitMs = 0;
  let knownCostUsd = 0;
  let attempts = 0;
  let missingCosts = 0;
  for (const score of scores) {
    const result = score[key];
    delivered += result.delivered.size;
    confirmed += result.confirmed;
    reviewMinutes += result.reviewMinutes;
    if (result.firstMs !== null) {
      firstMs += result.firstMs;
      withConfirmation++;
    }
    const arm = score.pair[key];
    firstWaitMs += result.firstMs ?? deadlineMs;
    completionWaitMs += Math.min(arm.completedMs ?? deadlineMs, deadlineMs);
    if (arm.completedMs !== null) {
      completionMs += measurement(arm.completedMs);
      completed++;
    }
    if (!arm.costsUsd.length) throw new Error("Missing attempt costs");
    for (const cost of arm.costsUsd) {
      attempts++;
      if (cost === null) missingCosts++;
      else knownCostUsd += measurement(cost);
    }
  }
  function recall(severity?: "critical" | "high") {
    let expected = 0;
    let found = 0;
    for (const score of scores) {
      for (const issue of score.pair.known) {
        if (severity && issue.severity !== severity) continue;
        expected++;
        if (score[key].delivered.has(issue.issueId)) found++;
      }
    }
    return { found, expected, recall: ratio(found, expected) };
  }
  return {
    overall: recall(),
    critical: recall("critical"),
    high: recall("high"),
    delivered,
    confirmed,
    precision: ratio(confirmed, delivered),
    withConfirmation,
    meanFirstConfirmedMs: ratio(firstMs, withConfirmation),
    completed,
    meanCompletionMs: ratio(completionMs, completed),
    meanWaitForFirstConfirmedMs: firstWaitMs / scores.length,
    meanWaitForCompletionMs: completionWaitMs / scores.length,
    reviewMinutes,
    attempts,
    knownCostUsd,
    missingCosts,
    costPerConfirmedUsd: missingCosts ? null : ratio(knownCostUsd, confirmed),
  };
}

type Costs = { baseline: number | null; candidate: number | null };

function addCosts(a: Costs, b: Costs): Costs {
  function add(x: number | null, y: number | null) {
    return x === null || y === null ? null : x + y;
  }
  return {
    baseline: add(a.baseline, b.baseline),
    candidate: add(a.candidate, b.candidate),
  };
}

function change({ baseline, candidate }: Costs) {
  return baseline && candidate !== null
    ? (candidate - baseline) / baseline
    : null;
}

function equalRevisionCost(
  revisions: {
    repository: string;
    revision: string;
    pairs: number;
    costs: Costs;
    confirmed: Record<keyof Costs, number>;
  }[],
) {
  // Sum both sides of each omission so one unknown price only affects
  // comparisons that include it. This also avoids subtracting large outliers.
  const zero = { baseline: 0, candidate: 0 };
  const suffix: Costs[] = [];
  let total: Costs = zero;
  for (let i = revisions.length - 1; i >= 0; i--) {
    suffix[i] = total;
    total = addCosts(revisions[i].costs, total);
  }
  function perConfirmed(arm: keyof Costs) {
    const spend = total[arm];
    if (spend === null) return null;
    // Match the sum of revision means used for spend, including empty scans.
    const confirmed = revisions.reduce(
      (sum, revision) => sum + revision.confirmed[arm] / revision.pairs,
      0,
    );
    return ratio(spend, confirmed);
  }

  let prefix: Costs = zero;
  return {
    baselineMeanUsd:
      total.baseline === null ? null : total.baseline / revisions.length,
    candidateMeanUsd:
      total.candidate === null ? null : total.candidate / revisions.length,
    baselinePerConfirmedUsd: perConfirmed("baseline"),
    candidatePerConfirmedUsd: perConfirmed("candidate"),
    changeFraction: change(total),
    omissions: revisions.map(({ costs, repository, revision, pairs }, i) => {
      const changeWithoutRevision = change(addCosts(prefix, suffix[i]));
      prefix = addCosts(prefix, costs);
      return { repository, revision, pairs, changeWithoutRevision };
    }),
  };
}

/** Score paired, adjudicated results independently of the automatic grader. */
export function summarizeDelivery(pairs: DeliveryPair[], deadlineMs: number) {
  measurement(deadlineMs);
  if (!pairs.length) throw new Error("Expected at least one pair");
  const seen = new Set<string>();
  const scores = pairs.map((pair) => {
    const { repository, revision, pairId } = pair;
    const key = JSON.stringify([repository, revision, pairId].map(identifier));
    if (seen.has(key)) throw new Error("Duplicate delivery pair");
    seen.add(key);
    return scorePair(pair, deadlineMs);
  });
  const criticalMisses = [];
  const losses = [];
  for (const { pair, baseline, candidate } of scores) {
    const { repository, revision, pairId } = pair;
    for (const { issueId, severity } of pair.known) {
      const baselineMissed = !baseline.delivered.has(issueId);
      const candidateMissed = !candidate.delivered.has(issueId);
      if (!baselineMissed && !candidateMissed) continue;
      const id = { repository, revision, pairId, issueId };
      if (severity === "critical")
        criticalMisses.push({ ...id, baselineMissed, candidateMissed });
      if (!baselineMissed && candidateMissed) losses.push({ ...id, severity });
    }
  }
  const summarize = (group: Score[]) => ({
    pairs: group.length,
    baseline: summarizeArm(group, "baseline", deadlineMs),
    candidate: summarizeArm(group, "candidate", deadlineMs),
  });
  const groups = Array.from(
    Map.groupBy(scores, ({ pair }) =>
      JSON.stringify([pair.repository, pair.revision]),
    ).values(),
    (group) => {
      const { repository, revision } = group[0].pair;
      return { repository, revision, ...summarize(group) };
    },
  );
  const revisions = groups.map(
    ({ repository, revision, pairs, baseline, candidate }) => ({
      repository,
      revision,
      pairs,
      confirmed: {
        baseline: baseline.confirmed,
        candidate: candidate.confirmed,
      },
      costs: {
        baseline: baseline.missingCosts ? null : baseline.knownCostUsd / pairs,
        candidate: candidate.missingCosts
          ? null
          : candidate.knownCostUsd / pairs,
      },
    }),
  );
  function averageRevisions(
    rate: (
      arm: ReturnType<typeof summarizeArm>,
      pairs: number,
    ) => number | null,
  ) {
    let revisions = 0;
    let baseline = 0;
    let candidate = 0;
    for (const group of groups) {
      const left = rate(group.baseline, group.pairs);
      const right = rate(group.candidate, group.pairs);
      if (left === null || right === null) continue;
      revisions++;
      baseline += left;
      candidate += right;
    }
    return {
      revisions,
      baseline: ratio(baseline, revisions),
      candidate: ratio(candidate, revisions),
    };
  }
  function meanWait(key: "baseline" | "candidate") {
    let first = 0;
    let completion = 0;
    for (const group of groups) {
      first += group[key].meanWaitForFirstConfirmedMs;
      completion += group[key].meanWaitForCompletionMs;
    }
    return {
      meanWaitForFirstConfirmedMs: first / groups.length,
      meanWaitForCompletionMs: completion / groups.length,
    };
  }
  const precision = averageRevisions((arm) => arm.precision);
  const summary = {
    deadlineMs,
    ...summarize(scores),
    equalRevisionCost: equalRevisionCost(revisions),
    equalRevisionRecall: {
      overall: averageRevisions((arm) => arm.overall.recall),
      critical: averageRevisions((arm) => arm.critical.recall),
      high: averageRevisions((arm) => arm.high.recall),
    },
    equalRevisionPrecision: {
      ...precision,
      excluded: groups.length - precision.revisions,
    },
    equalRevisionWait: {
      revisions: groups.length,
      baseline: meanWait("baseline"),
      candidate: meanWait("candidate"),
    },
    equalRevisionReviewMinutes: averageRevisions(
      (arm, pairs) => arm.reviewMinutes / pairs,
    ),
    byRepository: Object.fromEntries(
      Array.from(
        Map.groupBy(scores, (score) => score.pair.repository),
        ([repo, group]) => [repo, summarize(group)] as const,
      ),
    ),
    criticalMisses,
    losses,
  };
  const baselineDetections = summary.baseline.critical.found;
  const repositories = Object.values(summary.byRepository).filter(
    ({ baseline }) => baseline.critical.found > 0,
  ).length;
  const criticalLosses = summary.losses.filter(
    ({ severity }) => severity === "critical",
  ).length;
  return {
    ...summary,
    criticalRetention: {
      baselineDetections,
      losses: criticalLosses,
      repositories,
      // Solve (1 - p)^n = 0.05 only for independent, non-repeated detections.
      zeroLossUpper95IfIndependent:
        criticalLosses === 0 &&
        baselineDetections > 0 &&
        repositories === baselineDetections
          ? -Math.expm1(Math.log(0.05) / baselineDetections)
          : null,
    },
  };
}

type PlannedArm = Pick<DeliveryPair, "pairId" | "repository" | "revision"> & {
  arm: string;
};

/** Check one frozen trial phase against its adjudicated results before scoring. */
export function summarizePlannedDelivery(
  phase: readonly PlannedArm[],
  pairs: DeliveryPair[],
  deadlineMs: number,
  frozenCases?: readonly CaseList[],
) {
  if (frozenCases !== undefined) verifyCaseLists(pairs, frozenCases);
  const remaining = new Map<
    string,
    { repository: string; revision: string; arms: Set<string> }
  >();
  for (const { pairId, repository, revision } of pairs) {
    if (remaining.has(pairId)) throw new Error("Duplicate result pair ID");
    remaining.set(pairId, {
      repository,
      revision,
      arms: new Set(["baseline", "candidate"]),
    });
  }
  for (const { pairId, repository, revision, arm } of phase) {
    const pair = remaining.get(pairId);
    if (!pair) throw new Error(`Missing result for planned pair: ${pairId}`);
    if (pair.repository !== repository || pair.revision !== revision) {
      throw new Error(`Wrong repository or revision for pair: ${pairId}`);
    }
    if (!pair.arms.delete(arm)) {
      throw new Error(`Unexpected arm for pair: ${pairId}`);
    }
  }
  for (const [pairId, { arms }] of remaining) {
    if (arms.size) throw new Error(`Incomplete plan for pair: ${pairId}`);
  }
  return summarizeDelivery(pairs, deadlineMs);
}

type CaseList = Pick<
  DeliveryPair,
  "repository" | "revision" | "pairId" | "known"
>;

function verifyCaseLists(pairs: DeliveryPair[], frozen: readonly CaseList[]) {
  const plans = new Map(frozen.map((entry) => [entry.pairId, entry]));
  if (plans.size !== frozen.length) throw new Error("Duplicate case list");
  for (const { pairId, repository, revision, known } of pairs) {
    const plan = plans.get(pairId);
    if (!plan || plan.repository !== repository || plan.revision !== revision) {
      throw new Error(`Missing or mismatched case list for pair: ${pairId}`);
    }
    const expected = new Map(
      plan.known.map(({ issueId, severity }) => [issueId, severity]),
    );
    if (
      expected.size !== plan.known.length ||
      expected.size !== known.length ||
      known.some(({ issueId, severity }) => expected.get(issueId) !== severity)
    ) {
      throw new Error(`Changed case list for pair: ${pairId}`);
    }
    plans.delete(pairId);
  }
  if (plans.size) throw new Error("Unexpected case list");
}
