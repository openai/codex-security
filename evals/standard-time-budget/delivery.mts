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
  if (!value.trim()) throw new Error("Expected a nonempty identifier");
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

function summarizeArm(scores: Score[], key: "baseline" | "candidate") {
  let delivered = 0;
  let confirmed = 0;
  let reviewMinutes = 0;
  let firstMs = 0;
  let withConfirmation = 0;
  let completionMs = 0;
  let completed = 0;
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
  return {
    overall: recall(scores, key),
    critical: recall(scores, key, "critical"),
    high: recall(scores, key, "high"),
    delivered,
    confirmed,
    precision: ratio(confirmed, delivered),
    withConfirmation,
    meanFirstConfirmedMs: ratio(firstMs, withConfirmation),
    completed,
    meanCompletionMs: ratio(completionMs, completed),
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

function recall(
  scores: Score[],
  key: "baseline" | "candidate",
  severity?: "critical" | "high",
) {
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

function averageRevisions(
  groups: Score[][],
  rate: (group: Score[], key: "baseline" | "candidate") => number | null,
) {
  let revisions = 0;
  let baseline = 0;
  let candidate = 0;
  for (const group of groups) {
    const left = rate(group, "baseline");
    const right = rate(group, "candidate");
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

function equalRevisionRecall(groups: Score[][]) {
  function average(severity?: "critical" | "high") {
    return averageRevisions(
      groups,
      (group, key) => recall(group, key, severity).recall,
    );
  }
  return {
    overall: average(),
    critical: average("critical"),
    high: average("high"),
  };
}

function equalRevisionPrecision(groups: Score[][]) {
  const average = averageRevisions(groups, (group, key) => {
    let confirmed = 0;
    let delivered = 0;
    for (const score of group) {
      confirmed += score[key].confirmed;
      delivered += score[key].delivered.size;
    }
    return ratio(confirmed, delivered);
  });
  return { ...average, excluded: groups.length - average.revisions };
}

function equalRevisionCost(groups: Score[][]) {
  const revisions = groups.map((group) => {
    const { repository, revision } = group[0].pair;
    function meanCost(arm: keyof Costs) {
      let total = 0;
      for (const { pair } of group) {
        for (const cost of pair[arm].costsUsd) {
          if (cost === null) return null;
          total += cost;
        }
      }
      return total / group.length;
    }
    return {
      repository,
      revision,
      pairs: group.length,
      costs: {
        baseline: meanCost("baseline"),
        candidate: meanCost("candidate"),
      },
    };
  });

  // Sum both sides of each omission so one unknown price only affects
  // comparisons that include it. This also avoids subtracting large outliers.
  const zero = { baseline: 0, candidate: 0 };
  const suffix: Costs[] = [];
  let total: Costs = zero;
  for (let i = revisions.length - 1; i >= 0; i--) {
    suffix[i] = total;
    total = addCosts(revisions[i].costs, total);
  }
  let prefix: Costs = zero;
  return {
    baselineMeanUsd:
      total.baseline === null ? null : total.baseline / revisions.length,
    candidateMeanUsd:
      total.candidate === null ? null : total.candidate / revisions.length,
    changeFraction: change(total),
    omissions: revisions.map(({ costs, ...revision }, i) => {
      const changeWithoutRevision = change(addCosts(prefix, suffix[i]));
      prefix = addCosts(prefix, costs);
      return { ...revision, changeWithoutRevision };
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
  const revisions = Array.from(
    Map.groupBy(scores, ({ pair }) =>
      JSON.stringify([pair.repository, pair.revision]),
    ).values(),
  );
  const summarize = (group: Score[]) => ({
    pairs: group.length,
    baseline: summarizeArm(group, "baseline"),
    candidate: summarizeArm(group, "candidate"),
  });
  return {
    deadlineMs,
    ...summarize(scores),
    equalRevisionCost: equalRevisionCost(revisions),
    equalRevisionRecall: equalRevisionRecall(revisions),
    equalRevisionPrecision: equalRevisionPrecision(revisions),
    equalRevisionReviewMinutes: averageRevisions(revisions, (group, key) => {
      const minutes = group.reduce(
        (sum, score) => sum + score[key].reviewMinutes,
        0,
      );
      return minutes / group.length;
    }),
    byRepository: Object.fromEntries(
      Array.from(
        Map.groupBy(scores, (score) => score.pair.repository),
        ([repo, group]) => [repo, summarize(group)] as const,
      ),
    ),
    losses: scores.flatMap(({ pair, baseline, candidate }) =>
      pair.known
        .filter(
          ({ issueId }) =>
            baseline.delivered.has(issueId) &&
            !candidate.delivered.has(issueId),
        )
        .map((issue) => ({
          repository: pair.repository,
          revision: pair.revision,
          pairId: pair.pairId,
          issueId: issue.issueId,
          severity: issue.severity,
        })),
    ),
  };
}
