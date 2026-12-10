import { createHash } from "node:crypto";

type Candidate = {
  id: string;
  lowRisk: boolean;
  deferred: boolean;
  boundaryChanged: boolean;
  similarToMiss: boolean;
};

type Trial = {
  seed: string;
  budget: number;
  costPerReview: number;
  audits: number;
  candidates: readonly Candidate[];
  dispatchOrder?: "selection" | "randomized";
};

function recordUnit(keys: Set<string>, id: string) {
  const key = id.trim();
  if (!key || keys.has(key)) {
    throw new Error("Duplicate follow-up unit or empty unit ID");
  }
  keys.add(key);
}

// One matched revision and one fixed-price review unit per plan.
export function planFollowUps({
  seed,
  budget,
  costPerReview,
  audits,
  candidates,
  dispatchOrder = "selection",
}: Trial) {
  if (dispatchOrder !== "selection" && dispatchOrder !== "randomized") {
    throw new Error("Choose selection or randomized dispatch order");
  }
  if (!seed.trim()) throw new Error("Provide a trial seed");
  if (!Number.isSafeInteger(budget) || budget < 0) {
    throw new Error("Use a nonnegative integer budget");
  }
  if (!Number.isSafeInteger(costPerReview) || costPerReview <= 0) {
    throw new Error("Use a positive integer cost per review");
  }
  const slots = Math.min(candidates.length, Math.floor(budget / costPerReview));
  if (!Number.isSafeInteger(audits) || audits < 0 || audits > slots) {
    throw new Error(
      "Audit count must fit the review budget and candidate pool",
    );
  }

  // Separate draws keep the control independent of targeting and tie breaks.
  function draw(purpose: string, id: string) {
    return createHash("sha256")
      .update(JSON.stringify([seed, purpose, id]))
      .digest("hex");
  }

  const ids = new Set<string>();
  const pool = candidates.map((candidate) => {
    const { id, lowRisk, deferred, boundaryChanged, similarToMiss } = candidate;
    recordUnit(ids, id);
    const signals = [deferred, boundaryChanged, similarToMiss];
    if ([lowRisk, ...signals].some((flag) => typeof flag !== "boolean")) {
      throw new Error("Include all first-pass labels");
    }
    return {
      id,
      lowRisk,
      score: signals.filter(Boolean).length,
      audit: draw("audit", id),
      random: draw("random", id),
      targeted: draw("targeted", id),
    };
  });

  const lowRisk = pool.filter((item) => item.lowRisk);
  if (lowRisk.length < audits) {
    throw new Error("Too few low-risk candidates for the requested audits");
  }
  const auditIds = new Set(
    lowRisk
      .sort((a, b) => a.audit.localeCompare(b.audit))
      .slice(0, audits)
      .map((item) => item.id),
  );
  const remaining = pool.filter((item) => !auditIds.has(item.id));

  function select(arm: "random" | "targeted") {
    const selected = [...remaining]
      .sort((a, b) => {
        if (arm === "targeted" && a.score !== b.score) return b.score - a.score;
        return a[arm].localeCompare(b[arm]);
      })
      .slice(0, slots - audits);
    const ids = [...auditIds, ...selected.map((item) => item.id)];
    if (dispatchOrder === "selection") return ids;

    // Use the same independent rank for shared units, including audits.
    return ids
      .map((id) => ({ id, rank: draw("dispatch", id) }))
      .sort((a, b) => a.rank.localeCompare(b.rank))
      .map((item) => item.id);
  }

  const allocated = slots * costPerReview;
  return {
    dispatchOrder,
    targeted: select("targeted"),
    random: select("random"),
    audits: [...auditIds],
    first: draw("first", "") < "8" ? "random" : "targeted",
    allocated,
    unspent: budget - allocated,
  };
}

type Attempt = {
  arm: "targeted" | "random";
  id: string;
  attemptId: string;
  cost: number | null;
};

/** Compare one frozen plan with the independent charges for all its attempts. */
export function compareFollowUpSpend(
  plan: ReturnType<typeof planFollowUps>,
  attempts: readonly Attempt[],
) {
  const seen = new Set<string>();
  for (const { arm, attemptId } of attempts) {
    if (arm !== "targeted" && arm !== "random") {
      throw new Error("Unknown follow-up arm");
    }
    if (!attemptId || attemptId !== attemptId.trim() || seen.has(attemptId)) {
      throw new Error("Supply a unique ID for every attempt across both arms");
    }
    seen.add(attemptId);
  }

  function summarize(arm: Attempt["arm"]) {
    const keys = new Set<string>();
    for (const id of plan[arm]) recordUnit(keys, id);
    const planned = new Set(plan[arm]);
    const attempted = new Set<string>();
    let count = 0;
    let knownCost = 0;
    let missingCosts = 0;
    for (const attempt of attempts) {
      if (attempt.arm !== arm) continue;
      const { id, cost } = attempt;
      if (!planned.has(id)) throw new Error("Unplanned follow-up unit");
      attempted.add(id);
      count++;
      if (cost === null) {
        missingCosts++;
      } else {
        if (
          !Number.isSafeInteger(cost) ||
          cost < 0 ||
          !Number.isSafeInteger(knownCost + cost)
        ) {
          throw new Error(
            "Expected nonnegative costs and totals in safe integer units",
          );
        }
        knownCost += cost;
      }
    }
    const missingUnits = plan[arm].filter((id) => !attempted.has(id));
    const totalCost = missingUnits.length || missingCosts ? null : knownCost;
    const exceeded = knownCost > plan.allocated + plan.unspent;
    return {
      attempts: count,
      knownCost,
      missingCosts,
      missingUnits,
      totalCost,
      overBudget: totalCost === null && !exceeded ? null : exceeded,
    };
  }

  const targeted = summarize("targeted");
  const random = summarize("random");
  return {
    targeted,
    random,
    equalSpend:
      targeted.totalCost === null || random.totalCost === null
        ? null
        : targeted.totalCost === random.totalCost,
  };
}

/** Start with every execution so a missing bill cannot hide a failed attempt. */
export function compareFollowUpCharges(
  plan: ReturnType<typeof planFollowUps>,
  executions: readonly Omit<Attempt, "cost">[],
  charges: readonly Pick<Attempt, "attemptId" | "cost">[],
) {
  const costs = new Map<string, number | null>();
  for (const { attemptId, cost } of charges) {
    if (costs.has(attemptId)) throw new Error("Duplicate follow-up charge");
    costs.set(attemptId, cost);
  }

  const attempts = executions.map(({ arm, id, attemptId }) => {
    const cost = costs.get(attemptId) ?? null;
    costs.delete(attemptId);
    return { arm, id, attemptId, cost };
  });
  if (costs.size) throw new Error("Charge without a matching execution");
  return compareFollowUpSpend(plan, attempts);
}
