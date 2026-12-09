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
};

// One matched revision and one fixed-price review unit per plan.
export function planFollowUps({
  seed,
  budget,
  costPerReview,
  audits,
  candidates,
}: Trial) {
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
    if (!id.trim() || ids.has(id)) {
      throw new Error("Supply one unique ID per review unit");
    }
    ids.add(id);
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
    return [...auditIds, ...selected.map((item) => item.id)];
  }

  const allocated = slots * costPerReview;
  return {
    targeted: select("targeted"),
    random: select("random"),
    audits: [...auditIds],
    first: draw("first", "") < "8" ? "random" : "targeted",
    allocated,
    unspent: budget - allocated,
  };
}
