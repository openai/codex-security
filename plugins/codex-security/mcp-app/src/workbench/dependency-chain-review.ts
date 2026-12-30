import type { CoverageDocument, DeferredCoverage } from "../models";
import { isNonEmptyString } from "../record";

export const dependencyChainReviewId = "dependency-chain-review";

export function incompleteDependencyEvidence(summary: Record<string, unknown>) {
  return Boolean(
    !Array.isArray(summary.index) ||
    summary.error ||
    (!summary.index.length && summary.matched) ||
    (Array.isArray(summary.warnings) && summary.warnings.length) ||
    (Array.isArray(summary.missing) && summary.missing.length) ||
    summary.inconclusive,
  );
}

function chainFollowUp(task: DeferredCoverage) {
  const { id, reason, unverifiedStep, evidenceNeeded, paths, candidateId } =
    task;
  if (!isNonEmptyString(unverifiedStep) || !isNonEmptyString(evidenceNeeded))
    throw new Error(
      `Deferred chain check "${id}" needs an unverifiedStep and the evidenceNeeded to finish it.`,
    );
  return {
    id,
    reason,
    unverifiedStep,
    evidenceNeeded,
    paths,
    candidateId: isNonEmptyString(candidateId) ? candidateId : undefined,
  };
}

export function requireDependencyChainReview(
  coverage: Pick<CoverageDocument, "surfaces" | "deferred">,
) {
  const surface = coverage.surfaces?.find(
    (row) => row.id === dependencyChainReviewId,
  );
  const reviewed = surface?.notes?.trim()
    ? { disposition: surface.disposition, reason: surface.notes }
    : undefined;
  const deferred = (coverage.deferred ?? [])
    .filter(
      (row) =>
        row.id === dependencyChainReviewId ||
        row.surfaceIds?.includes(dependencyChainReviewId),
    )
    .map(chainFollowUp);

  if (deferred.length)
    return { disposition: "needs_follow_up" as const, reviewed, deferred };
  if (reviewed && reviewed.disposition !== "needs_follow_up") return reviewed;

  throw new Error(
    `Before completing this scan, record a "${dependencyChainReviewId}" surface with the outcome and notes from the chain-findings skill. For each blocked check, include that ID in the deferred task's surfaceIds and give its reason, unverifiedStep and evidenceNeeded.`,
  );
}
