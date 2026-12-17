import type { CoverageDocument } from "../models";

export const dependencyChainReviewId = "dependency-chain-review";

export function requireDependencyChainReview(coverage: CoverageDocument) {
  const deferred = coverage.deferred?.find(
    (row) => row.id === dependencyChainReviewId,
  );
  if (deferred?.reason?.trim())
    return { disposition: "needs_follow_up" as const, reason: deferred.reason };

  const surface = coverage.surfaces?.find(
    (row) => row.id === dependencyChainReviewId,
  );
  if (surface?.notes?.trim() && surface.disposition !== "needs_follow_up")
    return { disposition: surface.disposition, reason: surface.notes };

  throw new Error(
    `Before completing this scan, record a "${dependencyChainReviewId}" surface with the outcome and notes from the chain-findings skill. If the review cannot finish, record a deferred task with that ID and the specific blocker.`,
  );
}
