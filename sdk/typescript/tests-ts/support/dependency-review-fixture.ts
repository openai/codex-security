import type { Claim } from "../../src/exploitability/analyzers/repository/claims.js";
import type { PremiseRef } from "../../src/exploitability/analyzers/repository/review-queue.js";

// Echo the received identity independently so a host reference bug cannot cancel itself out.
export function reference({ id, revision, hash }: PremiseRef) {
  return { id, revision, hash };
}

export type ReviewClaim = PremiseRef & {
  availableEvidenceKeys: string[];
  payload: Claim["value"];
};

export function approval(claim: ReviewClaim, reason = "Verified.") {
  return {
    ...reference(claim),
    approved: true,
    reason,
    evidenceKeys: claim.availableEvidenceKeys,
  };
}

export function approvedReview(claims: ReviewClaim[], reason?: string) {
  return JSON.stringify({ decisions: claims.map((c) => approval(c, reason)) });
}
