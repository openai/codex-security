// Shared by schema generation and runtime checks without loading Zod at runtime.
export const mergeLabels = [
  "auto_merge_candidate",
  "human_review_required",
] as const;

export const noOpStatuses = [
  "no_live_effect",
  "wrong_owner",
  "duplicate",
  "superseded",
] as const;
