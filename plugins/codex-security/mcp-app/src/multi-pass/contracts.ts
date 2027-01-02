import { z } from "zod";
import { sha256Text } from "../contract-values.js";
import { CodexSecurityError } from "../errors.js";
import { flow, reviewerRole } from "./prompts.js";

export type ReviewerRole = z.infer<typeof reviewerRole>;

const text = z.string().regex(/\S/);
export const patchId = z.string().regex(/^[0-9a-f]{4}$/);
const count = z.int().positive();

const report = z.strictObject({
  summary: z.string(),
  checks: z.array(z.strictObject({ command: z.string(), result: z.string() })),
  limitations: z.array(z.string()),
});
export const solverReportSchema = report
  .extend({
    outcome: z.literal("patch"),
    // Older workers can omit the description or send whitespace on correction.
    pr_desc_md: z.preprocess(
      (value) =>
        typeof value === "string" && !value.trim() ? null : (value ?? null),
      text.nullable(),
    ),
  })
  .meta({ title: "SolverReport" });
export const initialSolverReportSchema = solverReportSchema
  .extend({ outcome: z.enum(["patch", "already_fixed"]) })
  .meta({ title: "SolverReport" });
// The host counts successful commands. The solver explains what they establish.
export const alreadyFixedSchema = report.extend({
  summary: text,
  checks: z.array(z.strictObject({ command: text, result: text })).min(1),
  verifiedCalls: count,
});
type AlreadyFixed = z.infer<typeof alreadyFixedSchema>;
const additionalFindings = z.array(
  z.strictObject({ location: text, title: text, evidence: text }),
);
// Older checkpoints and completed worker responses may omit the list.
export const reviewSchema = z
  .strictObject({
    assessment_md: text,
    additional_findings: additionalFindings.optional(),
  })
  .meta({ title: "ReviewResult" });
export const ratingSchema = z.strictObject({
  score: z.number().min(0).max(10),
  feedback: text,
});
export const judgmentSchema = z.strictObject({
  ratings: z.record(patchId, ratingSchema),
  selected_patch_id: patchId.nullable(),
  justification: text,
  additional_findings: additionalFindings.optional(),
});
// The host supplies the evidence count, never the judge.
export const initialJudgmentSchema = judgmentSchema.extend({
  nothing_to_patch: z.boolean(),
});
const decisionSchema = judgmentSchema.extend({
  verifiedCalls: count,
  nothing_to_patch: z.boolean().optional(),
});
export type Decision = z.infer<typeof decisionSchema>;

const output = z.strictObject({ patch: text, pr_desc_md: text });
export const candidateSchema = z
  .strictObject({
    candidate_id: z.string(),
    patch_id: patchId.optional(),
    output,
    report,
  })
  .refine(
    (c) => c.candidate_id === sha256Text(c.output.patch),
    "Candidate ID does not match its patch",
  );
export type Candidate = z.infer<typeof candidateSchema>;

export const reviewedAttempt = z.object({
  slot: count,
  candidate: candidateSchema.required({ patch_id: true }),
  reviews: z.record(reviewerRole, reviewSchema),
});
export type Attempt = z.infer<typeof reviewedAttempt>;

const proposal = {
  candidate: candidateSchema.nullable(),
  already_fixed: alreadyFixedSchema.optional(),
  reviews: z.partialRecord(reviewerRole, reviewSchema),
};
const attemptSchema = z.strictObject({
  slot: count,
  ...proposal,
  rating: ratingSchema.nullable(),
});
const decisionFields = {
  round: count,
  aggregator_justification: text.optional(),
  aggregator_container_calls: count.optional(),
  selected_patch_id: patchId.nullish(),
  no_patch_needed: z.boolean().optional(),
  reassessment: ratingSchema.optional(),
  reassessment_justification: text.optional(),
  reassessment_container_calls: count.optional(),
};
const stateFields = {
  fingerprint: z.string(),
  status: z.enum(["running", "accepted", "already_fixed", "failed"]),
  accepted_round: count.nullable(),
  error: z.string().nullable(),
};

// Keep the worker history format independent of the on-disk representation.
const historySchema = z.strictObject({
  ...decisionFields,
  ...proposal,
  aggregate: ratingSchema.nullable(),
  attempts: z.array(attemptSchema).optional(),
  selected_slot: count.optional(),
});
export type RoundRecord = z.infer<typeof historySchema>;
const legacyState = z.strictObject({
  version: z.literal(3),
  ...stateFields,
  rounds: z.array(historySchema),
  output: output.nullable(),
});

const roundSchema = z.strictObject({
  ...decisionFields,
  attempts: z.array(attemptSchema).min(1),
});
export type Round = z.infer<typeof roundSchema>;
const currentState = z.strictObject({
  version: z.literal(4),
  ...stateFields,
  rounds: z.array(roundSchema),
  additional_findings: additionalFindings.optional(),
  accepted_patch_id: patchId.nullable(),
});
export type RunState = z.infer<typeof currentState>;
export const stateSchema = z.discriminatedUnion("version", [
  legacyState,
  currentState,
]);

export interface Backend {
  solve(
    history: RoundRecord[],
    previous: Candidate | undefined,
    signal: AbortSignal,
    round: number,
    allowNoPatch: boolean,
    onRetry?: () => void,
    slot?: number,
  ): Promise<Candidate | { already_fixed: AlreadyFixed }>;
  review(
    role: ReviewerRole,
    candidate: Candidate,
    signal: AbortSignal,
    slot: number,
  ): Promise<unknown>;
  rank(
    attempts: Attempt[],
    history: RoundRecord[],
    reassess: boolean,
    signal: AbortSignal,
    round: number,
    alreadyFixed: AlreadyFixed[],
  ): Promise<Decision>;
}

export type MultiPassPatchResult = Pick<RunState, "additional_findings"> &
  (
    | { status: "failed"; rounds: number }
    | { status: "already_fixed"; rounds: 1; report: z.infer<typeof report> }
    | {
        status: "accepted";
        rounds: number;
        accepted_round: number;
        candidate: Attempt["candidate"];
        rating: z.infer<typeof ratingSchema>;
        justification: string;
      }
  );

export function validateDecision(
  value: unknown,
  attempts: Attempt[],
  hasReports = false,
): Decision {
  const decision = decisionSchema.parse(value);
  const { ratings, selected_patch_id, nothing_to_patch } = decision;
  if (hasReports !== (nothing_to_patch !== undefined))
    throw new CodexSecurityError(
      "Only solver reports of an existing fix require a judge verdict.",
    );
  if (nothing_to_patch && selected_patch_id !== null)
    throw new CodexSecurityError(
      "An existing fix cannot be confirmed alongside a selected patch.",
    );
  const ids = attempts.map((a) => a.candidate.patch_id);
  if (
    (!ids.length && !hasReports) ||
    Object.keys(ratings).length !== ids.length ||
    ids.some((id) => !ratings[id])
  ) {
    throw new CodexSecurityError(
      "Judge must rate exactly the submitted patch IDs.",
    );
  }
  if (!ids.length) {
    if (selected_patch_id !== null)
      throw new CodexSecurityError("No patch was submitted for selection.");
    return decision;
  }
  const best = ids
    .sort()
    .reduce((a, b) => (ratings[a]!.score >= ratings[b]!.score ? a : b));
  if (
    selected_patch_id !==
    (ratings[best]!.score >= flow.acceptThreshold ? best : null)
  ) {
    throw new CodexSecurityError(
      "Select the highest qualifying score, breaking ties by lowest patch ID, or null if none qualifies.",
    );
  }
  return decision;
}
