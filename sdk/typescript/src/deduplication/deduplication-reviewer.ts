import { z } from "zod";
import { InvalidSubmission } from "./review.js";
import {
  requireFinding,
  requireImportedFinding,
  type ImportedFinding,
  type StoredFinding,
} from "./finding-schema.js";
import type { Finding } from "../models.js";
import type { CodexReviewRunner } from "./codex-review.js";
import {
  recordsPrompt,
  recordsInstructions,
  groupingReviewPrompt,
} from "./deduplication-prompts.js";
import { scanModelConfiguration, type JsonObject } from "../config.js";

const rationale = z
  .string()
  .refine(
    (value) => value.trim().length > 0,
    "Explain why the findings are the same or distinct.",
  );
const sameSchema = z.object({
  decision: z.literal("SAME"),
  rationale,
  canonicalFindingId: z.string(),
  mergedFinding: z.record(z.string(), z.unknown()),
});
const distinctSchema = z.object({
  decision: z.literal("DISTINCT"),
  rationale,
  canonicalFindingId: z.null().optional(),
  mergedFinding: z.null().optional(),
});
const reviewSchema = z.discriminatedUnion("decision", [
  sameSchema,
  distinctSchema,
]);
const screeningDecisionSchema = z.discriminatedUnion("decision", [
  sameSchema.pick({ decision: true, rationale: true }).strict(),
  distinctSchema.pick({ decision: true, rationale: true }).strict(),
]);
// The host assigns exact slot names; finding IDs stay out of model output.
const screeningSchema = z.strictObject({
  decisions: z.record(z.string(), screeningDecisionSchema),
});

export type ScreeningResult = z.infer<typeof screeningSchema>;
export type DuplicateDecision = z.infer<typeof reviewSchema>;
export type GroupingDecision = z.infer<typeof screeningDecisionSchema>;

export interface DeduplicationReviewer<T = Finding> {
  screen(findings: readonly T[]): Promise<ScreeningResult>;
  reviewPair(findings: readonly T[]): Promise<GroupingDecision>;
}

export function pairKey(ids: readonly string[]): string {
  return JSON.stringify([...ids].sort());
}

export function screeningPairSlot(index: number): string {
  return `pair-${index + 1}`;
}

function validateReview(
  value: unknown,
  findings: readonly (Finding | ImportedFinding)[],
  importedIds?: ReadonlySet<string>,
): DuplicateDecision {
  const parsed = reviewSchema.safeParse(value);
  if (!parsed.success) throw new InvalidSubmission(parsed.error.message);
  const result = parsed.data;
  if (result.decision !== "SAME") return result;
  const finding = importedIds?.has(result.canonicalFindingId)
    ? requireImportedFinding(result.mergedFinding)
    : requireFinding(result.mergedFinding);
  if (finding.findingId !== result.canonicalFindingId)
    throw new InvalidSubmission(
      "Every SAME decision requires the canonical finding's identity.",
    );
  if (
    !findings.some((finding) => finding.findingId === result.canonicalFindingId)
  ) {
    throw new InvalidSubmission(
      "The canonical finding must belong to the assigned findings.",
    );
  }
  return result;
}

function validateScreening(
  value: unknown,
  required: string[],
): ScreeningResult {
  const parsed = screeningSchema.safeParse(value);
  if (!parsed.success) throw new InvalidSubmission(parsed.error.message);
  const result = parsed.data;
  if (
    Object.keys(result.decisions).length !== required.length ||
    required.some((slot) => !Object.hasOwn(result.decisions, slot))
  ) {
    throw new InvalidSubmission(
      `Submit exactly the assigned screening pair slots: ${required.join(", ")}.`,
    );
  }
  return result;
}

function screeningToolSchema(required: string[]): object {
  const slots = Object.fromEntries(
    required.map((slot) => [slot, screeningDecisionSchema]),
  );
  return z.toJSONSchema(z.strictObject({ decisions: z.strictObject(slots) }), {
    target: "openapi-3.0",
    override: ({ jsonSchema }) => {
      if (jsonSchema.type === "object") jsonSchema.required ??= [];
    },
  });
}

class CodexReviewer<T extends Pick<Finding, "findingId"> = Finding> {
  constructor(
    protected readonly runner: Pick<CodexReviewRunner, "run">,
    private readonly configuration: JsonObject = {},
    protected readonly sourceContext: (findings: readonly T[]) => string = () =>
      "",
  ) {}

  protected settings(model: string, effort: string) {
    const selected = scanModelConfiguration({
      model,
      model_reasoning_effort: effort,
      ...this.configuration,
    });
    return { model: selected.model, effort: selected.reasoningEffort };
  }
  async screen(findings: readonly T[]): Promise<ScreeningResult> {
    const required = findings
      .slice(1)
      .map((_, index) => screeningPairSlot(index));
    return await this.runner.run({
      stage: "screening",
      findingIds: findings.map((finding) => finding.findingId),
      ...this.settings("gpt-5.6-luna", "xhigh"),
      prompt: `${this.sourceContext(findings)}${recordsPrompt(findings, recordsInstructions.screening)}`,
      schema: screeningToolSchema(required),
      validate: (value) => validateScreening(value, required),
    });
  }
}

/** Rich review contract used by host-provided records consumers. */
export class CodexDeduplicationReviewer
  extends CodexReviewer<Finding | ImportedFinding>
  implements DeduplicationReviewer<Finding | ImportedFinding>
{
  constructor(
    runner: Pick<CodexReviewRunner, "run">,
    configuration: JsonObject = {},
    private readonly importedIds?: ReadonlySet<string>,
  ) {
    super(runner, configuration);
  }

  async reviewPair(
    findings: readonly (Finding | ImportedFinding)[],
  ): Promise<DuplicateDecision> {
    return await this.runner.run({
      stage: "pair-review",
      findingIds: findings.map((finding) => finding.findingId),
      ...this.settings("gpt-5.6-sol", "high"),
      prompt: recordsPrompt(findings, recordsInstructions["pair-review"]),
      schema: {
        type: "object",
        ...z.toJSONSchema(reviewSchema, { target: "openapi-3.0" }),
      },
      validate: (value) => validateReview(value, findings, this.importedIds),
    });
  }
}

/** Saved-scan grouping stores original records and needs only a pair decision. */
export class CodexGroupingReviewer
  extends CodexReviewer<StoredFinding>
  implements DeduplicationReviewer<StoredFinding>
{
  async reviewPair(
    findings: readonly StoredFinding[],
  ): Promise<GroupingDecision> {
    return await this.runner.run({
      stage: "pair-review",
      findingIds: findings.map((finding) => finding.findingId),
      ...this.settings("gpt-5.6-sol", "high"),
      prompt: `${this.sourceContext(findings)}${groupingReviewPrompt(findings)}`,
      schema: {
        type: "object",
        ...z.toJSONSchema(screeningDecisionSchema, { target: "openapi-3.0" }),
      },
      validate: (value) => screeningDecisionSchema.parse(value),
    });
  }
}
