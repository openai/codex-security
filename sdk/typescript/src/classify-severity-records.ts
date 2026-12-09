import { SCAN_SEVERITIES } from "./scan-settings.js";
import { bundledSeverityRubric } from "./severity-rubric.js";
import { hash, randomUUID } from "node:crypto";
import { z } from "zod";
import { abortable } from "./targets.js";
import { notify } from "./value.js";
import {
  parseSeverityDecision,
  reviewSeverity,
  reviewRunsOption,
  severityDecisionSchema,
  severityReviewInstructions,
  type SeverityDecision,
} from "./severity-review.js";

const text = z
  .string()
  .refine((value) => value.trim().length > 0, "Must not be blank.");
const digest = z.string().regex(/^[a-f0-9]{64}$/u);
const revision = z.number().int().nonnegative();
export const severityRubricSnapshotSchema = z.strictObject({
  revision: revision.positive(),
  markdown: text,
  sha256: digest,
});

const reportSchema = z
  .object({
    findingId: text,
    title: text,
    summary: text,
    occurrenceId: text.optional(),
    severity: z
      .object({
        level: z.enum(SCAN_SEVERITIES),
        rationale: z.string().optional(),
        changeConditions: z.string().optional(),
      })
      .passthrough()
      .optional(),
  })
  .passthrough();

/** Versioned input for repository-free classification of canonical records. */
export const classifySeverityRecordsInputSchema = z
  .object({
    version: z.literal(1),
    rubric: severityRubricSnapshotSchema.optional(),
    model: text,
    effort: z.string(),
    records: z.array(
      z
        .object({
          id: text,
          revision,
          findingJson: text,
          inputSha256: digest,
        })
        .strict(),
    ),
  })
  .strict();

export type ClassifySeverityRecordsInput = z.infer<
  typeof classifySeverityRecordsInputSchema
>;

export interface SeverityClassificationReviewRequest {
  requestId: string;
  stage: "severity-classification";
  model: string;
  effort: ClassifySeverityRecordsInput["effort"];
  trustedInstructions: string;
  prompt: string;
  schema: unknown;
}

export type SeverityRecordDiagnosticCode =
  | "input_validated"
  | "input_rejected"
  | "review_requested"
  | "review_accepted"
  | "review_failed"
  | "invalid_assessment"
  | "vote_resolved";

export type SeverityDiagnosticCode =
  | SeverityRecordDiagnosticCode
  | "invocation_started"
  | "exit_completed"
  | "exit_unresolved"
  | "exit_error"
  | "exit_cancelled";

export interface ClassifySeverityRecordsOptions {
  /** Content-free operational events; omitted for ordinary SDK calls. */
  onDiagnostic?: (code: SeverityRecordDiagnosticCode, ordinal?: number) => void;
  /** Observe whether the first two validated votes per record have the same level. */
  onFirstPairAgreement?: (agree: boolean) => void;
  /** Independent reviews per record: integer 1–10, default 3. */
  classificationRuns?: number;
  reviewRunner: {
    run(
      request: SeverityClassificationReviewRequest,
      options?: { signal?: AbortSignal },
    ): Promise<unknown>;
  };
  signal?: AbortSignal;
}

export type CanonicalSeverityAssessment = Omit<
  SeverityDecision,
  "findingId"
> & {
  id: string;
  revision: number;
  inputSha256: string;
};

interface RecordsResultBinding {
  classificationRuns: number;
  version: 1;
  rubric: { revision: number; sha256: string };
}

export type ClassifySeverityRecordsResult = RecordsResultBinding &
  (
    | { status: "completed"; assessments: CanonicalSeverityAssessment[] }
    | {
        status: "unresolved";
        assessments: [];
        error: {
          recordId: string;
          code: "review_failed" | "invalid_assessment";
          message: string;
        };
      }
  );

function validateRecords(
  input: ClassifySeverityRecordsInput,
  requestedRuns?: number,
) {
  const classificationRuns = reviewRunsOption.parse(requestedRuns);
  const data = classifySeverityRecordsInputSchema.parse(structuredClone(input));
  const rubric = data.rubric ?? bundledSeverityRubric;
  if (hash("sha256", rubric.markdown) !== rubric.sha256)
    throw new Error("Rubric SHA-256 does not match its exact UTF-8 Markdown.");
  const ids = new Set<string>();
  for (const record of data.records) {
    if (ids.has(record.id))
      throw new Error("Canonical record IDs must be unique.");
    ids.add(record.id);
    if (hash("sha256", record.findingJson) !== record.inputSha256)
      throw new Error("Finding SHA-256 does not match its exact UTF-8 JSON.");
    const report = reportSchema.parse(JSON.parse(record.findingJson));
    if (report.findingId !== record.id)
      throw new Error(
        "The report findingId must equal its canonical record ID.",
      );
  }
  return { classificationRuns, data, rubric };
}

/**
 * Classify immutable host-provided reports. No filesystem, auth, local model,
 * repository access, retries, or persistence. The host owns those lifecycles.
 */
export async function classifySeverityRecords(
  input: ClassifySeverityRecordsInput,
  options: ClassifySeverityRecordsOptions,
): Promise<ClassifySeverityRecordsResult> {
  options.signal?.throwIfAborted();
  const emit = (code: SeverityRecordDiagnosticCode, ordinal?: number) => {
    if ("onDiagnostic" in options)
      notify(() => options.onDiagnostic?.(code, ordinal));
    options.signal?.throwIfAborted();
  };
  let validated: ReturnType<typeof validateRecords>;
  try {
    validated = validateRecords(input, options.classificationRuns);
  } catch (error) {
    emit("input_rejected");
    throw error;
  }
  const { classificationRuns, data, rubric } = validated;
  emit("input_validated");
  const binding: RecordsResultBinding = {
    classificationRuns,
    version: 1,
    rubric: { revision: rubric.revision, sha256: rubric.sha256 },
  };
  const assessments: CanonicalSeverityAssessment[] = [];
  for (const record of data.records) {
    options.signal?.throwIfAborted();
    let ordinal = 0;
    let firstLevel: SeverityDecision["level"];
    let code: "review_failed" | "invalid_assessment" = "review_failed";
    try {
      const { findingId: _findingId, ...decision } = await reviewSeverity(
        async () => {
          code = "review_failed";
          const response = await abortable(() => {
            options.signal?.throwIfAborted();
            ordinal++;
            emit("review_requested", ordinal);
            options.signal?.throwIfAborted();
            return options.reviewRunner.run(
              {
                requestId: randomUUID(),
                stage: "severity-classification",
                model: data.model,
                effort: data.effort,
                trustedInstructions: severityReviewInstructions,
                prompt: `{"rubric":${JSON.stringify([rubric.markdown])},"knowledgeBase":null,"finding":${record.findingJson}}`,
                schema: z.toJSONSchema(severityDecisionSchema),
              },
              { signal: options.signal },
            );
          }, options.signal);
          options.signal?.throwIfAborted();
          code = "invalid_assessment";
          const decision = parseSeverityDecision(response, record.id);
          emit("review_accepted", ordinal);
          if (ordinal === 1) firstLevel = decision.level;
          if (ordinal === 2) {
            notify(() =>
              options.onFirstPairAgreement?.(firstLevel === decision.level),
            );
            options.signal?.throwIfAborted();
          }
          return decision;
        },
        classificationRuns,
      );
      options.signal?.throwIfAborted();
      emit("vote_resolved");
      assessments.push({
        ...decision,
        id: record.id,
        revision: record.revision,
        inputSha256: record.inputSha256,
      });
    } catch (error) {
      options.signal?.throwIfAborted();
      emit(code, ordinal);
      return {
        ...binding,
        status: "unresolved",
        assessments: [],
        error: {
          recordId: record.id,
          code,
          message:
            error instanceof Error
              ? error.message
              : code === "review_failed"
                ? "Host review failed."
                : "Invalid assessment.",
        },
      };
    }
  }
  return { ...binding, status: "completed", assessments };
}
