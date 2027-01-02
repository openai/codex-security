import { z } from "zod";
import { continuumObservations } from "./continuum-validation-evidence.js";
import {
  VALIDATION_DISPOSITIONS,
  type ValidationDisposition,
} from "./finding-store.js";
import { errorMessage } from "./errors.js";
import type { Finding } from "./models.js";
import { isRecord } from "./record.js";

const nonblank = z.string().trim().min(1);
export const validationResponseSchema = z.strictObject({
  disposition: z.enum(VALIDATION_DISPOSITIONS),
  report: nonblank,
});

export interface ValidationProvenance {
  provider: string;
  providerVersion: string;
  referenceId?: string;
  referenceUrl?: string;
  validatedAt?: string;
}

/** Known provenance categories, or a future category preserved as reported. */
export type ValidationBasis =
  "GRAPH" | "CODE" | "FINDING" | "INFERRED" | (string & {});
const resultScope = z.enum(["finding", "issue"]);
const claimMatch = z.enum([
  "on_target",
  "on_target_escalated",
  "different_flaw",
  "unknown",
]);
export type ValidationResultScope = z.infer<typeof resultScope>;
export type ValidationClaimMatch = z.infer<typeof claimMatch>;

/** Conclusions only. Proof bodies and console output are not report fields. */
export interface ValidationItemRecord {
  itemId: string;
  /** External identities for an accepted submission, including while validation is pending. */
  findingId?: string;
  findingArn?: string;
  issueId?: string;
  issueArn?: string;
  /** Membership was lost. Any reported issue ID is unconfirmed. */
  issueUnlinked?: true;
  /** An unsuccessful upgrade could not resolve an invalid or duplicate saved admission. */
  admissionConflict?: true;
  validationArtifactId?: string;
  scoringArtifactId?: string;
  /** True when a completed validation is still waiting for a linked issue score. */
  scoringPending?: boolean;
  /** An explicit retry may replace this test if the service confirms the failure. */
  restartRequired?: true;
  /** The local serializer rejected the input before any upload. */
  invalidInput?: boolean;
  disposition?: ValidationDisposition;
  submittedAt?: string;
  provider: string;
  verdict: string;
  /** How the external validation run ended, independently of its verdict. */
  terminalStatus?: string;
  /** Provider explanation when it declined the submission. */
  statusMessage?: string;
  severityBefore: string;
  severityAfter: string;
  /** Issue-level severity, independent of the local finding's severity. */
  providerSeverity?: string;
  /** Overall verdict on the same validation artifact as an explicit member result. */
  issueVerdict?: string;
  /** Scope of the provider verdict. */
  resultScope?: ValidationResultScope;
  issueFindingCount?: number;
  /** Structured attacker reachability from the provider's scoring evidence. */
  reachableFromAttacker?: boolean;
  /** Issue validation evidence existed before this finding was submitted. */
  joinedValidatedIssue?: boolean;
  reasons: Array<{ basis: ValidationBasis; reason: string }>;
  claimMatch: ValidationClaimMatch;
  issueUrl?: string;
  freshness: {
    /** Creation time of the returned validation artifact, including inconclusive results. */
    evidenceCreatedAt?: string;
    validatedAt?: string;
    /** Linked score time. With scoringPending, this marks a tie between scores. */
    scoredAt?: string;
    stale: boolean;
    reasons: string[];
  };
  unavailable?: string;
}

export interface ValidationProviderAssessment extends z.output<
  typeof validationResponseSchema
> {
  provenance: ValidationProvenance;
  unavailable?: string;
  record?: ValidationItemRecord;
}

// Check every documented field, including optional fields when present.
type SchemaFields<T> = { [K in keyof T]-?: z.ZodType<T[K]> };
const text = z.string();
const optionalText = text.optional();
const flag = z.literal(true).optional();
const itemRecord = z.object({
  itemId: nonblank,
  findingId: optionalText,
  findingArn: optionalText,
  issueId: optionalText,
  issueArn: optionalText,
  issueUnlinked: flag,
  admissionConflict: flag,
  validationArtifactId: optionalText,
  scoringArtifactId: optionalText,
  scoringPending: z.boolean().optional(),
  restartRequired: flag,
  invalidInput: z.boolean().optional(),
  disposition: validationResponseSchema.shape.disposition.optional(),
  submittedAt: optionalText,
  provider: nonblank,
  verdict: text,
  terminalStatus: optionalText,
  statusMessage: optionalText,
  severityBefore: text,
  severityAfter: text,
  providerSeverity: optionalText,
  issueVerdict: optionalText,
  resultScope: resultScope.optional(),
  issueFindingCount: z.int().nonnegative().optional(),
  reachableFromAttacker: z.boolean().optional(),
  joinedValidatedIssue: z.boolean().optional(),
  reasons: z.array(z.object({ basis: text, reason: text })),
  claimMatch,
  issueUrl: optionalText,
  freshness: z.object({
    evidenceCreatedAt: optionalText,
    validatedAt: optionalText,
    scoredAt: optionalText,
    stale: z.boolean(),
    reasons: z.array(text),
  } satisfies SchemaFields<ValidationItemRecord["freshness"]>),
  unavailable: optionalText,
} satisfies SchemaFields<ValidationItemRecord>);

/** @internal */
export const providerAssessment = z.object({
  ...validationResponseSchema.shape,
  provenance: z.object({
    provider: nonblank,
    providerVersion: text,
    referenceId: optionalText,
    referenceUrl: optionalText,
    validatedAt: optionalText,
  } satisfies SchemaFields<ValidationProvenance>),
  unavailable: optionalText,
  record: itemRecord.optional(),
} satisfies SchemaFields<ValidationProviderAssessment>);

export interface ValidationProviderContext {
  repositoryPath: string;
  signal?: AbortSignal;
  /** Verify a saved scan's target before a new external submission. */
  checkSubmissionTarget?: (signal?: AbortSignal) => Promise<void>;
  /** Use the hosting plugin's path protection instead of locating an SDK bundle. */
  resolveHostPaths?: (
    cwd: string,
    roots: readonly string[],
  ) =>
    | ((path: string) => string | null)
    | Promise<(path: string) => string | null>;
}

export function validationText(input: unknown, limit?: number, suffix = "…") {
  const value = typeof input === "string" ? input.trim() : undefined;
  if (!value) return;
  if (!limit || value.length <= limit) return value;
  const prefix = value.slice(0, limit - suffix.length);
  return prefix.replace(/[\uD800-\uDBFF]$/u, "") + suffix;
}

export type ValidationInput = Finding | Record<string, unknown> | string;

/** Host-side extension point for supplemental finding validation. */
export interface ValidationProvider {
  readonly name: string;
  readonly version: string;
  validate: (
    finding: ValidationInput,
    context: ValidationProviderContext,
  ) => Promise<ValidationProviderAssessment>;
  /** Submit a complete validation scope before waiting for any result. */
  validateBatch?: (
    findings: readonly ValidationInput[],
    context: ValidationProviderContext,
  ) => Promise<ValidationProviderAssessment[]>;
}

export type ValidationProviderConfiguration = {
  provider: string;
  [provider: string]: unknown;
};

/** A terminal run is final unless the provider explicitly allows replacement. */
export function retryableAssessment(
  item: ValidationProviderAssessment,
): boolean {
  if (item.record?.invalidInput) return false;
  return Boolean(
    item.record?.restartRequired ||
    item.record?.scoringPending ||
    (item.unavailable && !item.record?.terminalStatus),
  );
}

export function supplementalValidationStatus(
  provider: ValidationProvider | undefined,
  assessments: readonly ValidationProviderAssessment[] | undefined,
): "complete" | "incomplete" {
  return (provider?.name === "continuum" || provider?.name === "tenzai") &&
    assessments?.some((item) => item.disposition === "deferred")
    ? "incomplete"
    : "complete";
}

function snapshotInput(finding: string | object) {
  try {
    const input = structuredClone(finding);
    if (typeof input === "string") return { input };
    if (isRecord(input))
      return { input, occurrenceId: validationText(input["occurrenceId"]) };
  } catch {
    // A clone error can include the submitted value in its message.
  }
}

const invalidInput = "Cannot copy finding for the validation provider.";

function checkedAssessment(
  provider: ValidationProvider,
  occurrenceId: string | undefined,
  original: ValidationProviderAssessment | undefined,
): ValidationProviderAssessment {
  const invalid = "Invalid validation provider assessment.";
  try {
    const reply: unknown = structuredClone(original);
    if (!providerAssessment.validate(reply))
      return unavailableAssessment(provider, invalid);
    if (reply.record && occurrenceId && reply.record.itemId !== occurrenceId)
      return unavailableAssessment(
        provider,
        "Validation provider returned a different occurrence.",
      );
    if (
      reply.record?.disposition &&
      reply.record.disposition !== reply.disposition
    )
      return unavailableAssessment(
        provider,
        "Inconsistent validation provider dispositions.",
      );
    // Catch unserializable extensions before one item breaks the report.
    JSON.stringify(reply);
    // Keep private Continuum retry evidence associated with the detached record.
    if (reply.record && original?.record) {
      const observation = continuumObservations.get(original.record);
      if (observation)
        continuumObservations.set(reply.record, structuredClone(observation));
    }
    return reply;
  } catch {
    return unavailableAssessment(provider, invalid);
  }
}

async function assessOne(
  provider: ValidationProvider,
  request: ReturnType<typeof snapshotInput>,
  context: ValidationProviderContext,
) {
  if (!request) return unavailableAssessment(provider, invalidInput);
  try {
    return checkedAssessment(
      provider,
      request.occurrenceId,
      await provider.validate(request.input, { ...context }),
    );
  } catch (error) {
    return unavailableAssessment(provider, error);
  }
}

export function assessFinding(
  provider: ValidationProvider,
  finding: string | object,
  context: ValidationProviderContext,
) {
  return assessOne(provider, snapshotInput(finding), context);
}

/** Keep failures local to the failed call, including single-item providers. */
export async function assessBatch(
  provider: ValidationProvider,
  findings: readonly ValidationInput[],
  context: ValidationProviderContext,
) {
  // Capture the complete order and identities before the first callback.
  const requests = findings.map(snapshotInput);
  if (!provider.validateBatch)
    return Promise.all(
      requests.map((request) => assessOne(provider, request, context)),
    );
  try {
    if (!requests.every((request) => request !== undefined))
      throw new Error(invalidInput);
    const replies = await provider.validateBatch(
      requests.map(({ input }) => input),
      { ...context },
    );
    if (!Array.isArray(replies) || replies.length !== requests.length)
      throw new Error(
        "Validation provider must return one assessment per finding.",
      );
    return requests.map(({ occurrenceId }, index) =>
      checkedAssessment(provider, occurrenceId, replies[index]),
    );
  } catch (error) {
    return requests.map(() => unavailableAssessment(provider, error));
  }
}

export function unavailableAssessment(
  provider: Pick<ValidationProvider, "name" | "version">,
  reason: unknown,
): ValidationProviderAssessment {
  const message = errorMessage(reason || "unknown error");
  return {
    disposition: "deferred",
    unavailable: message,
    provenance: {
      provider: provider.name,
      providerVersion: provider.version,
    },
    report: `Unavailable: ${message}`,
  };
}
