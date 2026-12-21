import type { ValidationDisposition } from "./finding-store.js";
import { errorMessage } from "./errors.js";
import type { Finding } from "./models.js";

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
export type ValidationResultScope = "finding" | "issue";
export type ValidationClaimMatch =
  "on_target" | "on_target_escalated" | "different_flaw" | "unknown";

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
  disposition?: ValidationProviderAssessment["disposition"];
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

export interface ValidationProviderAssessment {
  disposition: ValidationDisposition;
  report: string;
  provenance: ValidationProvenance;
  unavailable?: string;
  record?: ValidationItemRecord;
}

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

export function validationText(input: unknown, limit?: number) {
  const value = typeof input === "string" ? input.trim() : undefined;
  if (!value) return;
  if (!limit || value.length <= limit) return value;
  return value.slice(0, limit - 1).replace(/[\uD800-\uDBFF]$/u, "") + "…";
}

export type ValidationInput = Finding | Record<string, unknown> | string;

/** Host-side extension point for supplemental finding validation. */
export interface ValidationProvider {
  readonly name: string;
  readonly version: string;
  validate(
    finding: ValidationInput,
    context: ValidationProviderContext,
  ): Promise<ValidationProviderAssessment>;
  /** Submit a complete validation scope before waiting for any result. */
  validateBatch?(
    findings: readonly ValidationInput[],
    context: ValidationProviderContext,
  ): Promise<ValidationProviderAssessment[]>;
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

export async function assessFinding(
  provider: ValidationProvider,
  finding: string | object,
  context: ValidationProviderContext,
) {
  try {
    return await provider.validate(finding as ValidationInput, context);
  } catch (error) {
    return unavailableAssessment(provider, error);
  }
}

/** Keep failures local to the failed call, including single-item providers. */
export async function assessBatch(
  provider: ValidationProvider,
  findings: readonly ValidationInput[],
  context: ValidationProviderContext,
) {
  if (!provider.validateBatch)
    return Promise.all(
      findings.map((item) => assessFinding(provider, item, context)),
    );
  try {
    return await provider.validateBatch(findings, context);
  } catch (error) {
    return findings.map(() => unavailableAssessment(provider, error));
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
