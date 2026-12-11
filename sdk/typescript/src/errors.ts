import type { CostLimitBasis } from "./scan-settings.js";
import {
  formatBudgetUsd,
  formatScanCost,
  formatUsd,
  type ScanCost,
} from "./cost-model.js";

/** Returns the original error message without altering its contents. */
export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function abortReason(signal: AbortSignal): unknown {
  return (
    signal.reason ??
    new DOMException("The operation was aborted.", "AbortError")
  );
}

/** Base error for Codex Security SDK failures. */
export class CodexSecurityError extends Error {
  public constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
  }
}

export type DeduplicationReviewStage = "screening" | "pair-review";
export type DeduplicationReviewFailureCategory =
  "validation" | "no-submission" | "model" | "transport" | "refusal";

export interface DeduplicationReviewFailureMetadata {
  stage: DeduplicationReviewStage;
  model: string;
  category: DeduplicationReviewFailureCategory;
  attempts: number;
  reason: string;
}

export class DeduplicationReviewError extends CodexSecurityError {
  public constructor(
    public readonly metadata: Readonly<DeduplicationReviewFailureMetadata>,
    displayReason: string = metadata.reason,
  ) {
    super(
      `Codex did not complete a validated deduplication review. Findings are unchanged; retry the command. Reason: ${displayReason}`,
    );
  }
}

export class CodexConnectionError extends CodexSecurityError {}
export class ConfigurationError extends CodexSecurityError {}
export class AuthenticationRequiredError extends CodexSecurityError {}
export class PluginBootstrapError extends CodexSecurityError {}
export class LocalPluginBootstrapError extends PluginBootstrapError {}
export class PluginPythonUnavailableError extends PluginBootstrapError {}
export class SandboxUnavailableError extends CodexSecurityError {}
export class InvalidTargetError extends CodexSecurityError {}
export class OutputDirectoryError extends CodexSecurityError {}
export class OutputDirectoryNotEmptyError extends OutputDirectoryError {
  public constructor(
    public readonly directory: string,
    operation: "scan" | "policy" | "component" = "scan",
  ) {
    super(
      operation === "component"
        ? `Component output directory is not empty: ${directory}. Choose a new or empty directory with --output-dir.`
        : operation === "policy"
          ? `Policy output directory is not empty: ${directory}. Choose a new or empty directory.`
          : `Scan output directory is not empty: ${directory}. To keep the existing results and start a new scan, add --archive-existing.`,
    );
  }
}
export type ProtectedScanPathKind =
  "output" | "state" | "temporary" | "runtime";

export class OutputInsideProtectedRootError extends OutputDirectoryError {
  public constructor(
    public readonly outputDirectory: string,
    public readonly protectedRoot: string,
    public readonly pathKind: ProtectedScanPathKind = "output",
  ) {
    super(
      pathKind === "state"
        ? [
            "Codex Security state directory must be outside the protected scan root and cannot contain it.",
            `  Resolved path:  ${outputDirectory}`,
            `  Protected root: ${protectedRoot}`,
            "Set CODEX_SECURITY_STATE_DIR to a private directory that does not overlap the protected root. For hosted scans, set stateDirectory on the request.",
          ].join("\n")
        : `Scan ${pathKind} directory must be outside the protected scan root: ${outputDirectory}`,
    );
  }
}
export class IncompleteScanError extends CodexSecurityError {}
export class ContractValidationError extends CodexSecurityError {}
export class ScanInterruptedError extends CodexSecurityError {
  public readonly scanDir: string;

  public constructor(message: string, scanDir: string, options?: ErrorOptions) {
    super(message, options);
    this.scanDir = scanDir;
  }
}

export class ScanTokenLimitExceededError extends ScanInterruptedError {
  public constructor(
    public readonly maxTokens: number,
    public readonly observedTokens: number,
    scanDir: string,
  ) {
    super(
      `Scan stopped after ${observedTokens} observed tokens exceeded the ${maxTokens} token limit. Scan output directory: ${scanDir}.`,
      scanDir,
    );
  }
}

export class ScanCostLimitExceededError extends ScanInterruptedError {
  public readonly maxCostUsd: number;
  public readonly cost: Readonly<ScanCost>;
  /** @internal Whether the final usage confirms this estimate. */
  public readonly costComplete: boolean;

  public constructor(
    maxCostUsd: number,
    cost: Readonly<ScanCost>,
    scanDir: string,
    complete = true,
    public readonly costLimitBasis: CostLimitBasis = "baseline",
  ) {
    super(
      `Scan stopped: ${formatBudgetUsd(cost, costLimitBasis, " ")} exceeded the ${formatUsd(maxCostUsd)} limit; estimated cost ${formatScanCost(cost)}${complete ? "" : " (partial, total unknown)"}; scan output directory: ${scanDir}.`,
      scanDir,
    );
    this.maxCostUsd = maxCostUsd;
    this.cost = cost;
    this.costComplete = complete;
  }
}

export function isScanBudgetExceeded(
  error: unknown,
): error is ScanCostLimitExceededError | ScanTokenLimitExceededError {
  return (
    error instanceof ScanCostLimitExceededError ||
    error instanceof ScanTokenLimitExceededError
  );
}
