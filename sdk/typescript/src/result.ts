import { ContractValidationError } from "./errors.js";
import { isSafeNonNegativeInteger } from "./value.js";
import type { ScanPricingContext } from "./cost-model.js";
import { statSync } from "node:fs";
import { join } from "node:path";
import type {
  CoverageDocument,
  Finding,
  FindingsDocument,
  ScanManifest,
  SeverityLevel,
  ThreatModel,
} from "./models.js";
import { estimateScanCost, type ScanCost } from "./cost.js";
import { atOrAboveSeverity, type ScanSettings } from "./scan-settings.js";

export interface TurnResultMetadata {
  id?: string;
  status?: string;
  model?: string;
  pricingContext?: ScanPricingContext;
  /** Source region recorded for Bedrock scans. */
  bedrockRegion?: string | null;
  durationMs?: number;
  finalResponse?: string;
  usage?: unknown;
  [key: string]: unknown;
}

export interface RepositoryFinding extends Pick<
  Finding,
  "findingId" | "occurrenceId" | "title" | "summary" | "severity"
> {
  scanId: string;
  targetId: string;
  status: "open" | "closed";
  confirmedInLatestScan: boolean;
  knownSince?: string;
  knownScanIds?: string[];
  matchedFindingIds?: string[];
  [key: string]: unknown;
}

export interface ScanResultOptions {
  manifest: ScanManifest;
  findings: FindingsDocument;
  review?: NonNullable<ScanManifest["scan"]["review"]>;
  coverage?: CoverageDocument;
  mode?: NonNullable<ScanManifest["scan"]["mode"]>;
  scanDir: string;
  threadId: string;
  turnResult: TurnResultMetadata;
  /** @internal Preserve the scan's program for subsequent workflow steps. */
  requestedCyberAccessProgram?: ScanSettings["cyberAccessProgram"];
  /** Saved cost. Explicit null means the saved estimate is incomplete. */
  recordedCost?: Readonly<ScanCost> | null;
  sarifPath?: string | null;
  threatModelPath?: string | null;
  repositoryFindings?: readonly RepositoryFinding[];
  ownerSuggestionsPath?: string;
  ownerSuggestionsError?: string;
}

export function deferredReviewCount(
  review: ScanResult["review"],
): number | undefined {
  const count = review["deferredCount"];
  return isSafeNonNegativeInteger(count) ? count : undefined;
}

function scanDetails({ mode, review, manifest, coverage }: ScanResultOptions) {
  mode ??= manifest.scan.mode ?? coverage?.mode;
  if (mode === undefined)
    throw new ContractValidationError(
      "Scan result requires a scan mode or legacy coverage.",
    );
  review ??= manifest.scan.review;
  if (review === undefined) {
    if (!coverage)
      throw new ContractValidationError(
        "Scan result requires review metadata or legacy coverage.",
      );
    review = {
      ...(Array.isArray(coverage.deferred)
        ? { deferredCount: coverage.deferred.length }
        : {}),
      excludedPaths: coverage.explicitExclusions.map((item) => item.pattern),
    };
  }
  return { mode, review };
}

/** Saved scan artifacts and any available usage estimates or follow-up results. */
export class ScanResult {
  public readonly mode: NonNullable<ScanManifest["scan"]["mode"]>;
  public readonly manifest: ScanManifest;
  public readonly findings: FindingsDocument;
  /** Path exclusions and the deferred review count, when recorded. */
  public readonly review: NonNullable<ScanManifest["scan"]["review"]>;
  public readonly scanDir: string;
  public readonly threadId: string;
  public readonly turnResult: Readonly<TurnResultMetadata>;
  /** @internal Also available when a durable workflow reuses a completed scan. */
  public requestedCyberAccessProgram?: ScanSettings["cyberAccessProgram"];
  /** Estimated model cost, or `null` when usage or pricing is unavailable. */
  public readonly cost: Readonly<ScanCost> | null;
  public readonly sarifPath: string | null;
  public readonly threatModelPath: string | null;
  public repositoryFindings: readonly RepositoryFinding[] | undefined;
  public ownerSuggestionsPath: string | undefined;
  public ownerSuggestionsError: string | undefined;

  public constructor(options: ScanResultOptions) {
    const { mode, review } = scanDetails(options);
    this.mode = mode;
    this.manifest = options.manifest;
    this.findings = options.findings;
    this.review = review;
    this.scanDir = options.scanDir;
    this.threadId = options.threadId;
    this.turnResult = options.turnResult;
    this.requestedCyberAccessProgram = options.requestedCyberAccessProgram;
    this.repositoryFindings = options.repositoryFindings;
    this.ownerSuggestionsPath = options.ownerSuggestionsPath;
    this.ownerSuggestionsError = options.ownerSuggestionsError;
    this.threatModelPath = options.threatModelPath ?? null;
    this.cost =
      options.recordedCost !== undefined
        ? options.recordedCost
        : estimateScanCost(
            options.turnResult.model,
            options.turnResult.usage,
            options.turnResult.pricingContext ??
              options.turnResult.bedrockRegion,
          );
    if (options.sarifPath !== undefined) {
      this.sarifPath = options.sarifPath;
    } else {
      const defaultSarifPath = join(
        options.scanDir,
        "exports",
        "results.sarif",
      );
      try {
        this.sarifPath = statSync(defaultSarifPath, {
          throwIfNoEntry: false,
        })?.isFile()
          ? defaultSarifPath
          : null;
      } catch {
        this.sarifPath = null;
      }
    }
  }

  /** The retained threat model, or `null` when the scan did not save one. */
  public get threatModel(): ThreatModel | null {
    return this.manifest.scan.threatModel ?? null;
  }

  /** Path to the generated Markdown report. */
  public get reportPath(): string {
    return join(this.scanDir, "report.md");
  }

  public get pluginVersion(): string {
    return this.manifest.scan.producer.version;
  }

  public get manifestPath(): string {
    return join(this.scanDir, "scan-manifest.json");
  }

  public get findingsPath(): string {
    return join(this.scanDir, "findings.json");
  }

  public get artifactsDir(): string {
    return join(this.scanDir, "artifacts");
  }

  public hasFindingsAtOrAbove(threshold: SeverityLevel): boolean {
    return this.findings.findings.some(atOrAboveSeverity(threshold));
  }

  public toJSON() {
    return {
      manifest: this.manifest,
      repositoryFindings: this.repositoryFindings,
      ...(this.ownerSuggestionsPath === undefined
        ? {}
        : { ownerSuggestionsPath: this.ownerSuggestionsPath }),
      ...(this.ownerSuggestionsError === undefined
        ? {}
        : { ownerSuggestionsError: this.ownerSuggestionsError }),
      findings: this.findings,
      review: this.review,
      scanDir: this.scanDir,
      threadId: this.threadId,
      reportPath: this.reportPath,
      threatModel: this.threatModel,
      threatModelPath: this.threatModelPath,
      artifactsDir: this.artifactsDir,
      sarifPath: this.sarifPath,
      cost: this.cost,
      turn: this.turnResult,
    };
  }
}

/** Fields emitted by ScanResult.toJSON(), without CLI-only warnings. */
export type ScanResultJSON = ReturnType<ScanResult["toJSON"]>;
