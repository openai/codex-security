import { readScannerJson } from "./scanner-import.js";
import { hash, randomUUID } from "node:crypto";
import {
  withPublicationLock as withImportLock,
  writeAtomicJson,
} from "./publication-state.js";
export { writeAtomicJson } from "./publication-state.js";
import { readFile, readdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { nullIfMissingFile } from "./targets.js";
import { isProxy } from "node:util/types";
import {
  continuumRowErrors,
  privateImportClient,
  privateJobVersions,
  type PrivateJobVersion,
  selectPrivateReport,
  type PrivateImportFormat,
  readPrivateCheckpoint,
  rejectedSourceRevision,
  parsePrivateCheckpoint,
  type PrivateImportContext,
  unsuccessfulJob,
  type PrivateImportJob,
} from "./private-finding-import.js";
import { readCloudCredentials } from "./cloud-publish.js";
import type { LocalExternalImportOptions } from "./external-findings-import.js";
import { armorCodeRepositoryUrl } from "./armorcode-findings.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";
import {
  tenableReportFormat,
  tenableSourceRepository,
} from "./tenable-findings.js";
import { crowdstrikeReportFormat } from "./crowdstrike-findings.js";
import { tenzaiReportFormat } from "./tenzai-findings.js";
import {
  guardianFindingId,
  guardianFindingRepository,
  guardianSelectionFormat,
} from "./semgrep-guardian-findings.js";
import { cloudBaseUrl, cloudFindingsUrl } from "./cloud-endpoint.js";
import { CodexSecurityError, errorMessage } from "./errors.js";
import {
  codexSecurityStateDirectory,
  validatePreparedOutputDir,
} from "./runtime.js";
import {
  EXTERNAL_FINDINGS_PROVIDERS,
  readExternalFindings,
  requireCloudReader,
  semgrepSarifRepositories,
  snykFileRepositories,
  type CloudFindingsReader,
} from "./external-findings-read.js";
import { canonicalJson, isRecord } from "./record.js";
import { notify } from "./value.js";
import { wizCsvRepositoryUrl } from "./wiz-csv.js";
import { isWizPackageFinding, wizFindingRepository } from "./wiz-findings.js";
import { getOpenGrepSourcePositions } from "./opengrep-findings.js";
import { dependabotRepository } from "./github-dependabot-findings.js";
import { retainedGitHubRepository } from "./github-findings.js";
import {
  normalizeSemgrepFindings,
  readSemgrepReport,
} from "./semgrep-findings.js";
import { normalizeSnykFile, snykRepositoryUrls } from "./snyk-findings.js";
import {
  type SnykIssuesFindings,
  isSnykRestFinding,
  isSnykRestFormat,
  snykRestImportRepository,
  snykRestRepositoryMatches,
} from "./snyk-rest-findings.js";
import {
  hasRetainedSemgrepScope,
  isSemgrepPlatformEvidence,
  isSemgrepPlatformFormat,
  semgrepPlatformFormat,
  semgrepPlatformFindingBinding,
  semgrepPlatformRepositoryReference,
  semgrepPlatformReportScope,
  submittedSemgrepPlatformId,
} from "./semgrep-platform-findings.js";
import {
  hostedRepositoryUrlKey,
  normalizeHostedGitRepositoryUrl,
} from "./hosted-git-repository.js";
import { trivyRemoteKey, trivyRepositoryUrl } from "./trivy-findings.js";
import { hostedRepositoryUrl } from "./hosted-scanner-http.js";
import { endorRepositoryUrls } from "./endor-findings.js";
import {
  blackDuckReportRepositories,
  projectedBlackDuckRepositoryUrl,
} from "./blackduck-findings.js";
import { checkmarxSelection } from "./checkmarx-repository.js";
import {
  checkRetainedContinuumPatches,
  continuumReportRepositories,
} from "./continuum-findings.js";
import { veracodeReportRepositories } from "./veracode-findings.js";
import { inspectorReportRepository } from "./inspector-findings.js";
import { sonarRepositoryUrls } from "./sonar-findings.js";
import {
  checkRetainedTrivyProvider,
  checkTrivyReportProvider,
  isTrivyReportHeader,
  retainedTrivyReport,
  trivyBatchSourceUrls,
  validateTrivyRepositoryUrl,
} from "./trivy-import.js";
import {
  NoPublishableFindingsError,
  reportForJson,
  snapshotSourceRepositories,
  type ExternalSourceRepository,
  snapshotImportOptions,
  cloneImportPreview,
  snapshotNormalizedFindings,
  type ExternalFindings,
} from "./external-findings.js";
import {
  canonicalNumber,
  SCANNER_IMPORT_MEDIA_TYPE,
  importResponseMediaType,
  cloudRepositoryUrlKey,
  validateImportRequest,
  validateExternalEvidence,
  validateExternalReport,
  validateImportReceipt,
  validateRepositories,
  validateSourceReports,
  validateSourceReport,
} from "./external-import-contract.js";
import type {
  FindingImportRequest,
  FindingImportReceipt,
  ImportRepository,
  Provider,
  SourceReportSummary,
} from "./external-import-models.js";

const MAX_REQUEST_BYTES = 5 * 1024 * 1024;

/** Source and destination for evidence already normalized to the Cloud contract. */
export interface NormalizedExternalPublicationOptions {
  repository: string;
  provider: FindingImportRequest["source"]["provider"];
  sourceKey: string;
  /** For Tenable, verify this declaration against the retained repository evidence. */
  sourceRepositoryUrl?: string;
  /** Full Inspector project ARNs mapped to independently verified repository URLs. */
  inspectorProjectMap?: ReadonlyMap<string, string>;
}

/** File readers accepted by the Cloud publisher. */
export interface ExternalPublicationOptions extends LocalExternalImportOptions {
  provider: CloudFindingsReader;
}

/** Optional transport, account, cancellation, and progress hooks. */
export interface ExternalPublicationDependencies {
  /** Independently verified source repositories supplied by the reader. */
  sourceRepositories?: readonly ExternalSourceRepository[];
  environment?: NodeJS.ProcessEnv;
  fetch?: (url: string, options: RequestInit) => Promise<Response>;
  credentials?: () => Promise<{ access_token: string; account_id: string }>;
  signal?: AbortSignal;
  onProgress?: (event: ExternalPublicationProgress) => void;
}

export interface ExternalPublicationProgress {
  phase:
    | "reading"
    | "discovering"
    | "preparing"
    | "waiting"
    | "uploading"
    | "verifying";
  completed: number;
  total?: number;
}

/** Counts describe acknowledged receipts, even when later transport or readback fails. */
export interface ExternalPublicationResult {
  cloudApiUrl: string;
  cloudUrl?: string;
  status: "complete" | "partial" | "interrupted";
  read: number;
  report?: ExternalFindings["report"];
  ready: number;
  excluded: ExternalFindings["excluded"];
  receipts: FindingImportReceipt[];
  counts: Required<FindingImportReceipt["counts"]>;
  failures: { source_finding_id: string; code: string; message: string }[];
  unacknowledged: number;
  verified: number;
  error?: string;
  savedSubmission?: string;
  /** Private jobs expose aggregate outcomes before assessment or publication. */
  privateJob?: PrivateImportJob;
}

/** Preserve accepted work in CLI JSON output when publication cannot finish. */
export class ExternalPublicationError extends CodexSecurityError {
  constructor(
    message: string,
    public readonly result: ExternalPublicationResult,
    cause: unknown,
  ) {
    super(message, { cause });
  }
}

interface SavedSubmission {
  format: 1;
  apiBaseUrl: string;
  nativeIds?: string[];
  accountId: string;
  trivyRepositoryUrl?: string;
  requests: FindingImportRequest[];
  receipts?: FindingImportReceipt[];
  repositorySeverities?: string[];
  semgrepPartialScopeDigest?: string;
  /** Catalog URL when this source selection was approved, before any repository rename. */
  approvedRepositoryUrl?: string;
  approvedRepositoryPlatform?: "other";
  inspectorProjectMapRequired?: true;
}

export interface ExternalPublicationPreview extends ExternalFindings {
  cloudApiUrl: string;
  cloudUrl?: string;
  accountId: string;
  destination: ImportRepository;
  source: FindingImportRequest["source"];
  resumed: boolean;
  requests: FindingImportRequest[];
  privateImport?: {
    format: PrivateImportFormat;
    contextVersion: string;
    sourceCheckpoint?: string;
    sha256: string;
    bytes: number;
    retryOfJobId?: string;
  };
}

/** Bind reviewed evidence to its account, repository, connector and destination version. */
export function cloudReviewDigest(
  preview: ExternalPublicationPreview,
  checkout: string,
  findings?: readonly { id: string; version: number }[],
) {
  return hash(
    "sha256",
    canonicalJson({
      checkout,
      api: preview.cloudApiUrl,
      account: preview.accountId,
      repository: preview.destination.id,
      connector: preview.destination.repo_connector_id,
      url: preview.destination.url,
      reset: preview.destination.reset_marker,
      source: preview.source,
      privateImport: preview.privateImport,
      ...(findings && { findings, excluded: preview.excluded }),
      items: preview.requests.flatMap((request) =>
        request.items.map((item) => [
          item.source_finding_id,
          item.expected_version,
          request.repository.environment_id,
          item.evidence,
        ]),
      ),
    }),
  );
}

/** A split CLI approval must refer to the revision shown by the dry run. */
export async function reviewContinuumPublication(
  preview: ExternalPublicationPreview,
  report: string,
  environment: NodeJS.ProcessEnv,
  dryRun: boolean,
  signal: AbortSignal,
) {
  if (preview.source.provider !== "continuum" || (preview.resumed && !dryRun))
    return;
  const state = externalPublicationStateDirectory(environment);
  const key = hash("sha256", report);
  const path = join(state, key + ".review.json");
  const saved = await readOptionalFile(path);
  const needsReview =
    !preview.resumed && preview.privateImport?.sourceCheckpoint !== undefined;
  if (!needsReview && saved === undefined) return;
  const digest = cloudReviewDigest(preview, report, []);
  if (dryRun)
    await withImportLock(state, key, signal, () =>
      needsReview ? writeAtomicJson(path, digest) : rm(path, { force: true }),
    );
  else if (saved !== JSON.stringify(digest))
    throw new CodexSecurityError(
      "No matching Continuum preview for this file, destination and source checkpoint. Run --dry-run --format json and review it before using --yes.",
    );
}

export interface PreparedExternalPublication {
  preview: ExternalPublicationPreview;
  publish(): Promise<ExternalPublicationResult>;
}

/** @internal Persist only the acknowledgements made by the selected Cloud destination. */
type RecordPublicationReceipts = (
  scope: Pick<
    ExternalPublicationPreview,
    "accountId" | "cloudApiUrl" | "destination" | "requests" | "findings"
  >,
  receipts: FindingImportReceipt[],
  privateJobId?: string,
) => Promise<void>;

/** @internal Keep a stored submission scoped to the finding versions that were approved. */
export interface WorkbenchPublication {
  checkout: string;
  findings: readonly { id: string; version: number }[];
  record: RecordPublicationReceipts;
}

type BeforeRetire = (result: ExternalPublicationResult) => Promise<void>;

// Limit read concurrency to avoid one network round trip per finding in series.
// Wait for the entire batch on failure so callers never outlive their read tasks.
async function readInBatches<T, U>(
  items: T[],
  read: (item: T) => Promise<U>,
): Promise<U[]> {
  const output: U[] = [];
  for (let start = 0; start < items.length; start += 4) {
    const batch = await Promise.allSettled(
      items.slice(start, start + 4).map(read),
    );
    for (const result of batch) {
      if (result.status === "rejected") throw result.reason;
      output.push(result.value);
    }
  }
  return output;
}

function matchesRepositoryEvidence(
  expected: ExternalFindings["findings"][number]["evidence"],
  stored: ExternalFindings["findings"][number]["evidence"],
): boolean {
  const storedWire = canonicalJson(stored);
  if (canonicalJson(expected) === storedWire) return true;
  // A repository can store a literal first-component colon with an explicit
  // relative prefix. Match only that spelling in typed locations and their manifests.
  const qualified = new Map<string, string>();
  const locations = expected.locations?.map((location, index) => {
    const { path } = location;
    const actual = stored.locations?.[index]?.path;
    if (actual !== `./${path}` || !/^[^/:\\@]+:[^/\\]/u.test(path))
      return location;
    qualified.set(path, actual);
    return { ...location, path: actual };
  });
  if (!qualified.size) return false;
  const packages = expected.packages?.map((item) => {
    const path = item.manifest_path && qualified.get(item.manifest_path);
    return path ? { ...item, manifest_path: path } : item;
  });
  return canonicalJson({ ...expected, locations, packages }) === storedWire;
}

function isCompleteUnscoredOpenGrepReport(report: ExternalFindings) {
  let rows = report.excluded.length;
  for (const { evidence } of report.findings) {
    const traces = evidence.source_data?.["results"];
    if (
      evidence.details?.scanner_origin !== "OpenGrep" ||
      evidence.severity !== "unknown" ||
      !Array.isArray(traces)
    )
      return false;
    rows += traces.length;
  }
  return rows === report.read;
}

function repositoryFindings(
  report: ExternalFindings,
  severities: readonly string[] | undefined,
) {
  return severities
    ? report.findings.filter(({ evidence }) =>
        severities.includes(evidence.severity),
      )
    : report.findings;
}

function repositorySelection(
  report: ExternalFindings,
  severities: readonly string[] | undefined,
  sourcePositions: PublicationSelection["sourcePositions"],
): ExternalFindings {
  const findings = repositoryFindings(report, severities);
  if (findings.length === report.findings.length) return report;
  const excluded = [...report.excluded];
  const skipped = new Set(excluded.map(({ position }) => position));
  function exclude(position: number, id: string | null, severity: string) {
    excluded.push({
      position,
      source_finding_id: id,
      reason: `The repository publisher does not accept severity ${JSON.stringify(severity)}. A local import or an available private inbox can retain this finding.`,
    });
  }
  // Serialized OpenGrep selections retain every trace but lose the reader's
  // position map. All these traces have unknown severity, so the remaining
  // source rows are provably excluded even when their individual IDs are lost.
  if (!sourcePositions && isCompleteUnscoredOpenGrepReport(report)) {
    const id =
      report.findings.length === 1
        ? report.findings[0]!.source_finding_id
        : null;
    for (let row = 1; row <= report.read; row++)
      if (!skipped.has(row)) exclude(row, id, "unknown");
  } else {
    const retained = new Set(findings);
    let position = 0;
    for (const finding of report.findings) {
      do {
        position++;
      } while (skipped.has(position));
      if (retained.has(finding)) continue;
      const { source_finding_id, evidence } = finding;
      for (const row of sourcePositions?.get(source_finding_id) ?? [position])
        exclude(row, source_finding_id, evidence.severity);
    }
  }
  return {
    ...report,
    findings,
    excluded: excluded.sort((a, b) => a.position - b.position),
  };
}

function sameSubmission(
  left: SavedSubmission,
  right: SavedSubmission,
): boolean {
  return (
    left.accountId === right.accountId &&
    left.trivyRepositoryUrl === right.trivyRepositoryUrl &&
    canonicalJson(left.requests) === canonicalJson(right.requests)
  );
}

function wireFinding({
  source_finding_id,
  evidence,
}: ExternalFindings["findings"][number]) {
  return { source_finding_id, evidence };
}

function submissionFindings(
  requests: readonly FindingImportRequest[],
): ExternalFindings["findings"] {
  return requests.flatMap((batch) => batch.items.map(wireFinding));
}

async function readOptionalFile(path: string): Promise<string | undefined> {
  return (await readFile(path, "utf8").catch(nullIfMissingFile)) ?? undefined;
}

export function externalPublicationStateDirectory(
  environment: NodeJS.ProcessEnv,
): string {
  return join(
    codexSecurityStateDirectory(environment),
    "external-finding-publications",
  );
}

function sourcePath(repository: ImportRepository): string {
  return `/repository_connectors/${encodeURIComponent(repository.repo_connector_id)}/repositories/${encodeURIComponent(repository.id)}/source_reports`;
}

class CloudImportError extends CodexSecurityError {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

function validatePublicationReceipt(
  value: unknown,
  batch: FindingImportRequest,
): FindingImportReceipt {
  const receipt = validateImportReceipt(value);
  const remaining = new Set(batch.items.map((item) => item.client_id));
  if (
    receipt.id !== batch.request_id ||
    canonicalJson(receipt.repository) !== canonicalJson(batch.repository) ||
    canonicalJson(receipt.source) !== canonicalJson(batch.source) ||
    receipt.item_count !== batch.items.length ||
    receipt.results.length !== batch.items.length ||
    receipt.results.some((item) => !remaining.delete(item.client_id))
  )
    throw new CodexSecurityError(
      "Cloud returned a receipt for a different publication.",
    );
  const actual = { created: 0, updated: 0, unchanged: 0, error: 0 };
  for (const result of receipt.results) {
    actual[result.outcome]++;
    if (result.outcome === "error") {
      if (
        !result.error ||
        result.source_report_id !== null ||
        result.observation_id !== null ||
        result.canonical_finding_id !== null ||
        result.version !== null
      )
        throw new CodexSecurityError(
          "Cloud returned inconsistent item error fields.",
        );
    } else if (
      result.error !== null ||
      !result.source_report_id ||
      !result.observation_id ||
      !result.canonical_finding_id ||
      result.version === null
    )
      throw new CodexSecurityError(
        "Cloud returned an incomplete saved finding.",
      );
  }
  if (canonicalJson(receipt.counts) !== canonicalJson(actual))
    throw new CodexSecurityError(
      "Cloud returned inconsistent publication counts.",
    );
  return receipt;
}

function acknowledgedReceipts({ receipts = [], requests }: SavedSubmission) {
  if (receipts.length > requests.length)
    throw new CodexSecurityError(
      "Saved publication has more receipts than requests.",
    );
  return receipts.map((receipt, index) =>
    validatePublicationReceipt(receipt, requests[index]!),
  );
}

type ResolvedPublicationInput = PublicationSelection & {
  recheckFileRepository?: (
    approvedUrl: string,
    platform?: "other",
  ) => Promise<unknown>;
};

type PreparePublicationInput =
  | ResolvedPublicationInput
  | ((destination: ImportRepository) => Promise<ResolvedPublicationInput>);

function hostedSourceReferences(
  readerSources: readonly ExternalSourceRepository[],
  url?: string,
  sourcePlatform?: string,
): readonly ExternalSourceRepository[] {
  // The catalog supplies a GitHub identity only when the reader has no SCM mapping.
  const sources =
    readerSources.length || !url
      ? readerSources
      : [{ url, platform: "github" as const }];
  return sourcePlatform === "other"
    ? sources.filter(({ platform }) => platform !== "github")
    : sources;
}

function checkFindingProvider(
  input: Pick<ExternalFindings, "findings" | "report">,
  provider: Provider,
): void {
  function checkFormat(format: unknown) {
    if (format === tenableReportFormat && provider !== "tenable")
      throw new CodexSecurityError(
        "Retained Tenable evidence requires the tenable provider.",
      );
    if (format === crowdstrikeReportFormat)
      requireCloudReader({ provider: "crowdstrike" });
    if (format === tenzaiReportFormat)
      requireCloudReader({ provider: "tenzai" });
    if (format === guardianSelectionFormat && provider !== "semgrep")
      throw new CodexSecurityError(
        "Use the semgrep provider for Guardian findings.",
      );
  }
  checkFormat(input.report?.["format"]);
  for (const { source_finding_id, evidence } of input.findings) {
    if (guardianFindingId.test(source_finding_id))
      checkFormat(guardianSelectionFormat);
    checkFormat(evidence.source_data?.["format"]);
  }
}

export async function prepareExternalPublication(
  path: string,
  options: ExternalPublicationOptions,
  dependencies: ExternalPublicationDependencies = {},
): Promise<PreparedExternalPublication> {
  const settings = snapshotImportOptions(options);
  requireCloudReader(settings);
  const readerSources = snapshotSourceRepositories(
    dependencies.sourceRepositories,
  );
  const provider = EXTERNAL_FINDINGS_PROVIDERS[settings.provider];
  let input: PreparePublicationInput;
  let fileRepositories: (() => readonly ExternalSourceRepository[]) | undefined;
  if (settings.provider === "semgrep" || settings.provider === "snyk") {
    const semgrep = settings.provider === "semgrep";
    const report = await (semgrep
      ? readSemgrepReport(path)
      : readScannerJson(path));
    const normalize = async (url?: string, platform?: "other") => {
      const references = hostedSourceReferences(
        readerSources,
        url,
        semgrep ? platform : undefined,
      );
      const semgrepOptions = {
        sourceRepositoryUrl: settings.sourceRepositoryUrl,
        sourceRepositories: references,
      };
      const findings = semgrep
        ? normalizeSemgrepFindings(report, semgrepOptions, "cloud")
        : await normalizeSnykFile(report, "cloud", references);
      return normalizedPublicationInput(findings, provider);
    };
    const hosted =
      isRecord(report) &&
      (semgrep
        ? isSemgrepPlatformFormat(report["format"]) ||
          report["format"] === guardianSelectionFormat
        : isSnykRestFormat(report["format"]));
    if (!semgrep && !hosted)
      fileRepositories = () => snykFileRepositories(report);
    input = hosted
      ? async (destination) => {
          try {
            const projection = await normalize(destination.url);
            if (!semgrep) return projection;
            return {
              ...projection,
              recheckFileRepository: async (approvedUrl, platform) => {
                if (platform === "other")
                  await normalize(approvedUrl, platform);
              },
            };
          } catch (error) {
            const project = report["project"];
            const candidate =
              report["sourceRepositoryUrl"] ??
              settings.sourceRepositoryUrl ??
              (semgrep && isRecord(project) ? project["url"] : undefined);
            if (typeof candidate !== "string" || candidate === destination.url)
              throw error;
            // A renamed repository can require its old spelling to identify the saved request.
            // Only an approved checkpoint can later authorize that spelling.
            const projection = await normalize(
              normalizeHostedGitRepositoryUrl(candidate, destination.url, true),
            );
            return {
              ...projection,
              recheckFileRepository: (approvedUrl, platform) => {
                if (approvedUrl === destination.url) throw error;
                return normalize(approvedUrl, platform);
              },
            };
          }
        }
      : await normalize();
  } else {
    const parsed = await readExternalFindings(path, settings);
    input = normalizedPublicationInput(parsed.findings, provider);
    if (
      provider === "endor" ||
      (provider === "continuum" && parsed.findings.report)
    )
      fileRepositories = () => parsed.sourceRepositories ?? [];
  }
  return preparePublicationInput(
    input,
    { ...settings, provider },
    dependencies,
    readerSources,
    undefined,
    settings.sourceRepositoryUrl,
    fileRepositories,
  );
}

/** Prepare normalized provider evidence without reading a vendor export. */
export async function prepareNormalizedExternalPublication(
  input: ExternalFindings,
  options: NormalizedExternalPublicationOptions,
  dependencies: ExternalPublicationDependencies = {},
): Promise<PreparedExternalPublication> {
  return prepareNormalizedPublication(input, options, dependencies);
}

/** @internal The workbench persists acknowledgements before a repository checkpoint is retired. */
export async function prepareNormalizedPublication(
  input: ExternalFindings,
  options: NormalizedExternalPublicationOptions,
  dependencies: ExternalPublicationDependencies,
  workbench?: WorkbenchPublication | "preview",
): Promise<PreparedExternalPublication> {
  const settings = snapshotImportOptions(options);
  requireCloudReader(settings);
  return preparePublicationInput(
    normalizedPublicationInput(input, settings.provider),
    settings,
    dependencies,
    snapshotSourceRepositories(dependencies.sourceRepositories),
    workbench,
    settings.provider === "tenable" ? settings.sourceRepositoryUrl : undefined,
  );
}

function cloudSourceKey(
  url: string,
  platform: ExternalSourceRepository["platform"],
) {
  return hostedRepositoryUrlKey(
    url,
    platform === "github",
    platform === "gitlab",
    "cloud",
  );
}

/** Verify every source in a hosted selection, including SDK inputs containing typed-only rows. */
function hostedRepositoryMatcher(
  input: ExternalFindings & Partial<SnykIssuesFindings>,
  provider: NormalizedExternalPublicationOptions["provider"],
  declaredUrl: string | undefined,
  destination: Pick<ImportRepository, "url">,
  readerSources: readonly ExternalSourceRepository[],
): { github: boolean; matches: (url: string) => boolean } | undefined {
  const references = hostedSourceReferences(
    readerSources,
    destination.url,
    input.sourceRepositoryPlatform,
  );
  if (provider === "snyk") {
    const declaredSource =
      input.sourceRepositoryUrl !== undefined ||
      input.sourceRepositoryPlatform !== undefined ||
      declaredUrl !== undefined ||
      readerSources.length > 0;
    const binding = snykRestImportRepository(
      input,
      provider,
      [
        ...readerSources.map(({ url }) => url),
        ...(declaredUrl === undefined ? [] : [declaredUrl]),
      ],
      references,
      undefined,
      declaredSource ? destination.url : undefined,
    );
    if (binding)
      return {
        github: binding.platform === "github",
        matches: (url) => snykRestRepositoryMatches(binding, url),
      };
  }
  if (provider !== "semgrep") return;

  const declared =
    input.sourceRepositoryUrl === undefined
      ? undefined
      : hostedRepositoryUrl(
          input.sourceRepositoryUrl,
          "Semgrep source repository",
        );
  const reportScope = semgrepPlatformReportScope(input, provider, references);
  const hasNativeSource =
    reportScope !== undefined ||
    input.findings.some((finding) =>
      isSemgrepPlatformEvidence(finding, provider),
    );
  const claims = new Set<string>();
  let original =
    input.report?.["format"] === guardianSelectionFormat
      ? declaredScannerRepositoryUrl(input.report["repositoryUrl"], "Guardian")
      : undefined;
  const nativeRows = [];
  for (const finding of input.findings) {
    const typed = finding.evidence.details?.repository?.url;
    if (typed) claims.add(typed);
    const guardian = guardianFindingRepository(finding, "cloud");
    if (guardian) {
      original ??= guardian;
      claims.add(guardian);
      continue;
    }
    const sarif = semgrepSarifRepositories(finding, hasNativeSource);
    for (const { url } of sarif)
      claims.add(hostedRepositoryUrl(url, "Semgrep source repository"));
    nativeRows.push({ finding, sarif });
  }
  for (const { finding, sarif } of nativeRows) {
    const native = semgrepPlatformFindingBinding(
      finding,
      provider,
      references,
      reportScope,
      [{ url: projectedBlackDuckRepositoryUrl(finding, "cloud") }, ...sarif],
      "cloud",
    )?.url;
    if (native) {
      original ??= native;
      claims.add(native);
    }
  }
  const source =
    original ??
    declared ??
    declaredUrl ??
    (readerSources.length || input.sourceRepositoryPlatform !== undefined
      ? destination.url
      : undefined);
  if (source === undefined) return;
  const { platform } = semgrepPlatformRepositoryReference(source, references);
  const expected = cloudSourceKey(source, platform);
  const matches = (url: string) => cloudSourceKey(url, platform) === expected;
  if (declared !== undefined) claims.add(declared);
  if (declaredUrl !== undefined) claims.add(declaredUrl);
  for (const reader of readerSources)
    claims.add(
      normalizeHostedGitRepositoryUrl(
        reader.url,
        source,
        reader.platform !== undefined,
      ),
    );
  for (const url of claims)
    if (!matches(hostedRepositoryUrl(url, "Semgrep source repository")))
      throw new CodexSecurityError(
        "The finding does not match the original Semgrep project repository.",
      );
  return { github: platform === "github", matches };
}

interface PublicationSelection {
  current: ExternalFindings;
  sourcePositions?: ReadonlyMap<string, readonly number[]>;
}

function ownData(value: unknown, key: string) {
  return isRecord(value) && !isProxy(value)
    ? (Object.getOwnPropertyDescriptor(value, key)?.value as unknown)
    : undefined;
}

function publicationIdentity(
  parsed: ExternalFindings,
  provider?: NormalizedExternalPublicationOptions["provider"],
) {
  // For Trivy and Tenable, the checked header binds the repository. Files
  // and normalized rows use the same checkpoint when their findings agree.
  if (
    parsed.report === undefined ||
    (provider === "trivy" && isTrivyReportHeader(parsed.report)) ||
    (provider === "tenable" && parsed.report["format"] === tenableReportFormat)
  )
    return parsed.findings;
  return { findings: parsed.findings, report: reportForJson(parsed.report) };
}

function validatePublicationFindings(parsed: ExternalFindings) {
  validateExternalReport(parsed.report);
  const ids = new Set<string>();
  for (const finding of parsed.findings) {
    const id = finding.source_finding_id;
    if (!id.trim() || id.includes("\0") || Buffer.byteLength(id) > 512)
      throw new CodexSecurityError(
        "Source finding id must contain 1–512 UTF-8 bytes and no NUL characters.",
      );
    if (ids.has(id))
      throw new CodexSecurityError(
        `Duplicate source finding id ${JSON.stringify(id)}.`,
      );
    ids.add(id);
    finding.evidence = validateExternalEvidence(finding.evidence);
  }
}

function normalizedPublicationInput(
  input: ExternalFindings & Partial<SnykIssuesFindings>,
  provider: NormalizedExternalPublicationOptions["provider"],
): PublicationSelection {
  const current = snapshotNormalizedFindings(
    input,
    undefined,
    "cloud",
    provider,
  );
  if (current.snykRestContext !== undefined) {
    if (provider !== "snyk")
      throw new CodexSecurityError(
        "Snyk REST evidence requires the snyk provider.",
      );
    if (!isSnykRestFormat(current.snykRestContext?.["format"]))
      throw new CodexSecurityError(
        "Expected a versioned Snyk REST report context.",
      );
  }
  const markedSemgrep =
    "sourceFormat" in current && isSemgrepPlatformFormat(current.sourceFormat);
  if (markedSemgrep && provider !== "semgrep")
    throw new CodexSecurityError(
      "Semgrep Platform evidence requires the semgrep provider.",
    );
  if (markedSemgrep || "semgrepPlatformScope" in current)
    semgrepPlatformReportScope(current, provider);
  validatePublicationFindings(current);
  checkFindingProvider(current, provider);
  return {
    current,
    sourcePositions: getOpenGrepSourcePositions(ownData(input, "findings")),
  };
}

// A normalized hosted input can omit native fields that the authenticated
// repository and the retained source response establish for each occurrence.
function hostedPublicationFindings(
  current: ExternalFindings & Partial<SnykIssuesFindings>,
  provider: Provider,
  destination: ImportRepository,
  readerSources: readonly ExternalSourceRepository[],
  nativeIdsByFinding: Map<string, string>,
): ExternalFindings {
  if (provider === "snyk") {
    const first = current.findings.find(isSnykRestFinding);
    if (!first && current.snykRestContext === undefined) return current;
    const url =
      current.snykRestContext?.["sourceRepositoryUrl"] ??
      current.sourceRepositoryUrl ??
      first?.evidence.source_data?.["sourceRepositoryUrl"];
    snykRestImportRepository(
      current,
      provider,
      [],
      hostedSourceReferences(
        readerSources,
        typeof url === "string" ? url : destination.url,
        current.sourceRepositoryPlatform,
      ),
      (finding, source) => {
        nativeIdsByFinding.set(
          finding.source_finding_id,
          finding.source_finding_id,
        );
        finding.evidence.source_data = source;
      },
    );
    return current;
  }
  if (provider !== "semgrep") return current;
  const first = current.findings.find((finding) =>
    isSemgrepPlatformEvidence(finding, provider),
  );
  if (!first) return current;
  const retained = first.evidence.source_data;
  const project = retained?.["project"];
  const url =
    current.sourceRepositoryUrl ??
    retained?.["sourceRepositoryUrl"] ??
    (isRecord(project) ? project["url"] : undefined);
  const references = hostedSourceReferences(
    readerSources,
    typeof url === "string"
      ? normalizeHostedGitRepositoryUrl(url, destination.url, true)
      : destination.url,
    current.sourceRepositoryPlatform,
  );
  const scope = semgrepPlatformReportScope(current, provider, references);
  const findings = current.findings.map((finding) => {
    if (!isSemgrepPlatformEvidence(finding, provider)) return finding;
    const data = finding.evidence.source_data;
    const original = isRecord(data?.["finding"]);
    const binding = semgrepPlatformFindingBinding(
      finding,
      provider,
      references,
      scope,
      undefined,
      "cloud",
    );
    if (binding?.nativeId)
      nativeIdsByFinding.set(finding.source_finding_id, binding.nativeId);
    return binding?.sourceData &&
      (original ||
        (data?.["format"] === semgrepPlatformFormat &&
          binding.sourceData["format"] !== semgrepPlatformFormat))
      ? {
          ...finding,
          evidence: {
            ...finding.evidence,
            ...binding.migration,
            source_data: binding.sourceData,
          },
        }
      : finding;
  });
  return { ...current, findings };
}

async function preparePublicationInput(
  supplied: PreparePublicationInput,
  options: NormalizedExternalPublicationOptions,
  dependencies: ExternalPublicationDependencies,
  readerSources: readonly ExternalSourceRepository[],
  workbench?: WorkbenchPublication | "preview",
  declaredUrl?: string,
  fileRepositories?: () => readonly ExternalSourceRepository[],
): Promise<PreparedExternalPublication> {
  const record = workbench !== "preview" && workbench?.record;
  function withReceipts(
    scope: ExternalPublicationPreview,
    prepared: {
      preview: ExternalPublicationPreview;
      publish(beforeRetire?: BeforeRetire): Promise<ExternalPublicationResult>;
    },
  ): PreparedExternalPublication {
    return {
      preview: prepared.preview,
      async publish() {
        if (!record) return prepared.publish();
        let recorded = false;
        const persist = async (result: ExternalPublicationResult) => {
          if (recorded) return;
          recorded = true;
          const job = result.privateJob;
          const privateJobId =
            job?.status === "completed" &&
            !result.counts.error &&
            !result.unacknowledged
              ? job.id
              : undefined;
          if (!privateJobId && !result.receipts.length) return;
          try {
            await record(scope, result.receipts, privateJobId);
          } catch (error) {
            throw new ExternalPublicationError(
              `Cloud returned receipts, but the workbench could not record them: ${errorMessage(error)}`,
              result,
              error,
            );
          }
        };
        let result: ExternalPublicationResult;
        try {
          result = await prepared.publish(persist);
        } catch (error) {
          if (error instanceof ExternalPublicationError)
            await persist(error.result);
          throw error;
        }
        await persist(result);
        return result;
      },
    };
  }
  const { inspectorProjectMap } = options;
  const progress = (event: ExternalPublicationProgress): void =>
    notify(() => dependencies.onProgress?.(event));
  if (
    !options.sourceKey.trim() ||
    options.sourceKey.includes("\0") ||
    Buffer.byteLength(options.sourceKey) > 512
  ) {
    throw new CodexSecurityError(
      "The source key must contain 1–512 UTF-8 bytes and no NUL characters. Use a stable scanner organization/project/branch namespace across imports.",
    );
  }
  const environment = dependencies.environment ?? process.env;
  dependencies.signal?.throwIfAborted();
  progress({ phase: "reading", completed: 0 });
  const trivyReportUrls =
    options.provider === "trivy" && typeof supplied !== "function"
      ? trivyBatchSourceUrls(
          supplied.current,
          supplied.current.findings.length > 0,
        )
      : undefined;
  if (trivyReportUrls) validateTrivyRepositoryUrl(options.repository);
  const catalogKey = trivyReportUrls
    ? (url: string) => cloudSourceKey(url, "github")
    : cloudRepositoryUrlKey;
  const state = externalPublicationStateDirectory(environment);
  function checkSelection(input: PublicationSelection) {
    const parsed = input.current;
    checkFindingProvider(parsed, options.provider);
    if (options.provider === "tenable" && parsed.findings.length)
      tenableSourceRepository(parsed, declaredUrl, readerSources, "cloud");
    checkTrivyReportProvider(options.provider, parsed.report);
    for (const finding of parsed.findings)
      checkRetainedTrivyProvider(options.provider, finding);
    if (!parsed.findings.length) throw new NoPublishableFindingsError(parsed);
  }
  if (typeof supplied !== "function") checkSelection(supplied);
  progress({ phase: "discovering", completed: 0 });
  const apiBaseUrl = cloudBaseUrl(environment);
  const cloudApiUrl = `${apiBaseUrl}/external`;
  // Validate the configured return destination before authentication or uploads.
  cloudFindingsUrl(environment, options.repository);
  const credentials = await (
    dependencies.credentials ??
    (() => readCloudCredentials(environment, dependencies.signal))
  )();
  let canStartJob = false;
  const legacyRepository = ["wiz", "endor", "snyk"].includes(options.provider);
  const legacyUnversionedJob =
    legacyRepository ||
    options.provider === "github" ||
    options.provider === "semgrep";
  let repositorySeverities: string[] | undefined;
  let importScope: "personal" | "workspace" | undefined;
  let importMedia: string | undefined;
  const jobVersionHeader = "Codex-Security-Private-Import-Job-Version";
  const providerJobVersion = privateJobVersions[options.provider];
  const requestedJobVersion = String(providerJobVersion ?? 2);
  let legacyJobVersion: PrivateJobVersion | undefined;
  function supportsPrivateProtocol(version = legacyJobVersion) {
    return (
      importMedia === SCANNER_IMPORT_MEDIA_TYPE ||
      legacyUnversionedJob ||
      version !== undefined
    );
  }
  async function request(
    endpoint: string,
    body?: FindingImportRequest,
  ): Promise<unknown> {
    dependencies.signal?.throwIfAborted();
    // Allow upload and response transport around the server's publication budget.
    const timeout = AbortSignal.timeout(body ? 60_000 : 30_000);
    const repositoryCatalog = endpoint.startsWith("/repositories?");
    const accept = repositoryCatalog
      ? `${SCANNER_IMPORT_MEDIA_TYPE}, application/json;q=0.9`
      : (importMedia ?? SCANNER_IMPORT_MEDIA_TYPE);
    const response = await (dependencies.fetch ?? globalThis.fetch)(
      `${cloudApiUrl}${endpoint}`,
      {
        method: body ? "POST" : "GET",
        headers: {
          Authorization: `Bearer ${credentials.access_token}`,
          "ChatGPT-Account-ID": credentials.account_id,
          Accept: accept,
          ...(repositoryCatalog && { [jobVersionHeader]: requestedJobVersion }),
          ...(body ? { "Content-Type": accept } : {}),
        },
        ...(body ? { body: JSON.stringify(body) } : {}),
        redirect: "error",
        signal: dependencies.signal
          ? AbortSignal.any([dependencies.signal, timeout])
          : timeout,
      },
    );
    if (!response.ok) {
      const payload = (await response.json().catch(() => null)) as {
        error?: { message?: string };
      } | null;
      const retryAfter = response.headers.get("Retry-After");
      const detail = payload?.error?.message ?? response.statusText;
      let message = `Cloud import failed (HTTP ${response.status}).`;
      if (detail) message += ` ${detail}`;
      if (repositoryCatalog && response.status === 404) {
        if (!/[.!?]$/u.test(message)) message += ".";
        message +=
          " Cloud import is not available for this account or deployment.";
      }
      if (retryAfter) message += ` Retry-After: ${retryAfter}.`;
      throw new CloudImportError(response.status, message);
    }
    if (repositoryCatalog) {
      const advertised = (header: string) =>
        response.headers
          .get(header)
          ?.split(",")
          .map((item) => item.trim());
      repositorySeverities = advertised(
        "Codex-Security-Repository-Import-Severities",
      );
      const privateProviders = advertised(
        "Codex-Security-Private-Import-Providers",
      );
      const media = importResponseMediaType(response);
      const declaredScope = response.headers.get("Codex-Security-Import-Scope");
      let scope = declaredScope;
      if (media === "application/json") {
        // Released catalogs advertise private providers only for workspace accounts.
        if (privateProviders) scope = "workspace";
        else if (repositorySeverities?.some(Boolean)) scope = "personal";
        else scope = null;
        if (declaredScope !== null && declaredScope !== scope) scope = null;
      }
      if (
        (media !== SCANNER_IMPORT_MEDIA_TYPE && media !== "application/json") ||
        (scope !== "personal" && scope !== "workspace") ||
        (importScope !== undefined &&
          (scope !== importScope || media !== importMedia))
      )
        throw new CodexSecurityError(
          "Cloud returned an invalid import scope or representation for this account.",
        );
      importScope = scope;
      importMedia = media;
      legacyJobVersion =
        media === "application/json" &&
        response.headers.get(jobVersionHeader) === requestedJobVersion
          ? providerJobVersion
          : undefined;
      canStartJob =
        supportsPrivateProtocol() &&
        (privateProviders?.includes(options.provider) ?? false);
    } else if (
      importMedia === SCANNER_IMPORT_MEDIA_TYPE &&
      importResponseMediaType(response) !== importMedia
    ) {
      throw new CodexSecurityError(
        "Cloud returned a different scanner import representation. Retry the approved selection.",
      );
    }
    return response.json();
  }
  async function discoverDestination(): Promise<ImportRepository> {
    const destinations: ImportRepository[] = [];
    let page: string | null = null;
    const seenPages = new Set<string>();
    do {
      const result = validateRepositories(
        await request(
          `/repositories?limit=20&repository=${encodeURIComponent(options.repository)}${page ? `&page=${encodeURIComponent(page)}` : ""}`,
        ),
      );
      destinations.push(
        ...result.data.filter(
          (item) =>
            item.id === options.repository ||
            catalogKey(item.url) === catalogKey(options.repository),
        ),
      );
      page = result.next;
      if (
        result.has_more !== (page !== null) ||
        (page !== null && seenPages.has(page))
      )
        throw new CodexSecurityError(
          "Cloud returned invalid repository pagination.",
        );
      if (page !== null) seenPages.add(page);
    } while (page !== null);
    if (destinations.length !== 1)
      throw new CodexSecurityError(
        destinations.length
          ? "The repository matches multiple connectors. Select an unambiguous Cloud repository."
          : "The destination repository is not available to this Cloud account. Copy its repository URL or ID from Codex Security Cloud and check that you are signed into the intended account.",
      );
    const destination = destinations[0]!;
    if (trivyReportUrls) validateTrivyRepositoryUrl(destination.url);
    return destination;
  }
  const destination = await discoverDestination();
  const deferred = typeof supplied === "function";
  const resolved = deferred ? await supplied(destination) : supplied;
  if (deferred) checkSelection(resolved);
  const report: ExternalFindings & Partial<SnykIssuesFindings> =
    resolved.current;
  const source = { provider: options.provider, source_key: options.sourceKey };
  // Only the earlier JSON API uses separate Sonar routes.
  const importPrefix =
    importMedia === "application/json" && source.provider === "sonar"
      ? "/v2"
      : "";
  const sourceReportsPath = importPrefix + sourcePath(destination);
  const hosted = options.provider === "snyk" || options.provider === "semgrep";
  const nativeIdsByFinding = new Map<string, string>();
  const parsed = hostedPublicationFindings(
    report,
    options.provider,
    destination,
    readerSources,
    nativeIdsByFinding,
  );
  const key = hash(
    "sha256",
    canonicalJson([
      "external-findings/2",
      apiBaseUrl,
      credentials.account_id,
      destination.id,
      destination.repo_connector_id,
      source,
      publicationIdentity(parsed, options.provider),
      ...(workbench === "preview"
        ? ["preview"]
        : workbench
          ? [workbench.checkout, workbench.findings]
          : []),
    ]),
  );
  const pendingPath = join(state, key + ".pending.json");
  const underPublishLock = <T>(operation: () => Promise<T>) =>
    withImportLock(state, key, dependencies.signal, operation);
  const removePending = () => rm(pendingPath, { force: true });
  const privateClient = privateImportClient(
    apiBaseUrl,
    credentials,
    dependencies.fetch ?? globalThis.fetch,
    dependencies.signal,
  );
  const scopedSemgrepReport =
    options.provider === "semgrep" &&
    "sourceFormat" in parsed &&
    isSemgrepPlatformFormat(parsed.sourceFormat);
  function wasReset(content: SavedSubmission) {
    return content.requests.some(
      ({ repository }) => repository.reset_marker !== destination.reset_marker,
    );
  }
  async function confirmReset() {
    // A newer pending request may have been written while the catalog response
    // was in flight. Confirm the reset after observing this immutable request.
    const confirmed = await discoverDestination();
    if (
      confirmed.id !== destination.id ||
      confirmed.repo_connector_id !== destination.repo_connector_id ||
      confirmed.reset_marker !== destination.reset_marker
    )
      throw new CodexSecurityError(
        "The repository changed while preparing this publication. Review the destination again.",
      );
  }
  function suppliedSemgrepScopeDigest() {
    const scope = semgrepPlatformReportScope(report, options.provider);
    return hash(
      "sha256",
      canonicalJson(
        scope?.format
          ? [
              scope.deployment,
              canonicalNumber(scope.projectId),
              scope.ref,
              scope.product,
            ]
          : null,
      ),
    );
  }
  const unsupportedCheckpoint =
    "This import has a pending request from another SDK version. Resume it with the original CLI and input before publishing this selection.";
  function readSaved(
    content: SavedSubmission | null | undefined,
  ): SavedSubmission {
    if (content?.format !== 1)
      throw new CodexSecurityError(unsupportedCheckpoint);
    if (
      content.apiBaseUrl !== apiBaseUrl ||
      content.accountId !== credentials.account_id ||
      !Array.isArray(content.requests) ||
      content.requests.length === 0
    )
      throw new Error("Saved import account or requests do not match.");
    content.requests = content.requests.map(validateImportRequest);
    const actual = submissionFindings(content.requests);
    for (const finding of actual)
      checkRetainedTrivyProvider(options.provider, finding);
    if (
      content.requests.some(
        (batch) =>
          batch.repository.id !== destination.id ||
          batch.repository.repo_connector_id !==
            destination.repo_connector_id ||
          canonicalJson(batch.source) !== canonicalJson(source),
      )
    )
      throw new Error("Saved import destination does not match.");
    checkFindingProvider({ ...parsed, findings: actual }, options.provider);
    const expected = repositoryFindings(parsed, content.repositorySeverities);
    if (canonicalJson(actual) !== canonicalJson(expected.map(wireFinding)))
      throw new CodexSecurityError(
        "Saved import evidence does not match the selected input.",
      );
    const scope = content.semgrepPartialScopeDigest;
    if (
      scope !== undefined &&
      !wasReset(content) &&
      scope !== suppliedSemgrepScopeDigest()
    )
      throw new CodexSecurityError(
        "The supplied Semgrep report scope does not match the approved request.",
      );
    return content;
  }
  async function readPending() {
    const bytes = await readOptionalFile(pendingPath);
    return bytes === undefined ? undefined : readSaved(JSON.parse(bytes));
  }
  // An older SDK may have used a different checkpoint key. Hosted selections
  // may also use different submitted IDs for the same native occurrence.
  const sourceLock =
    "source-" +
    hash(
      "sha256",
      canonicalJson([
        apiBaseUrl,
        credentials.account_id,
        destination.id,
        destination.repo_connector_id,
        source,
      ]),
    );
  await validatePreparedOutputDir(state, undefined, true).catch(
    nullIfMissingFile,
  );
  const saved = await readPending();
  const usePrivateImport = importScope === "workspace";
  // The original selection and request bytes govern a retry even if discovery changes.
  const severities = saved ? saved.repositorySeverities : repositorySeverities;
  const direct = usePrivateImport
    ? parsed
    : repositorySelection(parsed, severities, resolved.sourcePositions);
  const submittedIds = new Set(
    direct.findings.map((row) => row.source_finding_id),
  );
  const nativeIds = new Set<string>();
  for (const id of submittedIds) {
    const native = nativeIdsByFinding.get(id);
    if (native) nativeIds.add(native);
  }
  const overlaps = (id: string) => submittedIds.has(id) || nativeIds.has(id);
  const partialSemgrep =
    options.provider === "semgrep" &&
    parsed.findings.some(
      (row) =>
        !isSemgrepPlatformEvidence(row, "semgrep") &&
        (scopedSemgrepReport ||
          hasRetainedSemgrepScope(row.evidence.source_data?.["finding"])),
    );
  async function checkPendingSource() {
    const entries = await readdir(state, { withFileTypes: true }).catch(
      nullIfMissingFile,
    );
    for (const entry of entries ?? []) {
      if (
        !entry.isFile() ||
        !/^[a-f0-9]{64}\.pending\.json$/u.test(entry.name) ||
        entry.name === key + ".pending.json"
      )
        continue;
      const bytes = await readOptionalFile(join(state, entry.name));
      if (!bytes) continue;
      let prior;
      try {
        prior = JSON.parse(bytes);
      } catch {
        continue;
      }
      if (
        prior?.accountId !== credentials.account_id ||
        !Array.isArray(prior.requests) ||
        (prior.apiBaseUrl !== undefined && prior.apiBaseUrl !== apiBaseUrl) ||
        (prior.format === 1 &&
          (!hosted ||
            (!nativeIds.size &&
              !prior.nativeIds?.length &&
              !partialSemgrep &&
              prior.semgrepPartialScopeDigest === undefined)))
      )
        continue;
      const checkSemgrepAliases =
        source.provider === "semgrep" &&
        Array.isArray(prior.nativeIds) &&
        prior.nativeIds.some(overlaps);
      function overlapsSubmittedItem(
        item: FindingImportRequest["items"][number],
      ) {
        if (overlaps(item.source_finding_id)) return true;
        if (!checkSemgrepAliases) return false;
        // Older checkpoints could list aliases for excluded rows. Match the native
        // occurrence from the approved request before reserving a caller-supplied ID.
        const nativeId = submittedSemgrepPlatformId(item);
        return nativeId !== undefined && overlaps(nativeId);
      }
      if (
        prior.requests.some(
          (batch: FindingImportRequest) =>
            batch?.repository?.id === destination.id &&
            batch.repository.repo_connector_id ===
              destination.repo_connector_id &&
            batch.source?.provider === source.provider &&
            batch.source.source_key === source.source_key &&
            Array.isArray(batch.items) &&
            batch.items.some(overlapsSubmittedItem),
        )
      )
        throw new CodexSecurityError(
          prior.format === 1
            ? "This source has a pending hosted Cloud request for the same finding. Finish that approved request before changing its evidence."
            : unsupportedCheckpoint,
        );
    }
  }
  async function readCompletedPublication(requests: FindingImportRequest[]) {
    const bytes = await readOptionalFile(join(state, key + ".result.json"));
    if (bytes === undefined) return;
    const result = JSON.parse(bytes) as ExternalPublicationResult;
    if (
      (result.status === "complete" || result.status === "partial") &&
      result.receipts.length === requests.length &&
      result.receipts.every((r, i) => r.id === requests[i]!.request_id)
    )
      return {
        receipts: result.receipts.map((r, i) =>
          validatePublicationReceipt(r, requests[i]!),
        ),
        verified: result.verified,
      };
  }
  const privatePath = join(state, `${key}.private-import.json`);
  const readPrivate = async () =>
    parsePrivateCheckpoint(await readOptionalFile(privatePath));
  const privateSaved = await readPrivate();
  if ((usePrivateImport && saved) || (!usePrivateImport && privateSaved))
    throw new CodexSecurityError(
      "The saved import belongs to a different Cloud destination. Use the account and scope shown in its preview.",
    );
  if (!saved) await checkPendingSource();
  if (saved && wasReset(saved)) {
    await underPublishLock(async () => {
      const current = await readPending();
      if (current && sameSubmission(current, saved)) {
        await confirmReset();
        if (record && current.receipts?.length) {
          await record(
            {
              cloudApiUrl,
              accountId: credentials.account_id,
              destination,
              requests: current.requests,
              findings: [],
            },
            acknowledgedReceipts(current),
          );
        }
        await removePending();
      }
    });
    throw new CloudImportError(
      409,
      "The repository was reset after this submission. The saved request was retired without uploading. Review the destination and run the command again to approve a fresh publication.",
    );
  }
  if (saved?.inspectorProjectMapRequired && !inspectorProjectMap)
    throw new CodexSecurityError(
      "Supply the verified Inspector project binding again to resume.",
    );

  // Existing repository submissions keep their original request bodies and receipts.
  if (
    !usePrivateImport &&
    importMedia === "application/json" &&
    !legacyRepository &&
    source.provider !== "sonar"
  )
    throw new CodexSecurityError(
      "Repository import is unavailable for this provider on this Cloud deployment.",
    );
  if (
    usePrivateImport &&
    !canStartJob &&
    (!privateSaved || !supportsPrivateProtocol(privateSaved.jobApiVersion))
  )
    throw new CodexSecurityError(
      "Private findings import is unavailable for this account or provider.",
    );
  const scopedSource = source.provider === "continuum" ? source : undefined;
  async function preparePrivateAttempt() {
    if (source.source_key.trim() !== source.source_key)
      throw new CodexSecurityError(
        "A private source key cannot have leading or trailing whitespace.",
      );
    const context = await privateClient.context(scopedSource);
    const report = selectPrivateReport(
      parsed.findings,
      source.provider,
      context,
      privateSaved?.contextVersion === context.context_version
        ? privateSaved.format
        : undefined,
    );
    const binding = {
      format: report.format,
      apiBaseUrl,
      accountId: credentials.account_id,
      source,
      repository: {
        id: destination.id,
        repo_connector_id: destination.repo_connector_id,
      },
      sha256: report.digest,
      contextVersion: context.context_version,
    };
    return { context, report, binding };
  }
  function acceptsJob(
    context: PrivateImportContext,
    format: PrivateImportFormat,
  ) {
    return context.can_create_import_jobs && context.formats.includes(format);
  }
  // Use an earlier catalog URL only after the account, connector, repository,
  // inbox context and exact upload digest all match the immutable checkpoint.
  const privateAttempt = usePrivateImport
    ? await preparePrivateAttempt()
    : undefined;
  const previous =
    privateAttempt &&
    readPrivateCheckpoint(privateSaved, privateAttempt.binding);
  const reviewedRevision =
    scopedSource && privateAttempt?.context.source_checkpoint;
  const retryRowErrors =
    continuumRowErrors(previous?.receipt) &&
    reviewedRevision !== undefined &&
    reviewedRevision !== previous?.sourceCheckpoint;
  const retryOfJobId =
    (unsuccessfulJob(previous?.receipt) || retryRowErrors) &&
    canStartJob &&
    privateAttempt?.context.can_upload &&
    acceptsJob(privateAttempt.context, privateAttempt.report.format)
      ? previous?.jobId
      : undefined;
  const resumed = previous !== undefined && retryOfJobId === undefined;
  const privateApproval = resumed ? previous : undefined;
  const privateUrl = privateApproval?.approvedRepositoryUrl;
  const approvedPlatform =
    saved?.approvedRepositoryPlatform ??
    privateApproval?.approvedRepositoryPlatform;

  // The findings-only checkpoint key lets projected and native callers resume one immutable
  // request. Supplemental report claims are outside that digest and must still match its source.
  const approvedUrl =
    saved?.approvedRepositoryUrl ??
    saved?.trivyRepositoryUrl ??
    privateUrl ??
    destination.url;
  const sourceFor = (url: string, platform?: "other") =>
    hostedRepositoryMatcher(
      platform ? { ...report, sourceRepositoryPlatform: platform } : report,
      options.provider,
      declaredUrl,
      { url },
      readerSources,
    );
  if (
    readerSources.some(({ platform, url }) => {
      const source = normalizeHostedGitRepositoryUrl(
        url,
        approvedUrl,
        platform !== undefined,
      );
      return (
        cloudSourceKey(source, platform) !==
        cloudSourceKey(approvedUrl, platform)
      );
    })
  )
    throw new CodexSecurityError(
      "The reader's source repository does not match the selected Cloud repository.",
    );
  await resolved.recheckFileRepository?.(approvedUrl, approvedPlatform);
  const hostedSource = hosted
    ? sourceFor(approvedUrl, approvedPlatform)
    : undefined;
  const matchesHostedRepository = hostedSource?.matches;
  function requireApprovedSource(url: string, platform?: "other") {
    const binding =
      platform && hostedSource?.github
        ? sourceFor(url, platform)
        : hostedSource;
    if (binding && !binding.matches(url))
      throw new CodexSecurityError(
        "The source project does not match the selected Cloud repository.",
      );
  }
  requireApprovedSource(approvedUrl);

  const trivyTarget =
    saved?.trivyRepositoryUrl ?? privateUrl ?? destination.url;
  function requireTrivyRemote(url: string, id?: string) {
    if (trivyRemoteKey(url, trivyTarget) !== catalogKey(trivyTarget)) {
      const label =
        id === undefined ? "Source report" : `Finding ${JSON.stringify(id)}`;
      throw new CodexSecurityError(
        `${label} belongs to ${JSON.stringify(url)}, which does not match the selected Cloud repository ${JSON.stringify(trivyTarget)}. Verify the source repository mapping before publishing.`,
      );
    }
  }
  for (const url of trivyReportUrls ?? []) requireTrivyRemote(url);

  function checkRepositories(
    { findings, report }: Pick<ExternalFindings, "findings" | "report">,
    historical = Boolean(saved),
  ) {
    const { provider } = options;
    checkFindingProvider({ findings, report }, provider);
    if (provider === "tenable") {
      const source = tenableSourceRepository(
        { findings, report },
        declaredUrl,
        readerSources,
        "cloud",
      );
      if (catalogKey(source.url) !== catalogKey(approvedUrl))
        throw new CodexSecurityError(
          "Tenable's source repository does not match the selected Cloud repository.",
        );
    }
    checkTrivyReportProvider(provider, report);
    // A catalog casing or spelling change keeps the original source comparison target.
    const approved = hosted ? saved?.approvedRepositoryUrl : undefined;
    const sameCatalog =
      approved !== undefined &&
      cloudSourceKey(approved, "github") ===
        cloudSourceKey(destination.url, "github");
    const comparisonUrl = trivyReportUrls
      ? trivyTarget
      : sameCatalog
        ? approved
        : (privateUrl ?? destination.url);
    const guardianComparisonUrl =
      historical && approved !== undefined ? approved : comparisonUrl;
    const key = sameCatalog
      ? (url: string) =>
          cloudSourceKey(
            url,
            saved?.approvedRepositoryPlatform === "other"
              ? undefined
              : "github",
          )
      : catalogKey;
    function requireDestination(
      id: string,
      url: string | null | undefined,
      expectedUrl = comparisonUrl,
    ) {
      if (
        url &&
        (matchesHostedRepository
          ? !matchesHostedRepository(url) ||
            !matchesHostedRepository(expectedUrl)
          : key(url) !== key(expectedUrl))
      )
        throw new CodexSecurityError(
          `Finding ${JSON.stringify(id)} belongs to ${JSON.stringify(url)}, which does not match the selected Cloud repository ${JSON.stringify(destination.url)}. Verify the source repository mapping before publishing.`,
        );
    }
    if (provider === "armorcode")
      requireDestination("ArmorCode source", declaredUrl);
    if (report?.["format"] === guardianSelectionFormat)
      requireDestination(
        "Guardian source",
        declaredScannerRepositoryUrl(report["repositoryUrl"], "Guardian"),
        guardianComparisonUrl,
      );
    // An immutable retry may refer to an earlier repository name. Additional
    // file declarations outside its saved findings authorize no new writes.
    if (!historical)
      for (const { url } of fileRepositories?.() ?? [])
        requireDestination(
          "Source report",
          provider === "snyk"
            ? normalizeHostedGitRepositoryUrl(url, destination.url, true)
            : url,
        );
    // Historical checkpoints already fixed the provider and request bytes.
    // Recheck any projected source against the destination discovered for this retry.
    const checkNative = (...providers: (typeof provider)[]) =>
      !historical ||
      trivyReportUrls !== undefined ||
      providers.includes(provider);
    if (checkNative("sonar")) {
      for (const url of sonarRepositoryUrls(
        provider,
        findings,
        report,
        "cloud",
      ))
        requireDestination("Sonar source", url);
    }
    const checkmarx = checkmarxSelection(
      provider,
      findings,
      report,
      "cloud",
      historical,
    );
    requireDestination("Checkmarx source", checkmarx.reportUrl);
    const blackDuck = checkNative("blackduck")
      ? blackDuckReportRepositories(provider, findings, "cloud")
      : undefined;
    const checkmarxRepository = checkmarx.repositories();
    for (const [scanner, repositories] of [
      ["veracode", veracodeReportRepositories],
      ["continuum", continuumReportRepositories],
    ] as const) {
      if (!checkNative(scanner)) continue;
      for (const [id, source] of repositories(provider, findings, "cloud"))
        requireDestination(id, source.url);
    }
    if (checkNative("blackduck", "inspector", "veracode")) {
      const binding = inspectorReportRepository(
        provider,
        findings,
        "cloud",
        inspectorProjectMap,
      );
      if (binding) requireDestination(binding.findingId, binding.url);
    }
    const checkOnlyProjected = !checkNative(
      "armorcode",
      "blackduck",
      "inspector",
      "veracode",
      "checkmarx",
      "continuum",
      "sonar",
    );
    for (const finding of findings) {
      const { source_finding_id: id, evidence } = finding;
      // Resume only the exact bytes already approved under an older reader.
      if (provider === "continuum" && !historical)
        checkRetainedContinuumPatches(evidence.source_data);
      const guardian = guardianFindingRepository(finding, "cloud");
      if (guardian) {
        requireDestination(id, guardian, guardianComparisonUrl);
        requireDestination(
          id,
          evidence.details?.repository?.url,
          guardianComparisonUrl,
        );
      }
      checkRetainedTrivyProvider(provider, finding);
      if (trivyReportUrls) {
        const remote = trivyRepositoryUrl(
          retainedTrivyReport(finding),
          trivyTarget,
        );
        if (remote) requireTrivyRemote(remote, id);
      }
      const blackDuckUrl = blackDuck
        ? blackDuck.get(id)?.url
        : projectedBlackDuckRepositoryUrl(finding, "cloud");
      const hasProjection =
        !!blackDuckUrl || checkmarx.projections.has(finding);
      if (checkOnlyProjected && !hasProjection) continue;
      let urls = [
        blackDuckUrl,
        checkmarxRepository(finding)?.url,
        evidence.details?.repository?.url,
      ];
      if (provider === "armorcode") {
        urls.push(armorCodeRepositoryUrl(evidence.source_data, "cloud"));
      } else if (provider === "wiz") {
        const native =
          hasProjection ||
          (!historical && isWizPackageFinding(evidence.source_data));
        urls.push(
          native
            ? wizFindingRepository(evidence, "cloud")?.url
            : wizCsvRepositoryUrl(evidence),
        );
      } else if (provider === "snyk") {
        urls = urls.concat(
          snykRepositoryUrls(evidence.source_data, {
            cloudRepositoryUrl: destination.url,
          }),
        );
      } else if (provider === "endor") {
        urls = urls.concat(
          endorRepositoryUrls(
            evidence.source_data,
            !blackDuck && !blackDuckUrl,
          ),
        );
      } else if (provider === "github") {
        if (!historical) urls.push(retainedGitHubRepository(finding));
        urls.push(dependabotRepository(finding));
      }
      for (const url of urls) requireDestination(id, url);
    }
  }
  if (!saved) {
    for (const finding of parsed.findings) {
      if (
        options.provider !== "semgrep" &&
        isSemgrepPlatformEvidence(finding, options.provider)
      )
        throw new CodexSecurityError(
          "Semgrep Platform evidence requires the semgrep provider.",
        );
      if (options.provider !== "snyk" && isSnykRestFinding(finding))
        throw new CodexSecurityError(
          "Snyk REST evidence requires the snyk provider.",
        );
    }
  }
  if (!privateAttempt) checkRepositories(parsed);
  if (privateAttempt) {
    const client = privateClient;
    const { context, report, binding } = privateAttempt;
    function requireAccess(value: typeof context, saved: typeof previous) {
      if (
        !value.can_read ||
        (!saved && !canStartJob) ||
        (!saved?.jobId &&
          ((!saved?.fileId && !value.can_upload) ||
            !acceptsJob(value, report.format)))
      )
        throw new CodexSecurityError(
          "Private findings import is unavailable for this account or report format.",
        );
    }
    checkRepositories(parsed, resumed);
    requireAccess(context, previous);
    const sourceCheckpoint = privateApproval
      ? privateApproval.sourceCheckpoint
      : reviewedRevision;
    // The prior job is part of the review ID even after its retry starts.
    const priorJobId = retryOfJobId ?? privateApproval?.previousReceipt?.id;
    const privateImport = {
      format: report.format,
      contextVersion: binding.contextVersion,
      ...(sourceCheckpoint && { sourceCheckpoint }),
      sha256: report.digest,
      bytes: Buffer.byteLength(report.bytes),
      ...(priorJobId && { retryOfJobId: priorJobId }),
    };
    const preview: ExternalPublicationPreview = {
      ...parsed,
      cloudApiUrl: `${apiBaseUrl}/finding-imports`,
      accountId: credentials.account_id,
      destination,
      source,
      resumed,
      requests: [],
      privateImport,
    };
    return withReceipts(preview, {
      preview: structuredClone(preview),
      publish: () =>
        underPublishLock(async () => {
          const current = await client.context(scopedSource);
          if (current.context_version !== binding.contextVersion)
            throw new CodexSecurityError(
              "The private inbox changed. Run the command again to review the new destination.",
            );
          const stored = readPrivateCheckpoint(await readPrivate(), binding);
          if (previous && !stored)
            throw new CodexSecurityError(
              "The saved private import changed. Run the command again to preview this report.",
            );
          // Only a preview of this terminal job can start a new attempt.
          const retrying =
            retryOfJobId !== undefined && stored?.receipt?.id === retryOfJobId;
          const active = retrying ? undefined : stored;
          if (active && active.sourceCheckpoint !== sourceCheckpoint)
            throw new CodexSecurityError(
              "The saved source checkpoint changed. Preview this report again to resume.",
            );
          if (
            !active &&
            scopedSource &&
            current.source_checkpoint !== sourceCheckpoint
          )
            throw new CodexSecurityError(
              "The Continuum source checkpoint changed. Review a new preview before uploading.",
            );
          requireAccess(current, active);
          if (await readPending())
            throw new CodexSecurityError(
              "A repository submission is pending. Review its saved request before continuing.",
            );
          const checkpoint = active
            ? {
                ...active,
                jobApiVersion: active.jobApiVersion ?? legacyJobVersion,
              }
            : {
                ...binding,
                sourceCheckpoint,
                approvedRepositoryUrl: destination.url,
                approvedRepositoryPlatform:
                  hostedSource?.github === false
                    ? ("other" as const)
                    : undefined,
                uploadRequestId: randomUUID(),
                jobRequestId: randomUUID(),
                jobApiVersion: legacyJobVersion,
                fileId: undefined,
                jobId: undefined,
                receipt: undefined,
                previousReceipt: retrying ? stored?.receipt : undefined,
              };
          const result: ExternalPublicationResult = {
            cloudApiUrl: preview.cloudApiUrl,
            status: "interrupted",
            read: parsed.read,
            ready: parsed.findings.length,
            report: parsed.report,
            excluded: parsed.excluded,
            receipts: [],
            counts: { created: 0, updated: 0, unchanged: 0, error: 0 },
            failures: [],
            unacknowledged: parsed.findings.length,
            verified: 0,
          };
          function acknowledge(job: PrivateImportJob) {
            const { created, updated, unchanged, error } = job.counts;
            const processed = created + updated + unchanged + error;
            if (
              job.counts.discovered !== processed + job.counts.unprocessed ||
              job.counts.discovered > result.ready ||
              (job.status === "completed" &&
                (processed !== result.ready ||
                  job.counts.total !== result.ready))
            )
              throw new CodexSecurityError(
                "Cloud returned counts that do not match the selected report.",
              );
            result.privateJob = job;
            result.counts = { created, updated, unchanged, error };
            result.unacknowledged = result.ready - processed;
            result.status =
              job.status === "completed" && !error && !parsed.excluded.length
                ? "complete"
                : "partial";
            if (job.error) result.error = job.error.message;
            else delete result.error;
          }
          try {
            const savedReceipt =
              checkpoint.receipt ?? checkpoint.previousReceipt;
            if (savedReceipt) acknowledge(savedReceipt);
            if (!active || active.jobApiVersion !== checkpoint.jobApiVersion)
              await writeAtomicJson(privatePath, checkpoint);
            if (!checkpoint.fileId) {
              progress({ phase: "uploading", completed: 0 });
              checkpoint.fileId = await client.upload({
                requestId: checkpoint.uploadRequestId,
                contextVersion: binding.contextVersion,
                ...report,
                recovering: active !== undefined,
              });
              await writeAtomicJson(privatePath, checkpoint);
            }
            progress({ phase: "verifying", completed: 0 });
            const job = await client.job(
              {
                requestId: checkpoint.jobRequestId,
                contextVersion: binding.contextVersion,
                fileId: checkpoint.fileId,
                format: report.format,
                source,
                sourceCheckpoint: checkpoint.sourceCheckpoint,
                repository: binding.repository,
                jobId: checkpoint.jobId,
                apiVersion:
                  importMedia === SCANNER_IMPORT_MEDIA_TYPE
                    ? "current"
                    : (checkpoint.jobApiVersion ?? 1),
              },
              async (id) => {
                checkpoint.jobId = id;
                await writeAtomicJson(privatePath, checkpoint);
              },
            );
            acknowledge(job);
            checkpoint.jobId = job.id;
            checkpoint.receipt = job;
            await writeAtomicJson(privatePath, checkpoint);
            return result;
          } catch (error) {
            result.status = "interrupted";
            result.error =
              error instanceof Error ? error.message : String(error);
            if (
              sourceCheckpoint &&
              checkpoint.fileId &&
              !checkpoint.jobId &&
              rejectedSourceRevision(error)
            ) {
              const receipt = checkpoint.previousReceipt;
              if (receipt) {
                // Retire only the rejected attempt. The prior job may
                // already have accepted part of this selection.
                await writeAtomicJson(privatePath, {
                  ...checkpoint,
                  jobId: receipt.id,
                  jobRequestId: receipt.request_id,
                  fileId: receipt.input.file_id,
                  sourceCheckpoint: receipt.source_checkpoint ?? undefined,
                  receipt,
                  previousReceipt: undefined,
                });
              } else await rm(privatePath);
              result.error +=
                " The job was rejected. Review a new preview against the current inbox evidence before retrying.";
            } else result.savedSubmission = privatePath;
            throw new ExternalPublicationError(result.error, result, error);
          }
        }),
    });
  }

  if (!direct.findings.length) throw new NoPublishableFindingsError(direct);
  let requests = saved?.requests;
  if (!requests) {
    let preparedCount = 0;
    progress({
      phase: "preparing",
      completed: 0,
      total: direct.findings.length,
    });
    const previousReports = await readInBatches(
      direct.findings,
      async (finding): Promise<SourceReportSummary | undefined> => {
        const query = new URLSearchParams({
          provider: source.provider,
          source_key: source.source_key,
          source_finding_id: finding.source_finding_id,
          limit: "2",
        });
        const summaries = validateSourceReports(
          await request(`${sourceReportsPath}?${query}`),
        );
        if (summaries.has_more || summaries.data.length > 1)
          throw new CodexSecurityError(
            "Cloud returned more than one report for a source identity.",
          );
        const previous = summaries.data[0];
        if (
          previous &&
          (previous.source_finding_id !== finding.source_finding_id ||
            previous.source.provider !== source.provider ||
            previous.source.source_key !== source.source_key ||
            previous.repo_id !== destination.id ||
            previous.repo_connector_id !== destination.repo_connector_id)
        )
          throw new CodexSecurityError(
            "Cloud returned a different source identity.",
          );
        progress({
          phase: "preparing",
          completed: ++preparedCount,
          total: direct.findings.length,
        });
        return previous;
      },
    );
    requests = [];
    let current: FindingImportRequest | undefined;
    let currentBytes = 0;
    for (const [index, finding] of direct.findings.entries()) {
      const previous = previousReports[index];
      const environmentId =
        previous?.environment_id ?? destination.import_environment_id;
      if (environmentId == null)
        throw new CodexSecurityError(
          "Configure an authorized Cloud environment for this repository before importing findings.",
        );
      const item = {
        client_id: `item-${index + 1}`,
        source_finding_id: finding.source_finding_id,
        expected_version: previous?.version ?? 0,
        evidence: finding.evidence,
      };
      const itemBytes = Buffer.byteLength(JSON.stringify(item));
      if (
        current &&
        (current.repository.environment_id !== environmentId ||
          current.items.length === 100 ||
          currentBytes + 1 + itemBytes > MAX_REQUEST_BYTES)
      ) {
        requests.push(validateImportRequest(current));
        current = undefined;
      }
      if (!current) {
        current = {
          request_id: randomUUID(),
          repository: {
            id: destination.id,
            repo_connector_id: destination.repo_connector_id,
            environment_id: environmentId,
            reset_marker: destination.reset_marker,
          },
          source,
          items: [],
        };
        currentBytes = Buffer.byteLength(JSON.stringify(current));
      } else {
        currentBytes++;
      }
      current.items.push(item);
      currentBytes += itemBytes;
    }
    if (current) requests.push(validateImportRequest(current));
  }
  const submission: SavedSubmission = {
    format: 1,
    apiBaseUrl,
    nativeIds: nativeIds.size ? [...nativeIds] : undefined,
    accountId: credentials.account_id,
    ...(trivyReportUrls && { trivyRepositoryUrl: trivyTarget }),
    requests,
    receipts: saved?.receipts,
    repositorySeverities: severities,
    semgrepPartialScopeDigest:
      !saved && partialSemgrep
        ? suppliedSemgrepScopeDigest()
        : saved?.semgrepPartialScopeDigest,
    approvedRepositoryUrl:
      hosted || options.provider === "tenable" ? approvedUrl : undefined,
  };
  if (
    saved?.approvedRepositoryPlatform ||
    (hostedSource && !hostedSource.github)
  )
    submission.approvedRepositoryPlatform = "other";
  if (inspectorProjectMap) submission.inspectorProjectMapRequired = true;
  const preview: ExternalPublicationPreview = {
    ...direct,
    findings: submissionFindings(requests),
    cloudApiUrl,
    cloudUrl: cloudFindingsUrl(environment, destination.id),
    accountId: credentials.account_id,
    destination,
    source,
    resumed: saved !== undefined,
    requests,
  };
  return withReceipts(preview, {
    preview: cloneImportPreview(preview),
    async publish(beforeRetire) {
      progress({ phase: "waiting", completed: 0 });
      const result = (
        acknowledged: FindingImportReceipt[],
        verified: number,
      ): ExternalPublicationResult => {
        const counts = { created: 0, updated: 0, unchanged: 0, error: 0 };
        const failures: ExternalPublicationResult["failures"] = [];
        for (const [index, receipt] of acknowledged.entries()) {
          for (const outcome of Object.keys(counts) as (keyof typeof counts)[])
            counts[outcome] += receipt.counts[outcome] ?? 0;
          const ids = new Map(
            requests[index]!.items.map((item) => [
              item.client_id,
              item.source_finding_id,
            ]),
          );
          for (const item of receipt.results)
            if (item.error)
              failures.push({
                source_finding_id: ids.get(item.client_id)!,
                ...item.error,
              });
        }
        return {
          cloudApiUrl,
          cloudUrl: preview.cloudUrl,
          status:
            direct.excluded.length || counts.error ? "partial" : "complete",
          read: parsed.read,
          ...(parsed.report === undefined
            ? {}
            : snapshotNormalizedFindings({ report: parsed.report })),
          ready: direct.findings.length,
          excluded: direct.excluded,
          receipts: acknowledged,
          counts,
          failures,
          unacknowledged:
            direct.findings.length -
            Object.values(counts).reduce((sum, count) => sum + count, 0),
          verified,
        };
      };
      function interruptedPreview(
        message: string,
        cause?: unknown,
        savedSubmission?: string,
      ) {
        // The expected file is gone or another publisher owns the lock. Use only
        // the acknowledgements this caller saw when it prepared the request.
        return new ExternalPublicationError(
          message,
          {
            ...result(acknowledgedReceipts(submission), 0),
            status: "interrupted",
            error: message,
            ...(savedSubmission === undefined ? {} : { savedSubmission }),
          },
          cause,
        );
      }
      let acquired = false;
      return await underPublishLock(async () => {
        acquired = true;
        // Re-read under the lock to keep checkpoints from another publisher.
        let pending = await readPending().catch((error: unknown) => {
          if (!submission.receipts?.length) throw error;
          throw interruptedPreview(errorMessage(error), error);
        });
        if (!pending || !sameSubmission(pending, submission)) {
          const message = pending
            ? "Another publication prepared this input. Run the command again to review and resume that saved request."
            : "The saved publication changed after preview. Review its result before publishing again.";
          const completed = await readCompletedPublication(requests);
          if (completed) return result(completed.receipts, completed.verified);
          if (saved) throw interruptedPreview(message);
          if (pending) throw new CodexSecurityError(message);
          if ((await readOptionalFile(privatePath)) !== undefined)
            throw new CodexSecurityError(
              "A private import already owns this selection. Review its saved job before continuing.",
            );
        }
        const current = pending ?? submission;
        if (current.inspectorProjectMapRequired && !inspectorProjectMap)
          throw new CodexSecurityError(
            "Supply the verified Inspector project binding again to resume.",
          );
        const adoptProjectMap =
          submission.inspectorProjectMapRequired &&
          current.inspectorProjectMapRequired === undefined;
        if (adoptProjectMap) current.inspectorProjectMapRequired = true;
        if (current.approvedRepositoryUrl)
          requireApprovedSource(
            current.approvedRepositoryUrl,
            current.approvedRepositoryPlatform,
          );
        // A preview can pin the catalog URL. Tighten its SCM comparison only
        // once the caller confirms publication, including when resuming a request.
        const adoptStrictRepository =
          submission.approvedRepositoryPlatform === "other" &&
          !current.approvedRepositoryPlatform;
        if (adoptStrictRepository) current.approvedRepositoryPlatform = "other";
        const cached = (current.receipts ?? []).map(validateImportReceipt);
        if (cached.length > requests.length)
          throw new CodexSecurityError(
            "Saved publication has more receipts than requests.",
          );
        const acknowledged: FindingImportReceipt[] = [];
        let verified = 0;
        try {
          if (!pending) {
            const save = async () => {
              await checkPendingSource();
              await writeAtomicJson(pendingPath, current);
            };
            if (hosted)
              await withImportLock(
                state,
                sourceLock,
                dependencies.signal,
                save,
              );
            else await save();
            pending = current;
          } else if (adoptProjectMap || adoptStrictRepository) {
            await writeAtomicJson(pendingPath, current);
          }
          progress({
            phase: "uploading",
            completed: 0,
            total: direct.findings.length,
          });
          let acknowledgedCount = 0;
          for (const [batchIndex, batch] of requests.entries()) {
            const receipt = validatePublicationReceipt(
              cached[batchIndex] ??
                (await request(`${importPrefix}/finding_imports`, batch)),
              batch,
            );
            acknowledged.push(receipt);
            acknowledgedCount += receipt.item_count;
            progress({
              phase: "uploading",
              completed: acknowledgedCount,
              total: direct.findings.length,
            });
            if (batchIndex >= cached.length) {
              // Acknowledged batches must not consume another POST quota on retry.
              // Readback can still resume after this checkpoint without replaying writes.
              await writeAtomicJson(pendingPath, {
                ...current,
                receipts: acknowledged,
              });
            }
          }
          // Verify readable source records without mistaking a newer concurrent
          // observation for failure of the original, immutable import receipt.
          const readbacks = acknowledged.flatMap((receipt, batchIndex) => {
            const batch = requests[batchIndex]!;
            const batchItems = new Map(
              batch.items.map((item) => [item.client_id, item]),
            );
            return receipt.results
              .filter((item) => item.outcome !== "error")
              .map((item) => ({
                item,
                expected: batchItems.get(item.client_id)!,
                batch,
              }));
          });
          progress({
            phase: "verifying",
            completed: 0,
            total: readbacks.length,
          });
          await readInBatches(readbacks, async ({ item, expected, batch }) => {
            const report = validateSourceReport(
              await request(
                `${sourceReportsPath}/${encodeURIComponent(item.source_report_id!)}`,
              ),
            );
            if (
              report.id !== item.source_report_id ||
              report.canonical_finding_id !== item.canonical_finding_id ||
              report.version < item.version! ||
              (report.version === item.version &&
                (report.observation_id !== item.observation_id ||
                  !matchesRepositoryEvidence(
                    expected.evidence,
                    report.evidence,
                  ))) ||
              report.source_finding_id !== expected.source_finding_id ||
              report.repo_id !== destination.id ||
              report.repo_connector_id !== destination.repo_connector_id ||
              report.environment_id !== batch.repository.environment_id ||
              canonicalJson(report.source) !== canonicalJson(source)
            )
              throw new CodexSecurityError(
                "Cloud readback did not match the saved finding identity.",
              );
            progress({
              phase: "verifying",
              completed: ++verified,
              total: readbacks.length,
            });
          });
          const completed = result(acknowledged, verified);
          await writeAtomicJson(join(state, `${key}.result.json`), {
            ...completed,
            report: reportForJson(completed.report),
          });
          await beforeRetire?.(completed);
          await removePending();
          return completed;
        } catch (error) {
          if (error instanceof CloudImportError && error.status === 409) {
            try {
              await beforeRetire?.(result(acknowledged, verified));
              await removePending();
              pending = undefined;
            } catch (recordError) {
              // Keep acknowledged batches resumable when their receipts are not durable.
              error = recordError;
            }
          }
          const message = `${error instanceof Error ? error.message : String(error)} ${error instanceof CloudImportError && error.status === 409 ? "The old submission was retired. Rediscover and approve a fresh publication." : pending ? `Repeat the same command to resume the saved request. Saved submission: ${pendingPath}` : "No resumable request was saved. Correct the error and review the input before retrying."}`;
          throw new ExternalPublicationError(
            message,
            {
              ...result(acknowledged, verified),
              status: "interrupted",
              error: message,
              ...(pending ? { savedSubmission: pendingPath } : {}),
            },
            error,
          );
        }
      }).catch((error: unknown) => {
        if (acquired || !dependencies.signal?.aborted) throw error;
        const message = saved
          ? `Publication canceled while waiting. Repeat the same command to resume the saved request. Saved submission: ${pendingPath}`
          : "Publication canceled while waiting. No resumable request was saved by this invocation.";
        throw interruptedPreview(
          message,
          error,
          saved ? pendingPath : undefined,
        );
      });
    },
  });
}
