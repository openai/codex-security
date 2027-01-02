import { tenableSourceRepository } from "./tenable-findings.js";
import {
  checkNativeProvider,
  prepareCrowdStrikeCloudReport,
  type StoredFindingVersion,
} from "./external-findings-local.js";
import { readScannerJson } from "./scanner-import.js";
import { z } from "zod";
import { hash, randomUUID } from "node:crypto";
import {
  withPublicationLock as withImportLock,
  writeAtomicJson,
} from "./publication-state.js";
export { writeAtomicJson } from "./publication-state.js";
import { constants, readFile, readdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { abortable, nullIfMissingFile } from "./targets.js";
import { isDeepStrictEqual } from "node:util";
import { isProxy } from "node:util/types";
import {
  continuumRowErrors,
  privateImportClient,
  privateJobVersions,
  selectPrivateReport,
  type PrivateImportFormat,
  readPrivateCheckpoint,
  rejectedSourceRevision,
  parsePrivateCheckpoint,
  type PrivateImportContext,
  unsuccessfulJob,
  type PrivateImportJob,
} from "./private-finding-import.js";
import {
  readCloudCredentials,
  snapshotCloudCredentials,
  type CloudCredentials,
} from "./cloud-publish.js";
import type { LocalExternalImportOptions } from "./external-findings-import.js";
import { armorCodeRepositoryUrls } from "./armorcode-findings.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";
import {
  guardianFindingId,
  guardianFindingRepository,
  guardianSelectionFormat,
} from "./semgrep-guardian-findings.js";
import { cloudBaseUrl, cloudFindingsUrl } from "./cloud-endpoint.js";
import { CodexSecurityError, errorMessage } from "./errors.js";
import {
  codexSecurityStateDirectory,
  resolveWorkbenchStateDirectory,
  validatePreparedOutputDir,
} from "./runtime.js";
import {
  EXTERNAL_FINDINGS_PROVIDERS,
  fileSourceDeclaration,
  readExternalFindings,
  requireCloudReader,
  semgrepSarifRepositories,
  snykFileRepositories,
  type CloudFindingsReader,
} from "./external-findings-read.js";
import {
  asRecord,
  canonicalDigest,
  canonicalJson,
  canonicalNumber,
  isRecord,
} from "./record.js";
import { notify } from "./value.js";
import { isWizPackageFinding } from "./wiz-findings.js";
import { wizCsvRepositoryUrl, wizFindingRepository } from "./wiz-repository.js";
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
  sourcePositionCounter,
  validateSourceEnvelope,
  validateSourceRecords,
  cloneImportPreview,
  importSummary,
  identityProblem,
  requireIdentity,
  snapshotNormalizedFindings,
  type ExternalFinding,
  type ExternalFindings,
  type ExternalImportSummary,
} from "./external-findings.js";
import {
  isCloudImportProvider,
  cloudRepositoryUrlKey,
  validateImportRequest,
  scannerImportMediaType,
  checkScannerImportMedia,
  validateExternalEvidence,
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
} from "./external-import-models.js";

const MAX_REQUEST_BYTES = 5 * 1024 * 1024;

/** Source and destination for evidence already normalized to the Cloud contract. */
export interface NormalizedExternalPublicationOptions {
  repository: string;
  provider: Provider;
  sourceKey: string;
  /** Verified source repository URL for a CrowdStrike or Tenable report. */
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
  /** @internal The CLI's --yes cannot approve a different selection for a pending upload. */
  unattended?: boolean;
  /** Directory FCS scanned. Defaults to the working directory for file and SDK imports. */
  sourceCheckout?: string;
  /** Independently verified source repositories supplied by the reader. */
  sourceRepositories?: readonly ExternalSourceRepository[];
  environment?: NodeJS.ProcessEnv;
  fetch?: (url: string, options: RequestInit) => Promise<Response>;
  credentials?: () => Promise<CloudCredentials>;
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
export interface ExternalPublicationResult extends ExternalImportSummary {
  cloudApiUrl: string;
  cloudUrl?: string;
  status: "complete" | "partial" | "interrupted";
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

const savedMetadata = z.object({
  apiBaseUrl: z.string().optional(),
  accountId: z.string(),
  destinationUrl: z.string().optional(),
  trivyRepositoryUrl: z.string().min(1).optional(),
  // Match each receipt to its request under the publication lock.
  receipts: z.array(z.unknown()).optional(),
  repositorySeverities: z.array(z.string()).optional(),
  semgrepPartialScopeDigest: z.string().optional(),
  /** Catalog URL when this source selection was approved, before any repository rename. */
  approvedRepositoryUrl: z.string().min(1).optional(),
  approvedRepositoryPlatform: z.literal("other").optional(),
  inspectorProjectMapRequired: z.literal(true).optional(),
});

interface SavedSubmission extends z.infer<typeof savedMetadata> {
  requests: FindingImportRequest[];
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
  findings?: readonly StoredFindingVersion[],
) {
  return canonicalDigest({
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
  });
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
    "accountId" | "cloudApiUrl" | "destination" | "findings"
  >,
  receipts: AcknowledgedBatch[],
  privateJobId?: string,
) => Promise<void>;

/** @internal Keep a stored submission scoped to the finding versions that were approved. */
export interface WorkbenchPublication {
  checkout: string;
  verifyState: () => Promise<void>;
  findings: readonly StoredFindingVersion[];
  /** Original IDs by projected Cloud ID, for local exclusions and receipts. */
  localSourceIds: Map<string, string>;
  /** Verified grouped occurrences occupy multiple slots in stored selection order. */
  retainedTraceCounts: Map<string, number>;
  record: RecordPublicationReceipts;
}

type BeforeRetire = (
  result: ExternalPublicationResult,
  acknowledged: AcknowledgedBatch[],
) => Promise<void>;

type PublicationPlan = {
  preview: ExternalPublicationPreview;
  publish(beforeRetire?: BeforeRetire): Promise<ExternalPublicationResult>;
};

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
  expected: ExternalFinding["evidence"],
  stored: ExternalFinding["evidence"],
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
  localSourceIds?: ReadonlyMap<string, string>,
  retainedTraceCounts?: ReadonlyMap<string, number>,
): ExternalFindings {
  const findings = repositoryFindings(report, severities);
  if (findings.length === report.findings.length) return report;
  const excluded = [...report.excluded];
  const occupied = new Set<number>();
  // A caller can add typed findings to a native reader's selection. Reserve
  // the surviving native positions before assigning any new ones.
  if (
    sourcePositions &&
    report.findings.some((f) => !sourcePositions.has(f.source_finding_id))
  )
    for (const f of report.findings)
      for (const row of sourcePositions.get(f.source_finding_id) ?? [])
        occupied.add(row);
  const nextPosition = sourcePositionCounter(excluded, occupied);
  const order = retainedTraceCounts
    ? " (position in stored selection order)"
    : "";
  function exclude(position: number, id: string | null, severity: string) {
    excluded.push({
      position,
      source_finding_id: id && (localSourceIds?.get(id) ?? id),
      reason: `The repository publisher does not accept severity ${JSON.stringify(severity)}${order}. A local import or an available private inbox can retain this finding.`,
    });
  }
  // Serialized OpenGrep selections retain every trace but lose the reader's
  // position map. All these traces have unknown severity, so the remaining
  // source rows are provably excluded even when their individual IDs are lost.
  if (
    !sourcePositions &&
    !retainedTraceCounts &&
    isCompleteUnscoredOpenGrepReport(report)
  ) {
    const [only] = report.findings;
    const id =
      only && report.findings.length === 1 ? only.source_finding_id : null;
    for (let row = nextPosition(); row <= report.read; row = nextPosition())
      exclude(row, id, "unknown");
  } else {
    const retained = new Set(findings);
    for (const finding of report.findings) {
      const { source_finding_id, evidence } = finding;
      const positions = sourcePositions?.get(source_finding_id);
      const count =
        positions?.length ?? retainedTraceCounts?.get(source_finding_id) ?? 1;
      const rejected = !retained.has(finding);
      for (let i = 0; i < count; i++) {
        const position = positions?.[i] ?? nextPosition();
        if (rejected) exclude(position, source_finding_id, evidence.severity);
      }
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
    left.inspectorProjectMapRequired === right.inspectorProjectMapRequired &&
    canonicalJson(left.requests) === canonicalJson(right.requests)
  );
}

function wireFinding({ source_finding_id, evidence }: ExternalFinding) {
  return { source_finding_id, evidence };
}

// A pending batch owns each occurrence independently of its position,
// request boundaries and checkout-local IDs. Keep private evidence out of
// checkpoints by retaining only the digest of each normalized finding.
function findingDigest(finding: ExternalFinding) {
  return hash("sha256", canonicalJson(wireFinding(finding)));
}

function submissionFindings(
  requests: readonly FindingImportRequest[],
): ExternalFinding[] {
  return requests.flatMap((batch) => batch.items.map(wireFinding));
}

async function readOptionalFile(path: string): Promise<string | undefined> {
  return (await readFile(path, "utf8").catch(nullIfMissingFile)) ?? undefined;
}

// A different checkpoint may veto an unattended duplicate. It can never
// supply request IDs, receipts or approval for the current selection.
function pendingUpload(bytes: string, privateJob: boolean) {
  try {
    if (privateJob) {
      const saved = parsePrivateCheckpoint(bytes);
      if (!saved || saved.receipt) return;
      return {
        ...saved,
        destinationUrl: saved.approvedRepositoryUrl,
      };
    }
    const input = asRecord(JSON.parse(bytes));
    const batches = input?.["requests"];
    if (!Array.isArray(batches) || !savedMetadata.validate(input)) return;
    const requests = batches.map(validateImportRequest);
    const first = requests[0];
    if (!first) return;
    return {
      accountId: input.accountId,
      apiBaseUrl: input.apiBaseUrl,
      repository: first.repository,
      source: first.source,
      destinationUrl:
        input.destinationUrl ??
        input.approvedRepositoryUrl ??
        input.trivyRepositoryUrl,
      // Include acknowledged batches until verification retires the file.
      findingDigests: submissionFindings(requests).map(findingDigest),
    };
  } catch {
    // Unrelated malformed checkpoints are not approvals. The exact checkpoint
    // is always read and checked separately before replay.
    return;
  }
}

class PendingUploadError extends CodexSecurityError {
  constructor(otherAccount: boolean) {
    super(
      otherAccount
        ? "This upload is pending under another Cloud account. Switch back to resume it, or run without --yes to review and confirm a new upload."
        : "This upload is pending for a different selection. Resume it with the original checkout and input, or run without --yes to review and confirm a new upload.",
    );
  }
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

/** Match once by client ID. Results can arrive in a different order from the request. */
function matchPublicationReceipt(
  receipt: FindingImportReceipt,
  batch: FindingImportRequest,
) {
  const remaining = new Map(batch.items.map((item) => [item.client_id, item]));
  const mismatch = "Cloud returned a receipt for a different publication.";
  if (
    receipt.id !== batch.request_id ||
    canonicalJson(receipt.repository) !== canonicalJson(batch.repository) ||
    canonicalJson(receipt.source) !== canonicalJson(batch.source) ||
    receipt.item_count !== batch.items.length ||
    receipt.results.length !== batch.items.length
  )
    throw new CodexSecurityError(mismatch);
  const actual = { created: 0, updated: 0, unchanged: 0, error: 0 };
  const saved = [];
  const failures: ExternalPublicationResult["failures"] = [];
  for (const result of receipt.results) {
    const expected = remaining.get(result.client_id);
    if (!expected) throw new CodexSecurityError(mismatch);
    remaining.delete(result.client_id);
    const {
      outcome,
      error,
      source_report_id,
      observation_id,
      canonical_finding_id,
      version,
    } = result;
    actual[outcome]++;
    if (outcome === "error") {
      if (
        !error ||
        source_report_id !== null ||
        observation_id !== null ||
        canonical_finding_id !== null ||
        version !== null
      )
        throw new CodexSecurityError(
          "Cloud returned inconsistent item error fields.",
        );
      failures.push({
        source_finding_id: expected.source_finding_id,
        ...error,
      });
      continue;
    }
    if (
      error !== null ||
      !source_report_id ||
      !observation_id ||
      !canonical_finding_id ||
      version == null
    )
      throw new CodexSecurityError(
        "Cloud returned an incomplete saved finding.",
      );
    saved.push({
      expected,
      outcome,
      source_report_id,
      observation_id,
      canonical_finding_id,
      version,
      environmentId: batch.repository.environment_id,
    });
  }
  if (canonicalJson(receipt.counts) !== canonicalJson(actual))
    throw new CodexSecurityError(
      "Cloud returned inconsistent publication counts.",
    );
  return { receipt, saved, failures };
}

type AcknowledgedBatch = ReturnType<typeof matchPublicationReceipt>;

function acknowledgedReceipts(
  requests: FindingImportRequest[],
  receipts: unknown[] = [],
) {
  if (receipts.length > requests.length)
    throw new CodexSecurityError(
      "Saved publication has more receipts than requests.",
    );
  return receipts.map((receipt, index) =>
    matchPublicationReceipt(validateImportReceipt(receipt), requests[index]!),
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
  input: ExternalFindings,
  provider: Provider,
): void {
  function checkFormat(format: unknown) {
    checkNativeProvider(format, provider, "cloud");
    if (format === guardianSelectionFormat && provider !== "semgrep")
      throw new CodexSecurityError(
        "Use the semgrep provider for Guardian findings.",
      );
  }
  checkFormat(input.report?.["format"]);
  checkTrivyReportProvider(provider, input.report);
  for (const finding of input.findings) {
    if (guardianFindingId.test(finding.source_finding_id))
      checkFormat(guardianSelectionFormat);
    checkFormat(finding.evidence.source_data?.["format"]);
    checkRetainedTrivyProvider(provider, finding);
  }
}

/** @internal Capture the destination and login settings before file or workbench reads. */
export function publicationContext(
  dependencies: ExternalPublicationDependencies,
) {
  let onProgress: ExternalPublicationDependencies["onProgress"];
  notify(() => {
    onProgress = dependencies.onProgress?.bind(dependencies);
  });
  return {
    onProgress,
    unattended: dependencies.unattended,
    sourceRepositories: snapshotSourceRepositories(
      dependencies.sourceRepositories,
    ),
    sourceCheckout: dependencies.sourceCheckout,
    environment: { ...(dependencies.environment ?? process.env) },
    credentials: dependencies.credentials,
    fetch: dependencies.fetch ?? globalThis.fetch,
    signal: dependencies.signal,
  };
}

/** @internal Pin the private environment copy used for checkpoints and receipts. */
export async function bindPublicationState({
  environment,
  signal,
}: ReturnType<typeof publicationContext>) {
  const configured = codexSecurityStateDirectory(environment);
  const resolveState = () => resolveWorkbenchStateDirectory(configured);
  const selected = await abortable(resolveState, signal);
  environment["CODEX_SECURITY_STATE_DIR"] = selected.stateDirectory;
  return async () => {
    if (!isDeepStrictEqual(selected, await resolveState()))
      throw new CodexSecurityError(
        "The publication state directory changed after preview. Review the destination again.",
      );
  };
}

export async function prepareExternalPublication(
  path: string,
  options: ExternalPublicationOptions,
  dependencies: ExternalPublicationDependencies = {},
): Promise<PreparedExternalPublication> {
  const settings = snapshotImportOptions(options);
  requireCloudReader(settings);
  const context = publicationContext(dependencies);
  const { sourceRepositories: readerSources } = context;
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
      provider === "wiz" ||
      (provider === "continuum" && parsed.findings.report)
    )
      fileRepositories = () => parsed.sourceRepositories ?? [];
  }
  return preparePublicationInput(
    input,
    { ...settings, provider },
    context,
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
  if (!isCloudImportProvider(settings.provider))
    throw new CodexSecurityError("Unsupported Cloud import provider.");
  return preparePublicationInput(
    normalizedPublicationInput(input, settings.provider),
    settings,
    publicationContext(dependencies),
    workbench,
    settings.provider === "crowdstrike" || settings.provider === "tenable"
      ? settings.sourceRepositoryUrl
      : undefined,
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

function ownData(value: unknown, key: string): unknown {
  return isRecord(value) && !isProxy(value)
    ? Object.getOwnPropertyDescriptor(value, key)?.value
    : undefined;
}

function publicationIdentity(
  parsed: ExternalFindings,
  provider?: NormalizedExternalPublicationOptions["provider"],
) {
  // For Trivy, the independently checked header binds the repository. Files
  // and normalized rows use the same checkpoint when their findings agree.
  if (
    parsed.report === undefined ||
    (provider === "trivy" && isTrivyReportHeader(parsed.report))
  )
    return parsed.findings;
  return { findings: parsed.findings, report: reportForJson(parsed.report) };
}

function validatePublicationFindings(parsed: ExternalFindings) {
  const ids = new Set<string>();
  for (const finding of parsed.findings) {
    const id = finding.source_finding_id;
    requireIdentity(id, "Source finding id", "cloud");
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
  // A caller can reuse a preview as input. Discovery and the saved
  // checkpoint determine these fields anew for each publication.
  if ("privateImport" in current) delete current.privateImport;
  if ("cloudUrl" in current) delete current.cloudUrl;
  validateSourceEnvelope(current);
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
  validateSourceRecords(current, "reader");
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
    const data = finding.evidence.source_data;
    const original =
      isRecord(data?.["finding"]) &&
      isSemgrepPlatformEvidence(finding, provider);
    if (!original && data?.["format"] !== semgrepPlatformFormat) return finding;
    const binding = semgrepPlatformFindingBinding(
      finding,
      provider,
      references,
      scope,
      undefined,
      "cloud",
    );
    return binding?.sourceData &&
      (original || binding.sourceData["format"] !== semgrepPlatformFormat)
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

function withReceipts(
  { preview, publish }: PublicationPlan,
  record: RecordPublicationReceipts | undefined,
): PreparedExternalPublication {
  return {
    preview: cloneImportPreview(preview),
    async publish() {
      if (!record) return publish();
      let recorded = false;
      const persist = async (
        result: ExternalPublicationResult,
        acknowledged?: AcknowledgedBatch[],
      ) => {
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
          await record(
            preview,
            acknowledged ??
              acknowledgedReceipts(preview.requests, result.receipts),
            privateJobId,
          );
        } catch (error) {
          throw new ExternalPublicationError(
            `Cloud returned receipts, but the workbench could not record them: ${errorMessage(error)}`,
            result,
            error,
          );
        }
      };
      try {
        const result = await publish(persist);
        await persist(result);
        return result;
      } catch (error) {
        if (error instanceof ExternalPublicationError)
          await persist(error.result);
        throw error;
      }
    },
  };
}

async function preparePublicationInput(
  supplied: PreparePublicationInput,
  {
    provider,
    sourceKey,
    repository,
    inspectorProjectMap,
  }: NormalizedExternalPublicationOptions,
  context: ReturnType<typeof publicationContext>,
  workbench?: WorkbenchPublication | "preview",
  declaredUrl?: string,
  fileRepositories?: () => readonly ExternalSourceRepository[],
): Promise<PreparedExternalPublication> {
  const {
    sourceRepositories: readerSources,
    environment,
    credentials: getCredentials,
    signal,
    fetch,
  } = context;
  const fileSource = fileSourceDeclaration(provider, declaredUrl, "cloud");
  const stored = workbench === "preview" ? undefined : workbench;
  const record = stored?.record;
  function progress(
    phase: ExternalPublicationProgress["phase"],
    completed = 0,
    total?: number,
  ) {
    const event: ExternalPublicationProgress = { phase, completed };
    if (total !== undefined) event.total = total;
    notify(() => context.onProgress?.(event));
  }
  const problem = identityProblem(sourceKey, "cloud");
  if (problem)
    throw new CodexSecurityError(
      `The source key ${problem} Use a stable scanner organization/project/branch namespace across imports.`,
    );
  signal?.throwIfAborted();
  progress("reading");
  const trivyReportUrls =
    provider === "trivy" && typeof supplied !== "function"
      ? trivyBatchSourceUrls(
          supplied.current,
          supplied.current.findings.length > 0,
        )
      : undefined;
  if (trivyReportUrls) validateTrivyRepositoryUrl(repository);
  const catalogKey = trivyReportUrls
    ? (url: string) => cloudSourceKey(url, "github")
    : cloudRepositoryUrlKey;
  function requireFindings({ current }: PublicationSelection) {
    if (!current.findings.length) throw new NoPublishableFindingsError(current);
  }
  if (typeof supplied !== "function") requireFindings(supplied);
  const crowdstrike =
    provider === "crowdstrike" && typeof supplied !== "function"
      ? await prepareCrowdStrikeCloudReport(
          supplied.current,
          declaredUrl,
          readerSources,
          stored?.checkout ?? context.sourceCheckout ?? process.cwd(),
          context,
          stored?.localSourceIds,
        )
      : undefined;
  const tenable =
    provider === "tenable" && typeof supplied !== "function"
      ? tenableSourceRepository(
          "cloud",
          supplied.current,
          declaredUrl,
          readerSources,
        )
      : undefined;
  const verifiedSource = crowdstrike?.source ?? tenable;
  progress("discovering");
  const apiBaseUrl = cloudBaseUrl(environment);
  const cloudApiUrl = `${apiBaseUrl}/external`;
  // Validate the configured return destination before authentication or uploads.
  cloudFindingsUrl(environment, repository);
  const verifyState =
    stored?.verifyState ?? (await bindPublicationState(context));
  const state = externalPublicationStateDirectory(environment);
  const credentials =
    getCredentials == null
      ? await readCloudCredentials(environment, signal)
      : snapshotCloudCredentials(await getCredentials());
  const mediaType = scannerImportMediaType(provider);
  const jobVersionHeader = "Codex-Security-Private-Import-Job-Version";
  const providerJobVersion = privateJobVersions[provider];
  // Older services recognize an exact v2 request for AWS. Only ask for v3
  // when publishing a provider introduced by that contract.
  const requestedJobVersion = String(providerJobVersion ?? 2);
  // A previous batch, file upload or retry lookup can outlive the checkout.
  async function request(url: string, init: RequestInit) {
    if (init.method === "POST") await verifyState();
    return fetch(url, init);
  }
  async function sendRequest(
    endpoint: string,
    body?: FindingImportRequest,
  ): Promise<Response> {
    signal?.throwIfAborted();
    // Allow upload and response transport around the server's publication budget.
    const timeout = AbortSignal.timeout(body ? 60_000 : 30_000);
    const repositoryCatalog = endpoint.startsWith("/repositories?");
    const response = await request(`${cloudApiUrl}${endpoint}`, {
      method: body ? "POST" : "GET",
      headers: {
        Authorization: `Bearer ${credentials.access_token}`,
        "ChatGPT-Account-ID": credentials.account_id,
        Accept: mediaType,
        ...(repositoryCatalog
          ? { [jobVersionHeader]: requestedJobVersion }
          : {}),
        ...(body ? { "Content-Type": mediaType } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
      redirect: "error",
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    });
    if (!response.ok) {
      const payload = asRecord(await response.json().catch(() => undefined));
      const retryAfter = response.headers.get("Retry-After");
      const detail = asRecord(payload?.["error"])?.["message"];
      const reason = typeof detail === "string" ? detail : response.statusText;
      let message = `Cloud import failed (HTTP ${response.status}).`;
      if (reason) message += ` ${reason}`;
      if (repositoryCatalog && response.status === 404) {
        if (!/[.!?]$/u.test(message)) message += ".";
        message +=
          " Cloud import is not available for this account or deployment.";
      }
      if (retryAfter) message += ` Retry-After: ${retryAfter}.`;
      throw new CloudImportError(response.status, message);
    }
    checkScannerImportMedia(response, mediaType);
    return response;
  }
  async function requestJson(
    endpoint: string,
    body?: FindingImportRequest,
  ): Promise<unknown> {
    const response = await sendRequest(endpoint, body);
    return response.json();
  }

  type CatalogSettings = {
    importScope: "personal" | "workspace" | undefined;
    canStartJob: boolean;
    repositorySeverities: string[] | undefined;
    jobApiVersion: typeof providerJobVersion;
  };

  function readCatalogSettings(
    headers: Headers,
    previous?: CatalogSettings,
  ): CatalogSettings {
    const advertised = (header: string) =>
      headers
        .get(header)
        ?.split(",")
        .map((item) => item.trim());
    const canStartJob =
      advertised("Codex-Security-Private-Import-Providers")?.includes(
        provider,
      ) ?? false;
    let importScope: CatalogSettings["importScope"];
    if (mediaType !== "application/json") {
      // Pin the route across catalog pages and the final check before writing.
      const scope = headers.get("Codex-Security-Import-Scope");
      if (
        (scope !== "personal" && scope !== "workspace") ||
        (previous && scope !== previous.importScope)
      )
        throw new CodexSecurityError(
          "Cloud returned an invalid import scope for this account.",
        );
      if (
        previous?.importScope === "workspace" &&
        canStartJob !== previous.canStartJob
      )
        throw new CodexSecurityError(
          "Private import provider availability changed. Review the destination again.",
        );
      importScope = scope;
    }
    return {
      importScope,
      canStartJob,
      repositorySeverities: advertised(
        "Codex-Security-Repository-Import-Severities",
      ),
      jobApiVersion:
        headers.get(jobVersionHeader) === requestedJobVersion
          ? providerJobVersion
          : undefined,
    };
  }

  async function discoverDestination(previous?: CatalogSettings) {
    let settings = previous;
    const key = catalogKey(repository);
    let match: ImportRepository | undefined;
    let page: string | null = null;
    const seenPages = new Set<string>();
    do {
      const response = await sendRequest(
        `/repositories?limit=20&repository=${encodeURIComponent(repository)}${page ? `&page=${encodeURIComponent(page)}` : ""}`,
      );
      settings = readCatalogSettings(response.headers, settings);
      const result = validateRepositories(await response.json());
      for (const destination of result.data) {
        if (
          destination.id !== repository &&
          catalogKey(destination.url) !== key
        )
          continue;
        if (match)
          throw new CodexSecurityError(
            "The repository matches multiple connectors. Select an unambiguous Cloud repository.",
          );
        match = destination;
      }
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
    if (!match)
      throw new CodexSecurityError(
        "The destination repository is not available to this Cloud account. Copy its repository URL or ID from Codex Security Cloud and check that you are signed into the intended account.",
      );
    if (trivyReportUrls) validateTrivyRepositoryUrl(match.url);
    // Legacy JSON capabilities reflect the last page, even for an earlier match.
    return { destination: match, settings };
  }
  const { destination, settings } = await discoverDestination();
  const { importScope, canStartJob, repositorySeverities } = settings;
  const deferred = typeof supplied === "function";
  const resolved = deferred ? await supplied(destination) : supplied;
  if (deferred) requireFindings(resolved);
  const report: ExternalFindings & Partial<SnykIssuesFindings> =
    crowdstrike?.report ?? resolved.current;
  const source = { provider, source_key: sourceKey };
  const importPrefix = provider === "sonar" ? "/v2" : "";
  const sourceReportsPath = importPrefix + sourcePath(destination);
  const hosted = provider === "snyk" || provider === "semgrep";
  const parsed = hostedPublicationFindings(
    report,
    provider,
    destination,
    readerSources,
  );
  const key = canonicalDigest([
    "external-findings/2",
    apiBaseUrl,
    credentials.account_id,
    destination.id,
    destination.repo_connector_id,
    source,
    publicationIdentity(parsed, provider),
    ...(workbench === "preview"
      ? ["preview"]
      : workbench
        ? [workbench.checkout, workbench.findings]
        : []),
  ]);
  let selectedDigests: Set<string> | undefined;
  async function checkPendingUpload() {
    if (!context.unattended) return;
    const entries = await readdir(state, { withFileTypes: true }).catch(
      nullIfMissingFile,
    );
    for (const entry of entries ?? []) {
      const match = /^([a-f0-9]{64})\.(pending|private-import)\.json$/u.exec(
        entry.name,
      );
      if (!match || !entry.isFile() || match[1] === key) continue;
      const bytes = await readFile(join(state, entry.name), {
        encoding: "utf8",
        flag: constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0),
        signal,
      }).catch(nullIfMissingFile);
      if (bytes == null) continue;
      const saved = pendingUpload(bytes, match[2] === "private-import");
      if (
        !saved ||
        (saved.apiBaseUrl !== undefined && saved.apiBaseUrl !== apiBaseUrl) ||
        saved.source.provider !== source.provider ||
        saved.source.source_key !== source.source_key
      )
        continue;
      // A repository can have different catalog IDs across accounts. An
      // explicit ID cannot disambiguate an older checkpoint without a URL.
      const { repository: target, destinationUrl: url } = saved;
      if (
        target.id !== destination.id &&
        url &&
        catalogKey(url) !== catalogKey(destination.url)
      )
        continue;
      // Exact replay uses the original key and pins. Reject the entire new
      // selection on any overlap. Older private files contain only a single
      // report digest, so they cannot establish that a subset is disjoint.
      const selected = (selectedDigests ??= new Set(
        parsed.findings.map(findingDigest),
      ));
      if (
        !saved.findingDigests ||
        saved.findingDigests.some((digest) => selected.has(digest))
      )
        throw new PendingUploadError(
          saved.accountId !== credentials.account_id,
        );
    }
  }
  // Serialize discovery of competing submissions and the first durable
  // checkpoint. The exact selection lock still protects network retries.
  async function beginSubmission(path: string, value: unknown) {
    const lock = hash(
      "sha256",
      canonicalJson(["pending-accounts", apiBaseUrl, source]),
    );
    await withImportLock(state, lock, signal, async () => {
      await checkPendingUpload();
      await verifyState();
      await writeAtomicJson(path, value);
    });
  }
  const pendingPath = join(state, key + ".pending.json");
  const underPublishLock = async <T>(operation: () => Promise<T>) => {
    await verifyState();
    // Either lock can outlive the checkout or state directory we reviewed.
    return withImportLock(state, key, signal, async () => {
      await verifyState();
      return operation();
    });
  };
  const removePending = () => rm(pendingPath, { force: true });
  const privateClient = privateImportClient(
    apiBaseUrl,
    credentials,
    request,
    signal,
  );
  const scopedSemgrepReport =
    provider === "semgrep" &&
    "sourceFormat" in parsed &&
    isSemgrepPlatformFormat(parsed.sourceFormat);
  function wasReset(content: SavedSubmission) {
    return content.requests.some(
      ({ repository }) => repository.reset_marker !== destination.reset_marker,
    );
  }
  async function confirmDestination() {
    const { destination: confirmed, settings: confirmedSettings } =
      await discoverDestination(settings);
    if (
      confirmed.id !== destination.id ||
      confirmed.repo_connector_id !== destination.repo_connector_id ||
      confirmed.reset_marker !== destination.reset_marker ||
      (importScope &&
        catalogKey(confirmed.url) !== catalogKey(destination.url)) ||
      (importScope === "personal" &&
        confirmed.import_environment_id !== destination.import_environment_id)
    )
      throw new CodexSecurityError(
        "The repository changed while preparing this publication. Review the destination again.",
      );
    return confirmedSettings;
  }
  function suppliedSemgrepScopeDigest() {
    const scope = semgrepPlatformReportScope(report, provider);
    return canonicalDigest(
      scope?.format
        ? [
            scope.deployment,
            canonicalNumber(scope.projectId),
            scope.ref,
            scope.product,
          ]
        : null,
    );
  }
  function readSaved(input: unknown): SavedSubmission {
    if (
      !isRecord(input) ||
      input["accountId"] !== credentials.account_id ||
      (input["apiBaseUrl"] !== undefined &&
        input["apiBaseUrl"] !== apiBaseUrl) ||
      !Array.isArray(input["requests"]) ||
      input["requests"].length === 0
    )
      throw new Error("Saved import account or requests do not match.");
    const requests = input["requests"].map(validateImportRequest);
    const actual = submissionFindings(requests);
    if (
      requests.some(
        (batch) =>
          batch.repository.id !== destination.id ||
          batch.repository.repo_connector_id !==
            destination.repo_connector_id ||
          canonicalJson(batch.source) !== canonicalJson(source),
      )
    )
      throw new Error("Saved import destination does not match.");
    checkFindingProvider({ ...parsed, findings: actual }, provider);
    if (!savedMetadata.validate(input))
      throw new CodexSecurityError(
        savedMetadata.shape.repositorySeverities.validate(
          input["repositorySeverities"],
        )
          ? "Saved publication metadata is invalid."
          : "Saved repository severities must be an array of strings.",
      );
    const content = { ...input, requests };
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
  async function readCompletedPublication(requests: FindingImportRequest[]) {
    const bytes = await readOptionalFile(join(state, key + ".result.json"));
    if (bytes === undefined) return;
    const result = asRecord(JSON.parse(bytes));
    const receipts = result?.["receipts"];
    if (
      (result?.["status"] !== "complete" && result?.["status"] !== "partial") ||
      !Array.isArray(receipts) ||
      receipts.length !== requests.length ||
      !requests.every(
        ({ request_id }, i) => asRecord(receipts[i])?.["id"] === request_id,
      )
    )
      return;
    const acknowledged = acknowledgedReceipts(requests, receipts);
    // Completed submissions verified every saved item. Never replay an arbitrary count.
    const verified = acknowledged.reduce(
      (n, batch) => n + batch.saved.length,
      0,
    );
    if (result["verified"] === verified) return { acknowledged, verified };
  }
  await validatePreparedOutputDir(state, undefined, true).catch(
    nullIfMissingFile,
  );
  const saved = await readPending();
  if (saved && wasReset(saved)) {
    await underPublishLock(async () => {
      const current = await readPending();
      if (current && sameSubmission(current, saved)) {
        // A newer pending request may have been written during discovery.
        await confirmDestination();
        if (record && current.receipts?.length) {
          await record(
            {
              cloudApiUrl,
              accountId: credentials.account_id,
              destination,
              findings: [],
            },
            acknowledgedReceipts(current.requests, current.receipts),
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
  const privatePath = join(state, `${key}.private-import.json`);
  const readPrivate = async () =>
    parsePrivateCheckpoint(await readOptionalFile(privatePath));
  const privateSaved = await readPrivate();
  if (!saved && !privateSaved) await checkPendingUpload();
  if (
    (importScope === "workspace" && saved) ||
    (importScope === "personal" && privateSaved)
  )
    throw new CodexSecurityError(
      "The saved submission belongs to a different import scope.",
    );
  // Only a job ID permits readback without a new file or job submission.
  if (importScope === "workspace" && !canStartJob && !privateSaved?.jobId)
    throw new CodexSecurityError(
      "Private findings import is unavailable for this account or provider.",
    );
  const usePrivateImport = importScope
    ? importScope === "workspace"
    : !saved && (canStartJob || privateSaved !== undefined);
  const scopedSource = provider === "continuum" ? source : undefined;
  async function preparePrivateAttempt() {
    if (sourceKey.trim() !== sourceKey)
      throw new CodexSecurityError(
        "A private source key cannot have leading or trailing whitespace.",
      );
    const context = await privateClient.context(scopedSource);
    const report = selectPrivateReport(
      parsed.findings,
      provider,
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
      provider,
      declaredUrl,
      { url },
      readerSources,
    );
  if (
    readerSources.some(({ platform, url }) => {
      // Stored Tenable URLs on custom hosts have no local SCM hint.
      if (tenable && platform === undefined)
        return catalogKey(url) !== catalogKey(approvedUrl);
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
    historical = saved !== undefined,
  ) {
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
    const key = sameCatalog
      ? (url: string) =>
          cloudSourceKey(
            url,
            saved?.approvedRepositoryPlatform === "other"
              ? undefined
              : "github",
          )
      : catalogKey;
    function requireDestination(id: string, url: string | null | undefined) {
      if (
        url &&
        (matchesHostedRepository
          ? !matchesHostedRepository(url) ||
            !matchesHostedRepository(comparisonUrl)
          : key(url) !== key(comparisonUrl))
      )
        throw new CodexSecurityError(
          `Finding ${JSON.stringify(id)} belongs to ${JSON.stringify(url)}, which does not match the selected Cloud repository ${JSON.stringify(destination.url)}. Verify the source repository mapping before publishing.`,
        );
    }
    if (
      verifiedSource &&
      catalogKey(verifiedSource.url) !== catalogKey(approvedUrl)
    )
      throw new CodexSecurityError(
        "The source repository does not match the selected Cloud repository.",
      );
    if (provider === "armorcode")
      requireDestination("ArmorCode source", declaredUrl);
    requireDestination("Declared source", fileSource);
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
        urls.push(...armorCodeRepositoryUrls(evidence.source_data, "cloud"));
      } else if (provider === "wiz") {
        const native =
          hasProjection ||
          (!historical && isWizPackageFinding(evidence.source_data));
        urls.push(
          native
            ? wizFindingRepository(evidence)?.url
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
        provider !== "semgrep" &&
        isSemgrepPlatformEvidence(finding, provider)
      )
        throw new CodexSecurityError(
          "Semgrep Platform evidence requires the semgrep provider.",
        );
      if (provider !== "snyk" && isSnykRestFinding(finding))
        throw new CodexSecurityError(
          "Snyk REST evidence requires the snyk provider.",
        );
    }
  }
  const plan = privateAttempt
    ? preparePrivatePlan(privateAttempt)
    : await prepareRepositoryPlan();
  return withReceipts(plan, record);

  function preparePrivatePlan({
    context,
    report,
    binding,
  }: Awaited<ReturnType<typeof preparePrivateAttempt>>): PublicationPlan {
    function requireAccess(value: typeof context, saved: typeof previous) {
      if (
        !value.can_read ||
        (!canStartJob &&
          (!saved || (importScope === "workspace" && !saved.jobId))) ||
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
    const preview = {
      ...parsed,
      cloudApiUrl: `${apiBaseUrl}/finding-imports`,
      accountId: credentials.account_id,
      destination,
      source,
      resumed,
      requests: [],
      privateImport,
    };
    return {
      preview,
      publish: () =>
        underPublishLock(async () => {
          const current = await privateClient.context(scopedSource);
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
          const currentSettings =
            importScope && !active?.jobId
              ? await confirmDestination()
              : settings;
          const checkpoint = active ?? {
            ...binding,
            findingDigests: parsed.findings.map(findingDigest),
            sourceCheckpoint,
            approvedRepositoryUrl: destination.url,
            approvedRepositoryPlatform:
              hostedSource?.github === false ? ("other" as const) : undefined,
            uploadRequestId: randomUUID(),
            jobRequestId: randomUUID(),
            jobApiVersion: retrying
              ? stored?.jobApiVersion
              : currentSettings.jobApiVersion,
            fileId: undefined,
            jobId: undefined,
            receipt: undefined,
            previousReceipt: retrying ? stored?.receipt : undefined,
          };
          const result: ExternalPublicationResult = {
            cloudApiUrl: preview.cloudApiUrl,
            status: "interrupted",
            ...importSummary(parsed),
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
            if (!active) await beginSubmission(privatePath, checkpoint);
            if (!checkpoint.fileId) {
              progress("uploading");
              checkpoint.fileId = await privateClient.upload({
                requestId: checkpoint.uploadRequestId,
                contextVersion: binding.contextVersion,
                ...report,
                recovering: active !== undefined,
              });
              await writeAtomicJson(privatePath, checkpoint);
            }
            progress("verifying");
            const job = await privateClient.job(
              {
                requestId: checkpoint.jobRequestId,
                contextVersion: binding.contextVersion,
                fileId: checkpoint.fileId,
                format: report.format,
                source,
                sourceCheckpoint: checkpoint.sourceCheckpoint,
                repository: binding.repository,
                jobId: checkpoint.jobId,
                jobApiVersion: checkpoint.jobApiVersion,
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
            if (error instanceof PendingUploadError) throw error;
            result.status = "interrupted";
            result.error = errorMessage(error);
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
    };
  }

  async function prepareRepositoryPlan(): Promise<PublicationPlan> {
    checkRepositories(parsed);
    // The original selection and request bytes govern a retry even if discovery changes.
    const severities = saved
      ? saved.repositorySeverities
      : repositorySeverities;
    const direct = repositorySelection(
      parsed,
      severities,
      resolved.sourcePositions,
      crowdstrike?.localSourceIds,
      stored?.retainedTraceCounts,
    );
    const ready = direct.findings.length;
    if (!ready) throw new NoPublishableFindingsError(direct);
    async function prepareRequests() {
      let preparedCount = 0;
      progress("preparing", 0, ready);
      const rows = await readInBatches(direct.findings, async (finding) => {
        const query = new URLSearchParams({
          ...source,
          source_finding_id: finding.source_finding_id,
          limit: "2",
        });
        const summaries = validateSourceReports(
          await requestJson(`${sourceReportsPath}?${query}`),
        );
        if (summaries.has_more || summaries.data.length > 1)
          throw new CodexSecurityError(
            "Cloud returned more than one report for a source identity.",
          );
        const previous = summaries.data[0];
        if (
          previous &&
          (previous.source_finding_id !== finding.source_finding_id ||
            previous.source.provider !== provider ||
            previous.source.source_key !== sourceKey ||
            previous.repo_id !== destination.id ||
            previous.repo_connector_id !== destination.repo_connector_id)
        )
          throw new CodexSecurityError(
            "Cloud returned a different source identity.",
          );
        progress("preparing", ++preparedCount, ready);
        return { finding, previous };
      });
      const requests: FindingImportRequest[] = [];
      let current: FindingImportRequest | undefined;
      let currentBytes = 0;
      for (const [index, { finding, previous }] of rows.entries()) {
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
      return requests;
    }
    const requests = saved?.requests ?? (await prepareRequests());
    const bindSemgrepScope =
      !saved &&
      provider === "semgrep" &&
      report.findings.some(
        (finding) =>
          !isSemgrepPlatformEvidence(finding, "semgrep") &&
          (scopedSemgrepReport ||
            hasRetainedSemgrepScope(finding.evidence.source_data?.["finding"])),
      );
    const submission: SavedSubmission = {
      apiBaseUrl,
      accountId: credentials.account_id,
      destinationUrl: destination.url,
      ...(trivyReportUrls && { trivyRepositoryUrl: trivyTarget }),
      requests,
      receipts: saved?.receipts,
      repositorySeverities: severities,
      semgrepPartialScopeDigest: bindSemgrepScope
        ? suppliedSemgrepScopeDigest()
        : saved?.semgrepPartialScopeDigest,
      approvedRepositoryUrl: hosted || verifiedSource ? approvedUrl : undefined,
    };
    if (
      saved?.approvedRepositoryPlatform ||
      (hostedSource && !hostedSource.github)
    )
      submission.approvedRepositoryPlatform = "other";
    if (inspectorProjectMap) submission.inspectorProjectMapRequired = true;
    const preview = {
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
    return { preview, publish };

    async function publish(beforeRetire?: BeforeRetire) {
      progress("waiting");
      const result = (
        acknowledged: AcknowledgedBatch[],
        verified: number,
      ): ExternalPublicationResult => {
        const failures = acknowledged.flatMap((batch) => batch.failures);
        const counts = {
          created: 0,
          updated: 0,
          unchanged: 0,
          error: failures.length,
        };
        let unacknowledged = ready;
        for (const { receipt, saved } of acknowledged) {
          unacknowledged -= receipt.item_count;
          for (const { outcome } of saved) counts[outcome]++;
        }
        return {
          cloudApiUrl,
          cloudUrl: preview.cloudUrl,
          status:
            direct.excluded.length || counts.error ? "partial" : "complete",
          ...importSummary(direct),
          receipts: acknowledged.map(({ receipt }) => receipt),
          counts,
          failures,
          unacknowledged,
          verified,
        };
      };
      function interrupted(
        message: string,
        cause?: unknown,
        savedSubmission?: string,
        // Until we acquire the lock and validate receipts, trust only this preview.
        partial = result(
          acknowledgedReceipts(requests, submission.receipts),
          0,
        ),
      ) {
        return new ExternalPublicationError(
          message,
          {
            ...partial,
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
          throw interrupted(errorMessage(error), error);
        });
        const current = pending ?? submission;
        const adoptProjectMap =
          submission.inspectorProjectMapRequired &&
          current.inspectorProjectMapRequired === undefined;
        if (adoptProjectMap) current.inspectorProjectMapRequired = true;
        if (current.approvedRepositoryUrl)
          requireApprovedSource(
            current.approvedRepositoryUrl,
            current.approvedRepositoryPlatform,
          );
        if (!pending || !sameSubmission(current, submission)) {
          const message = pending
            ? "Another publication prepared this input. Run the command again to review and resume that saved request."
            : "The saved publication changed after preview. Review its result before publishing again.";
          if (saved) {
            const completed = await readCompletedPublication(requests);
            if (completed)
              return result(completed.acknowledged, completed.verified);
            throw interrupted(message);
          }
          if (pending) throw new CodexSecurityError(message);
          if ((await readOptionalFile(privatePath)) !== undefined)
            throw new CodexSecurityError(
              "A private import already owns this selection. Review its saved job before continuing.",
            );
        }
        // A preview can pin the catalog URL. Tighten its SCM comparison only
        // once the caller confirms publication, including when resuming a request.
        const adoptStrictRepository =
          submission.approvedRepositoryPlatform === "other" &&
          !current.approvedRepositoryPlatform;
        if (adoptStrictRepository) current.approvedRepositoryPlatform = "other";
        // Validate the entire saved envelope before resuming any uploads.
        const cached = acknowledgedReceipts(requests, current.receipts);
        if (importScope && cached.length < requests.length)
          await confirmDestination();
        const acknowledged: AcknowledgedBatch[] = [];
        let verified = 0;
        try {
          if (!pending || adoptProjectMap || adoptStrictRepository) {
            if (!pending) await beginSubmission(pendingPath, current);
            else await writeAtomicJson(pendingPath, current);
            pending = current;
          }
          progress("uploading", 0, ready);
          let acknowledgedCount = 0;
          for (const [batchIndex, batch] of requests.entries()) {
            const checked =
              cached[batchIndex] ??
              matchPublicationReceipt(
                validateImportReceipt(
                  await requestJson(`${importPrefix}/finding_imports`, batch),
                ),
                batch,
              );
            acknowledged.push(checked);
            acknowledgedCount += checked.receipt.item_count;
            progress("uploading", acknowledgedCount, ready);
            if (batchIndex >= cached.length) {
              // Acknowledged batches must not consume another POST quota on retry.
              // Readback can still resume after this checkpoint without replaying writes.
              await writeAtomicJson(pendingPath, {
                ...current,
                receipts: acknowledged.map(({ receipt }) => receipt),
              });
            }
          }
          // Verify readable source records without mistaking a newer concurrent
          // observation for failure of the original, immutable import receipt.
          const readbacks = acknowledged.flatMap((batch) => batch.saved);
          progress("verifying", 0, readbacks.length);
          await readInBatches(readbacks, async (item) => {
            const { expected } = item;
            const report = validateSourceReport(
              await requestJson(
                `${sourceReportsPath}/${encodeURIComponent(item.source_report_id)}`,
              ),
            );
            if (
              report.id !== item.source_report_id ||
              report.canonical_finding_id !== item.canonical_finding_id ||
              report.version < item.version ||
              (report.version === item.version &&
                (report.observation_id !== item.observation_id ||
                  !matchesRepositoryEvidence(
                    expected.evidence,
                    report.evidence,
                  ))) ||
              report.source_finding_id !== expected.source_finding_id ||
              report.repo_id !== destination.id ||
              report.repo_connector_id !== destination.repo_connector_id ||
              report.environment_id !== item.environmentId ||
              canonicalJson(report.source) !== canonicalJson(source)
            )
              throw new CodexSecurityError(
                "Cloud readback did not match the saved finding identity.",
              );
            progress("verifying", ++verified, readbacks.length);
          });
          const completed = result(acknowledged, verified);
          await writeAtomicJson(join(state, `${key}.result.json`), {
            ...completed,
            report: reportForJson(completed.report),
          });
          await beforeRetire?.(completed, acknowledged);
          await removePending();
          return completed;
        } catch (error) {
          if (error instanceof PendingUploadError) throw error;
          if (error instanceof CloudImportError && error.status === 409) {
            try {
              await beforeRetire?.(
                result(acknowledged, verified),
                acknowledged,
              );
              await removePending();
              pending = undefined;
            } catch (recordError) {
              // Keep acknowledged batches resumable when their receipts are not durable.
              error = recordError;
            }
          }
          const guidance =
            error instanceof CloudImportError && error.status === 409
              ? "The old submission was retired. Rediscover and approve a fresh publication."
              : pending
                ? `Repeat the same command to resume the saved request. Saved submission: ${pendingPath}`
                : "No resumable request was saved. Correct the error and review the input before retrying.";
          throw interrupted(
            `${errorMessage(error)} ${guidance}`,
            error,
            pending ? pendingPath : undefined,
            result(acknowledged, verified),
          );
        }
      }).catch((error: unknown) => {
        if (acquired || !signal?.aborted) throw error;
        const message = saved
          ? `Publication canceled while waiting. Repeat the same command to resume the saved request. Saved submission: ${pendingPath}`
          : "Publication canceled while waiting. No resumable request was saved by this invocation.";
        throw interrupted(message, error, saved ? pendingPath : undefined);
      });
    }
  }
}
