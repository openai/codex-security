import { randomUUID } from "node:crypto";
import { isNonEmptyString, notify } from "./value.js";
import { writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join, relative, resolve, sep } from "node:path";
import {
  CodexSecurity,
  DEFAULT_DEPENDENCIES,
  scanHelperEnvironment,
  type CodexSecuritySurface,
  type ScanAuthentication,
  type ScanLifecycle,
  type ScanOptions,
} from "./api.js";
import { configuredCodexHome } from "./auth.js";
import {
  componentPlanSchema,
  normalizeComponentPlan,
  planComponents,
  type ComponentPlan,
  type ComponentPlanningOptions,
  type PlannedComponent,
} from "./component-plan.js";
import { mergedCodexConfig, type CodexSecurityConfig } from "./config.js";
import type {
  ScanCost,
  ScanSessionEvent,
  ScanUsageMeasurement,
  ScanUsageObservation,
} from "./cost.js";
import type { ScanTokenUsage } from "./cost-model.js";
import { readThreatModelPath } from "./artifact-export.js";
import {
  ConfigurationError,
  errorMessage,
  OutputDirectoryNotEmptyError,
  ScanCostLimitExceededError,
} from "./errors.js";
import { findingIdentity } from "./finding-catalogue.js";
import type { Finding } from "./models.js";
import { deferredReviewCount } from "./result.js";
import type { ScanActivity } from "./scan-activity.js";
import { explicitlyCanceled } from "./scan-executor.js";
import {
  formatComponentFailures,
  formatItemCount,
  type DeepScanProgress,
} from "./scan-progress.js";
import {
  pickScanSettings,
  SCAN_SEVERITIES,
  ScanSettingsSchema,
  type ScanSettings,
} from "./scan-settings.js";
import {
  BATCH_COST_EXHAUSTED,
  BatchCostPool,
  batchScanBudget,
} from "./batch-cost.js";
import type { ScanProgress, ScanWorkerStatus } from "./worker-progress.js";
import {
  matchScanFindingsInternal,
  type ScanComparisonResult,
} from "./scan-comparison.js";
import { prepareOutputDir, requireOutputOutsideRepository } from "./runtime.js";
import { gitMarkerRoot, normalizeRepository } from "./targets.js";

export interface ComponentScanOptions {
  /** @internal Calling surface, inherited by planning, scans, and matching. */
  surface?: CodexSecuritySurface;
  repository: string;
  outputDir: string;
  components?: ComponentPlan["components"];
  auto?: boolean;
  planOnly?: boolean;
  workers?: number;
  maxTotalCostUsd?: number;
  config?: CodexSecurityConfig;
  scanOptions?: Omit<ScanSettings, "target" | "outputDir"> &
    Pick<ScanOptions, "onMeasurement">;
  signal?: AbortSignal;
  createSecurity?: (
    config: CodexSecurityConfig,
  ) => Pick<CodexSecurity, "run" | "close">;
  planComponents?: (
    repository: string,
    options: ComponentPlanningOptions,
  ) => Promise<ComponentPlan>;
  environment?: NodeJS.ProcessEnv;
  /** @internal */
  matchFindings?: typeof matchScanFindingsInternal;
  onPlan?: (components: ComponentReceipt[]) => void;
  onScanEvent?: (event: ComponentScanEvent) => void;
  /** @internal The CLI only needs activity and session events for navigable details. */
  includeSessionDetails?: boolean;
  onWarning?: (message: string) => void;
  onComplete?: (result: ComponentScanResult) => void;
  onDeduplicationStarted?: () => void;
  onProgress?: (component: ComponentReceipt) => void;
}

export interface ComponentReceipt extends PlannedComponent {
  id: string;
  maxCostUsd?: number;
  status: "pending" | "started" | "completed" | "failed";
  outputDir: string;
  scanId?: string;
  operationId?: string;
  threatModelPath?: string;
  findingCount?: number;
  deferredCount?: number;
  cost?: Readonly<ScanCost>;
  measurement?: Readonly<ScanUsageMeasurement>;
  /** The component was still queued when it failed or was canceled. */
  notStarted?: true;
  outcome?: "completed" | "failed" | "canceled";
  error?: string;
}

type ComponentScanUpdate =
  | { type: "authentication"; value: ScanAuthentication }
  | { type: "lifecycle"; value: ScanLifecycle }
  | { type: "progress"; value: ScanProgress }
  | { type: "deep-progress"; value: DeepScanProgress }
  | { type: "activity"; value: ScanActivity }
  | { type: "session"; value: ScanSessionEvent }
  | { type: "cost"; value: Readonly<ScanCost> }
  | { type: "usage"; value: Readonly<ScanTokenUsage> }
  | { type: "measurement"; value: Readonly<ScanUsageMeasurement> }
  | { type: "usage-observation"; value: Readonly<ScanUsageObservation> }
  | { type: "workers"; value: ScanWorkerStatus }
  | { type: "warning"; value: string };

export type ComponentScanEvent = ComponentScanUpdate & { componentId: string };

interface FindingSource {
  componentId: string;
  scanId: string;
  occurrenceId: string;
  scanDir: string;
}

interface CombinedFinding {
  finding: Finding;
  sources: FindingSource[];
}

export interface ComponentDeduplicationSummary {
  status: "completed" | "failed" | "skipped";
  /** Distinct finding groups with more than one source occurrence. */
  confirmedGroups: number;
  uncertainPairs: number;
  error?: string;
}

export interface ComponentScanResult {
  total: number;
  completed: number;
  failed: number;
  /** Subset of failed components that never reached the scan client. */
  notStarted?: number;
  planPath: string;
  summaryPath?: string;
  findingsPath?: string;
  reportPath?: string;
  retryPlanPath?: string;
  findingCount?: number;
  sourceFindingCount?: number;
  deduplication?: ComponentDeduplicationSummary;
  policyFailed?: boolean;
}

const componentSettings = ScanSettingsSchema.omit({ outputDir: true }).keyof()
  .options;

// Reused ScanOptions and JavaScript callers can supply mock even though the
// component API omits it. Neither planning nor matching has a mock runtime.
function rejectComponentMock(scanOptions: ScanOptions | undefined): void {
  if (scanOptions?.mock)
    throw new ConfigurationError(
      "Component scans and matching do not support mock mode.",
    );
}

function captureMatchingOptions(input: MatchingOptions) {
  const { config, environment } = input;
  const onWarning = input.onWarning?.bind(input);
  return {
    surface: input.surface,
    repository: input.repository,
    config: config && {
      pluginPath: config.pluginPath,
      codexOverrides: structuredClone(config.codexOverrides),
      pythonPath: config.pythonPath,
    },
    signal: input.signal,
    environment: environment && { ...environment },
    matchFindings: input.matchFindings,
    onWarning: (message: string) => notify(() => onWarning?.(message)),
    onDeduplicationStarted: input.onDeduplicationStarted?.bind(input),
  };
}

export async function runComponentScans(
  input: ComponentScanOptions,
): Promise<ComponentScanResult> {
  // Read each supported option once before yielding. Object spread skips
  // inherited getters, including the caller's cost limits and policy.
  const { scanOptions } = input;
  rejectComponentMock(scanOptions);
  const { components } = input;
  const options: ComponentScanOptions = {
    ...captureMatchingOptions(input),
    outputDir: input.outputDir,
    components:
      components === undefined
        ? undefined
        : componentPlanSchema.shape.components.parse(components),
    auto: input.auto,
    planOnly: input.planOnly,
    workers: input.workers,
    maxTotalCostUsd: input.maxTotalCostUsd,
    scanOptions: structuredClone(
      pickScanSettings(scanOptions ?? {}, componentSettings),
    ),
    createSecurity: input.createSecurity,
    planComponents: input.planComponents,
    onPlan: input.onPlan?.bind(input),
    onScanEvent: input.onScanEvent?.bind(input),
    includeSessionDetails: input.includeSessionDetails,
    onComplete: input.onComplete?.bind(input),
    onProgress: input.onProgress?.bind(input),
  };
  const onMeasurement = scanOptions?.onMeasurement?.bind(scanOptions);
  const workers = options.workers ?? 4;
  if (!Number.isSafeInteger(workers) || workers < 1)
    throw new Error("Component workers must be a positive integer.");
  if (Boolean(options.auto) === (options.components !== undefined))
    throw new Error("Choose exactly one of components or automatic planning.");
  if (options.auto && options.maxTotalCostUsd !== undefined)
    throw new Error(
      "--max-total-cost requires --component or --components-file because automatic planning calls an unmetered model.",
    );
  const pool =
    options.maxTotalCostUsd === undefined
      ? undefined
      : new BatchCostPool(
          options.maxTotalCostUsd,
          options.components?.length ?? 1,
        );
  const budget = batchScanBudget(pool?.share, options.scanOptions ?? {});
  const auth = options.scanOptions?.auth;
  const environment =
    options.planOnly && !options.auto
      ? options.environment
      : await matchingEnvironment(options);
  const repository = await normalizeRepository(
    options.repository,
    options.signal,
  );
  const protectedRoot =
    (await gitMarkerRoot(repository, options.signal, "outermost")) ??
    repository;
  const output = await prepareOutputDir(
    options.outputDir,
    basename(repository),
    undefined,
    (path) => requireOutputOutsideRepository(protectedRoot, path),
  ).catch((error: unknown) => {
    if (error instanceof OutputDirectoryNotEmptyError)
      throw new OutputDirectoryNotEmptyError(error.directory, "component");
    throw error;
  });
  const plan = await normalizeComponentPlan(
    repository,
    options.auto
      ? await (options.planComponents ?? planComponents)(repository, {
          auth,
          surface: options.surface ?? "sdk",
          cyberAccessProgram: options.scanOptions?.cyberAccessProgram,
          excludePaths: options.scanOptions?.excludePaths,
          config: options.config,
          environment,
          onWarning: options.onWarning,
          signal: options.signal,
        })
      : { components: options.components },
    options.signal,
  );
  const planPath = join(output, "components.json");
  await writeJson(planPath, plan);
  const base = {
    total: plan.components.length,
    completed: 0,
    failed: 0,
    planPath,
  };
  if (options.planOnly) return base;

  const { maxCostUsd } = budget;
  const receipts: (ComponentReceipt & { operationId: string })[] =
    plan.components.map((component, index) => ({
      ...component,
      id: `component-${index + 1}`,
      operationId: randomUUID(),
      ...(maxCostUsd === undefined ? {} : { maxCostUsd }),
      status: "pending",
      outputDir: join(output, `component-${index + 1}`),
    }));
  notify(() => options.onPlan?.(structuredClone(receipts)));
  // Retain findings in plan order without keeping every scan's full result.
  const byComponent: CombinedFinding[][] = [];
  const failureSeverity = options.scanOptions?.failureSeverity;
  let policyFailed = false;
  const parentAttemptId = randomUUID();
  let next = 0;
  const settled = await Promise.allSettled(
    Array.from({ length: Math.min(workers, receipts.length) }, async () => {
      if (options.signal?.aborted) return;
      const security = (
        options.createSecurity ??
        ((config) =>
          new CodexSecurity(
            config,
            {
              ...DEFAULT_DEPENDENCIES,
              environment: options.environment ?? process.env,
            },
            { surface: options.surface ?? "sdk" },
          ))
      )(options.config ?? {});
      try {
        while (!options.signal?.aborted) {
          const index = next++;
          const receipt = receipts[index];
          if (receipt === undefined) return;
          // Cost and usage events may share objects with a later measurement.
          const emit = (event: ComponentScanUpdate): void =>
            notify(() =>
              options.onScanEvent?.(
                structuredClone({ ...event, componentId: receipt.id }),
              ),
            );
          const observers: ScanOptions =
            options.onScanEvent === undefined
              ? {}
              : {
                  onAuthentication: (value) =>
                    emit({ type: "authentication", value }),
                  onProgress: (value) => emit({ type: "progress", value }),
                  onDeepProgress: (value) =>
                    emit({ type: "deep-progress", value }),
                  ...(options.includeSessionDetails !== false && {
                    onActivity: (value) => emit({ type: "activity", value }),
                    onSessionEvent: (value) => emit({ type: "session", value }),
                  }),
                  onCost: (value) => emit({ type: "cost", value }),
                  onUsage: (value) => emit({ type: "usage", value }),
                  onUsageObservation: (value) =>
                    emit({ type: "usage-observation", value }),
                  onWorkerStatus: (value) => emit({ type: "workers", value }),
                  onWarning: (value) => emit({ type: "warning", value }),
                };
          const reservation = pool?.tryReserve(maxCostUsd);
          let cost: Readonly<ScanCost> | null = null;
          try {
            if (pool && !reservation)
              throw new ConfigurationError(BATCH_COST_EXHAUSTED);
            if (reservation !== undefined)
              receipt.maxCostUsd = reservation.maxCostUsd;
            receipt.status = "started";
            notify(() => options.onProgress?.(structuredClone(receipt)));
            const result = await security.run(repository, {
              ...options.scanOptions,
              ...budget,
              maxCostUsd: receipt.maxCostUsd,
              ...observers,
              // Older workbenches can store canceled scans as failed to retain cost.
              onTelemetry: ({ outcome }) => {
                if (outcome === "failed" || outcome === "canceled")
                  receipt.outcome ??= outcome;
              },
              onLifecycle: (value) => {
                if (value.status === "canceled") receipt.outcome = value.status;
                emit({ type: "lifecycle", value });
              },
              onScanRegistered: ({ scanId }) => {
                receipt.scanId = scanId;
              },
              mode: options.scanOptions?.mode ?? "standard",
              target: receipt.paths.map((path) => resolve(repository, path)),
              outputDir: receipt.outputDir,
              signal: options.signal,
              telemetryContext: {
                operationId: receipt.operationId,
                parentAttemptId,
              },
              onMeasurement: (measurement) => {
                reservation?.record(measurement.cost);
                receipt.measurement = measurement;
                cost = measurement.cost;
                notify(() => onMeasurement?.(structuredClone(measurement)));
                emit({ type: "measurement", value: measurement });
              },
            });
            reservation?.record(result.cost);
            if (result.manifest.scan.status !== "completed")
              throw new Error(`Component scan ${result.manifest.scan.status}.`);
            const deferred = deferredReviewCount(result.review);
            if (deferred !== undefined) receipt.deferredCount = deferred;
            const scanId = result.manifest.scan.id;
            if (failureSeverity !== undefined)
              policyFailed ||= result.hasFindingsAtOrAbove(failureSeverity);
            byComponent[index] = result.findings.findings.map((finding) => ({
              finding,
              sources: [
                {
                  componentId: receipt.id,
                  scanId,
                  occurrenceId: finding.occurrenceId,
                  scanDir: receipt.outputDir,
                },
              ],
            }));
            cost = result.cost ?? cost;
            receipt.scanId = scanId;
            receipt.findingCount = result.findings.findings.length;
            receipt.status = "completed";
            receipt.outcome = "completed";
            if (result.threatModelPath !== null)
              receipt.threatModelPath = result.threatModelPath;
          } catch (error) {
            if (error instanceof ScanCostLimitExceededError) {
              reservation?.record(error.cost);
              cost = error.costComplete ? error.cost : null;
            }
            if (receipt.status === "pending") receipt.notStarted = true;
            receipt.status = "failed";
            receipt.outcome ??= explicitlyCanceled(options.signal)
              ? "canceled"
              : "failed";
            receipt.error = errorMessage(error);
            if (!receipt.notStarted && !options.signal?.aborted) {
              const path = await readThreatModelPath(receipt.outputDir, {
                signal: options.signal,
              });
              if (path !== null) receipt.threatModelPath = path;
            }
          }
          const { measurement } = receipt;
          if (cost && (!measurement || measurement.coverage === "complete"))
            receipt.cost = cost;
          notify(() => options.onProgress?.(structuredClone(receipt)));
        }
      } finally {
        await security.close();
      }
    }),
  );
  const failed = settled.find((result) => result.status === "rejected");
  for (const receipt of receipts) {
    if (receipt.status === "pending" || receipt.status === "started") {
      if (receipt.status === "pending") receipt.notStarted = true;
      receipt.status = "failed";
      const canceled = explicitlyCanceled(options.signal);
      receipt.outcome = canceled ? "canceled" : "failed";
      receipt.error = canceled
        ? "Scan canceled."
        : "Component scan did not finish.";
      notify(() => options.onProgress?.(structuredClone(receipt)));
    }
  }
  const unmatched = byComponent.flat();
  const { findings, matches, uncertain, related, error, skipped } =
    await matchComponents(
      unmatched,
      { ...options, repository, environment },
      pool !== undefined,
    );
  const deduplication: ComponentDeduplicationSummary = {
    status: skipped ? "skipped" : error === undefined ? "completed" : "failed",
    confirmedGroups: findings.filter(({ sources }) => sources.length > 1)
      .length,
    uncertainPairs: uncertain.length,
    ...(error === undefined ? {} : { error }),
  };
  const retryComponents = receipts
    .filter(({ status }) => status === "failed")
    .map(({ name, paths }) => ({ name, paths }));
  const notStarted = receipts.filter((receipt) => receipt.notStarted).length;
  const retryPlanPath =
    retryComponents.length === 0
      ? undefined
      : join(output, "retry-components.json");
  if (retryPlanPath !== undefined)
    await writeJson(retryPlanPath, { components: retryComponents });
  const summary = {
    ...base,
    completed: receipts.filter(({ status }) => status === "completed").length,
    failed: retryComponents.length,
    ...(notStarted ? { notStarted } : {}),
    summaryPath: join(output, "summary.json"),
    findingsPath: join(output, "findings.json"),
    reportPath: join(output, "report.md"),
    ...(retryPlanPath === undefined ? {} : { retryPlanPath }),
    findingCount: findings.length,
    sourceFindingCount: unmatched.length,
    deduplication,
    ...(failureSeverity === undefined ? {} : { policyFailed }),
  };
  await writeJson(summary.findingsPath, {
    documentType: "codex-security.component-findings",
    schemaVersion: "1.0",
    findings,
    deduplication: { ...deduplication, matches, uncertain, related },
  });
  await writeJson(summary.summaryPath, {
    ...summary,
    repository,
    attemptId: parentAttemptId,
    components: receipts,
  });
  await writeFile(
    summary.reportPath,
    renderReport(summary, receipts, findings),
    { flag: "wx", mode: 0o600 },
  );
  notify(() => options.onComplete?.(structuredClone(summary)));
  options.signal?.throwIfAborted();
  if (failed?.status === "rejected") throw failed.reason;
  return summary;
}

type MatchingOptions = Pick<
  ComponentScanOptions,
  | "repository"
  | "config"
  | "environment"
  | "signal"
  | "onWarning"
  | "onDeduplicationStarted"
> & {
  /** @internal */
  matchFindings?: typeof matchScanFindingsInternal;
  /** @internal */
  surface?: CodexSecuritySurface;
  scanOptions?: Pick<ScanOptions, "auth" | "cyberAccessProgram">;
};

/** Match a skipped component findings document in memory, outside the scan budget. */
export async function resumeComponentMatching(
  saved: {
    documentType: string;
    schemaVersion: string;
    findings: CombinedFinding[];
    deduplication: ComponentDeduplicationSummary;
  },
  options: MatchingOptions,
): Promise<ScanComparisonResult & { findings: CombinedFinding[] }> {
  const { scanOptions } = options;
  rejectComponentMock(scanOptions);
  options = {
    ...captureMatchingOptions(options),
    scanOptions: {
      auth: scanOptions?.auth,
      cyberAccessProgram: scanOptions?.cyberAccessProgram,
    },
  };
  options.signal?.throwIfAborted();
  if (
    saved?.documentType !== "codex-security.component-findings" ||
    saved.schemaVersion !== "1.0" ||
    saved.deduplication?.status !== "skipped" ||
    !Array.isArray(saved.findings)
  )
    throw new Error(
      "Expected findings.json from a component scan that skipped matching.",
    );
  const seen = new Set<string>();
  for (const entry of saved.findings) {
    const sources = entry?.sources;
    const source =
      Array.isArray(sources) && sources.length === 1 ? sources[0] : undefined;
    const occurrenceId = entry?.finding?.occurrenceId;
    if (
      !isNonEmptyString(source?.componentId) ||
      !isNonEmptyString(source?.scanId) ||
      !isNonEmptyString(source?.scanDir) ||
      !isNonEmptyString(occurrenceId) ||
      source?.occurrenceId !== occurrenceId ||
      seen.has(occurrenceId)
    )
      throw new Error("Expected one distinct source per unmatched finding.");
    seen.add(occurrenceId);
  }
  if (
    saved.findings.some(
      ({ finding }) =>
        !findingIdentity(finding) ||
        !SCAN_SEVERITIES.includes(finding.severity?.level),
    )
  )
    throw new Error("Expected a finding ID and a known severity level.");
  const repository = await normalizeRepository(
    options.repository,
    options.signal,
  );
  const environment = await matchingEnvironment(options);
  const result = await matchComponents(saved.findings, {
    ...options,
    repository,
    environment,
  });
  options.signal?.throwIfAborted();
  if (result.error !== undefined) throw new Error(result.error);
  return result;
}

async function matchingEnvironment(options: MatchingOptions) {
  const auth = options.scanOptions?.auth;
  let environment = options.environment;
  if (auth !== undefined && auth !== "auto") {
    const source = environment ?? process.env;
    const configuration = await mergedCodexConfig(
      options.config ?? {},
      configuredCodexHome(source),
    );
    environment = scanHelperEnvironment(source, auth, configuration);
  }
  return environment;
}

async function matchComponents(
  findings: CombinedFinding[],
  options: MatchingOptions,
  capped = false,
): Promise<
  ScanComparisonResult & {
    findings: CombinedFinding[];
    error?: string;
    skipped?: boolean;
  }
> {
  const matching: ScanComparisonResult = { matches: [], uncertain: [] };
  const components = Map.groupBy(
    findings,
    ({ sources }) => sources[0]!.componentId,
  );
  if (capped && components.size > 1)
    return { ...matching, findings, skipped: true };
  const [first = [], ...remaining] = components.values();
  // Only confirmed matches link components. Occurrence IDs are unique across
  // the document, even when finding IDs repeat or contain separators.
  const componentFindings = (group: CombinedFinding[]): Finding[] =>
    group.map(({ finding }) => ({
      ...finding,
      findingId: finding.occurrenceId,
    }));
  const groups = new Map<string, string[]>();
  let error: string | undefined;
  try {
    options.signal?.throwIfAborted();
    if (!remaining.length) return { ...matching, findings };
    const previous = componentFindings(first);
    notify(() => options.onDeduplicationStarted?.());
    for (const component of remaining) {
      const current = componentFindings(component);
      // Present each confirmed group as one catalogue entry while keeping
      // every occurrence available for evidence requests.
      const knownFindingGroups = [...new Set(groups.values())];
      const comparison = await (
        options.matchFindings ?? matchScanFindingsInternal
      )(
        { before: [...previous], after: current, knownFindingGroups },
        {
          componentRepository: options.repository,
          allowHistoricalUncertainty: true,
          auth: options.scanOptions?.auth,
          cyberAccessProgram: options.scanOptions?.cyberAccessProgram,
          config: options.config ?? {},
          environment: options.environment,
          onWarning: options.onWarning,
          signal: options.signal,
          workingDirectory: tmpdir(),
        },
        { surface: options.surface ?? "sdk" },
      );
      // One comparison between two groups can expand to many occurrence pairs.
      for (const pair of comparison.uncertain) matching.uncertain.push(pair);
      if (comparison.related !== undefined) {
        matching.related ??= [];
        for (const pair of comparison.related) matching.related.push(pair);
      }
      // Reconciliation expands prior groups, so all members get the same list.
      for (const match of comparison.matches) {
        matching.matches.push(match);
        const occurrences = [
          ...match.beforeOccurrenceIds,
          ...match.afterOccurrenceIds,
        ];
        for (const id of occurrences) groups.set(id, occurrences);
      }
      if (component !== remaining.at(-1))
        for (const finding of current) previous.push(finding);
    }
  } catch (failure) {
    error = options.signal?.aborted
      ? "Cross-component matching was canceled."
      : errorMessage(failure);
  }
  // A later comparison can join an earlier pair transitively.
  const remainSeparate = ({
    beforeOccurrenceId,
    afterOccurrenceId,
  }: ScanComparisonResult["uncertain"][number]): boolean => {
    const group = groups.get(beforeOccurrenceId);
    return group === undefined || group !== groups.get(afterOccurrenceId);
  };
  matching.uncertain = matching.uncertain.filter(remainSeparate);
  if (matching.related)
    matching.related = matching.related.filter(remainSeparate);
  return {
    findings: mergeFindingGroups(findings, groups),
    ...matching,
    ...(error === undefined ? {} : { error }),
  };
}

function mergeFindingGroups(
  findings: CombinedFinding[],
  groups: ReadonlyMap<string, string[]>,
): CombinedFinding[] {
  if (!groups.size) return findings;
  // Only materialize groups once, preserving input order for sources and ties.
  const members = Map.groupBy(
    findings,
    (entry) => groups.get(entry.finding.occurrenceId) ?? entry,
  );
  return Array.from(members.values(), (group) => ({
    finding: group.reduce((first, next) =>
      SCAN_SEVERITIES.indexOf(next.finding.severity.level) <
      SCAN_SEVERITIES.indexOf(first.finding.severity.level)
        ? next
        : first,
    ).finding,
    sources: group.flatMap(({ sources }) => sources),
  }));
}

// Component labels and model output belong to a single line of prose.
// Preserve the original text in the structured artifacts.
function reportText(text: string): string {
  return text.replace(/[\r\n]+/gu, " ").replace(/[\\`*_\[\]<>~&|]/gu, "\\$&");
}

function renderReport(
  summary: ComponentScanResult,
  receipts: ComponentReceipt[],
  findings: CombinedFinding[],
): string {
  const { deduplication, completed, failed, notStarted } = summary;
  const intro = [
    "# Component scan report",
    `${completed} complete, ${formatComponentFailures(failed, notStarted)}. ${formatItemCount(findings.length, "finding group")}.`,
    deduplication?.status === "skipped" &&
      "Cross-component matching skipped under the total cost limit. Findings are listed separately. To match them later at additional cost, use resumeComponentMatching() in the SDK with the saved findings.json.",
    deduplication?.status === "failed" &&
      `Cross-component matching failed: ${reportText(deduplication.error ?? "Unknown error")}`,
    deduplication?.uncertainPairs &&
      `Kept ${formatItemCount(deduplication.uncertainPairs, "possible duplicate pair")} separate. See findings.json.`,
    "Coverage applies only to the selected components. See each scan for exclusions and deferred work.",
    summary.retryPlanPath !== undefined &&
      "[Retry plan for unfinished components](./retry-components.json)",
  ];
  return [
    intro.filter(Boolean).join("\n\n"),
    "",
    "## Components",
    "",
    ...receipts.map((receipt) => {
      const label = reportText(JSON.stringify(receipt.name));
      if (receipt.notStarted)
        return `- ${label}: not started — ${reportText(receipt.error ?? "Unknown error")}`;
      const modelLink = receipt.threatModelPath
        ? ` · [Threat model](./${receipt.id}/${relative(receipt.outputDir, receipt.threatModelPath).split(sep).join("/")})`
        : "";
      const deferred =
        receipt.deferredCount === undefined
          ? ""
          : ` ${formatItemCount(receipt.deferredCount, "deferred review item")}.`;
      return `- ${label}: ${receipt.status}.${deferred} [Scan files](./${receipt.id}/)${modelLink}${receipt.error ? ` — ${reportText(receipt.error)}` : ""}`;
    }),
    "",
    "## Findings",
    "",
    ...findings.map(
      ({ finding, sources }) =>
        `- ${finding.severity.level}: ${reportText(finding.title ?? finding.occurrenceId ?? "Untitled finding")} (${sources.map(({ componentId }) => `[${componentId}](./${componentId}/report.md)`).join(", ")})`,
    ),
    "",
  ].join("\n");
}

async function writeJson(path: string, value: unknown): Promise<void> {
  await writeFile(path, `${JSON.stringify(value, null, 2)}\n`, {
    flag: "wx",
    mode: 0o600,
  });
}
