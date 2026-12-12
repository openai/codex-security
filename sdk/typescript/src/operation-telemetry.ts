import { createHash, randomUUID } from "node:crypto";
import {
  appendFile,
  link,
  mkdir,
  readFile,
  readdir,
  unlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import type {
  classifyConnectionFailure,
  PatchResult,
  ScanLifecycle,
  ScanTrustedAccessStatus,
} from "./api.js";
import type { ScanUsageMeasurement } from "./cost.js";
import type { SeverityLevel } from "./models.js";
import { writeAtomicJson } from "./publication-state.js";
import { deferredReviewCount, type ScanResult } from "./result.js";
import type { ScanConfigurationTelemetry } from "./scan-configuration-telemetry.js";
import { SCAN_MODES, type ScanMode } from "./scan-modes.js";
import type { CostLimitBasis } from "./scan-settings.js";
import {
  canonicalConfigPath,
  expandHomeForLookup,
  requireOutputOutsideRepositories,
  requireSecureOutputAncestry,
  resolveParentTraversal,
} from "./runtime.js";
import { gitProtectionRoots, nullIfMissingFile } from "./targets.js";
import {
  isSafeNonNegativeInteger,
  normalizeTokenUsage,
} from "./token-usage.js";
import { isNonEmptyString } from "./value.js";
import { VERSION } from "./version.js";

export type OperationOutcome =
  "completed" | "failed" | "canceled" | "unresolved";
export type OperationFailureCategory =
  | "configuration"
  | "authentication"
  | "input"
  | "budget"
  | "execution"
  | "canceled";

/** Content-free operational receipts. IDs are for joins, never metric labels. */
export interface OperationTelemetryEvent {
  schemaVersion: 1;
  eventId: string;
  operationId: string;
  attemptId: string;
  parentAttemptId?: string;
  /** Resumed scans share a cumulative measurement scope; never sum those receipts. */
  usageScopeId: string;
  occurredAt: string;
  observedAt: string;
  type: "attempt_started" | "attempt_finished";
  command:
    | "scan"
    | "patch"
    | "validate"
    | "policy"
    | "verify-fix"
    | "assess-patch-risk"
    | "exploitability"
    | "exploitability check"; // Older local journals.
  surface: "cli" | "sdk";
  packageVersion: string;
  mode?: ScanMode;
  resumed: boolean;
  /** True when this call returned a saved result without starting new work. */
  reusedResult?: boolean;
  outcome?: OperationOutcome;
  failureCategory?: OperationFailureCategory;
  durationMs?: number;
  /** Present after local registration. Join to the workbench lifecycle by scanId. */
  scanId?: string;
  registrationMs?: number;
  scanConfiguration?: ScanConfigurationTelemetry;
  trustedAccessStatus?: ScanTrustedAccessStatus;
  /** Partial coverage of scan turns. Missing when no model terminal was observed. */
  policyRefusalObserved?: boolean;
  nativeFailure?:
    "policy_refusal" | ReturnType<typeof classifyConnectionFailure>;
  budgetStop?: {
    basis: "tokens" | CostLimitBasis;
    limit: number;
    observed: number;
  };
  measurement?: Readonly<ScanUsageMeasurement>;
  findingCount?: number;
  severityCounts?: Record<SeverityLevel, number>;
  severityThresholdMet?: boolean;
  reviewedSurfaceCount?: number;
  deferredCount?: number;
  pluginVersion?: string;
  providerFamily?: string;
  validationDisposition?:
    "reportable" | "suppressed" | "not_applicable" | "deferred";
  artifactComplete?: boolean;
  /** Measured from this attempt's start to a checked report, on a fresh return.
   * Null means the attempt ended without returning one. Missing is unknown. */
  reportReadyMs?: number | null;
  /** Start time retained on new scan terminals for timing across resumes. */
  attemptStartedAt?: string;
  patchStatus?: PatchResult["status"];
  /** Observed working-tree changes, independent of reported verification. */
  patchApplied?: boolean;
  collection: { persisted: number; writeFailures: number };
}

export interface OperationTelemetryOptions {
  directory: string;
  protectedRepository?: string;
  protectedOutput?: string;
  command: OperationTelemetryEvent["command"];
  surface: OperationTelemetryEvent["surface"];
  mode?: OperationTelemetryEvent["mode"];
  resumeScanId?: string;
  deferPersistence?: "paths" | "workflow";
  context?: { operationId: string; parentAttemptId?: string };
  onEvent?: (event: Readonly<OperationTelemetryEvent>) => void;
  onError?: (error: unknown) => void;
}

const finishDetails = [
  "failureCategory",
  "findingCount",
  "severityCounts",
  "severityThresholdMet",
  "artifactComplete",
  "reviewedSurfaceCount",
  "deferredCount",
  "validationDisposition",
  "patchStatus",
  "patchApplied",
] as const;

const reviewBinding = z.object({ operationId: z.uuidv4() });
const scanBinding = reviewBinding.extend({ usageScopeId: z.uuidv4() });

interface PersistenceInputs {
  output?: string;
  bindingId?: string;
  sources?: readonly string[];
}

/** Local journal only. Export, acknowledgement and retention belong to the host. */
export class OperationTelemetry {
  readonly attemptId = randomUUID();
  operationId: string;
  measurement: Readonly<ScanUsageMeasurement> | undefined;
  budgetStop?: OperationTelemetryEvent["budgetStop"];
  nativeFailure?: OperationTelemetryEvent["nativeFailure"];
  policyRefusalObserved?: boolean;
  trustedAccessStatus?: ScanTrustedAccessStatus;
  #scanConfiguration?: ScanConfigurationTelemetry;
  #registration?: { scanId: string; registrationMs: number };
  reusedResult = false;
  readonly #started = performance.now();
  readonly #startedAt = new Date().toISOString();
  #reportReadyMs?: number;
  readonly #options: OperationTelemetryOptions;
  readonly #directory: string;
  readonly #collection = { persisted: 0, writeFailures: 0 };
  #ready = false;
  #runtime: Pick<OperationTelemetryEvent, "pluginVersion" | "providerFamily"> =
    {};
  #finished = false;
  #usageScopeId: string = this.attemptId;
  #pendingStart?: string;

  constructor(options: OperationTelemetryOptions) {
    this.#options = options;
    this.operationId = options.context?.operationId ?? randomUUID();
    this.#directory = join(options.directory, "telemetry");
  }

  get context() {
    return {
      operationId: this.operationId,
      attemptId: this.attemptId,
      ...(this.#options.context?.parentAttemptId === undefined
        ? {}
        : { parentAttemptId: this.#options.context.parentAttemptId }),
    };
  }

  async start(): Promise<void> {
    if (this.#options.deferPersistence) {
      // Keep only the observation time. Host annotations must stay off disk.
      this.#pendingStart = new Date().toISOString();
      if (this.#options.deferPersistence === "paths")
        this.#notify(
          this.#event("attempt_started", { observedAt: this.#pendingStart }),
        );
      return;
    }
    await this.#preparePersistence();
    await this.#emit("attempt_started");
  }

  /** Callers establish repository and artifact protection before any writes. */
  async activatePersistence(
    protectedRoots: readonly string[],
    inputs?: PersistenceInputs,
  ): Promise<void> {
    const observedAt = this.#pendingStart;
    if (observedAt === undefined) return;
    this.#pendingStart = undefined;
    await this.#preparePersistence(protectedRoots, inputs);
    const start = this.#event("attempt_started", { observedAt });
    if (this.#ready) await this.#persist(start);
    if (this.#options.deferPersistence === "workflow") this.#notify(start);
  }

  async #preparePersistence(
    additionalRoots: readonly string[] = [],
    inputs?: PersistenceInputs,
  ): Promise<void> {
    try {
      const protectedRoots = [...additionalRoots];
      const protect = async (
        path: string,
        options?: { allowMissing: boolean },
      ) => {
        protectedRoots.push(await canonicalConfigPath(path));
        // A symlink followed by ".." may select a different physical directory.
        const physical = await resolveParentTraversal(path, options);
        if (physical !== path)
          protectedRoots.push(await canonicalConfigPath(physical));
      };
      for (const output of [this.#options.protectedOutput, inputs?.output]) {
        if (output !== undefined) await protect(output, { allowMissing: true });
      }
      for (const source of [
        this.#options.protectedRepository,
        ...(inputs?.sources?.map((path) => expandHomeForLookup(path)) ?? []),
      ]) {
        if (source === undefined) continue;
        await protect(source);
        protectedRoots.push(...(await gitProtectionRoots(source)));
      }
      if (protectedRoots.length > 0) {
        requireOutputOutsideRepositories(
          protectedRoots,
          await canonicalConfigPath(this.#directory),
          "runtime",
        );
      }
      await requireSecureOutputAncestry(this.#directory);
      await mkdir(this.#directory, { recursive: true, mode: 0o700 });
      this.#ready = true;
      const bindingId = this.#options.resumeScanId ?? inputs?.bindingId;
      if (bindingId !== undefined) await this.#restoreBinding(bindingId);
    } catch (error) {
      this.#error(error);
    }
  }

  async #restoreBinding(bindingId: string): Promise<void> {
    const path = this.#bindingPath(bindingId);
    const review = this.#options.command === "validate";
    let data = await readFile(path, "utf8").catch(nullIfMissingFile);
    if (data === null && review) data = await this.#claimReview(path);
    if (data === null) return;
    // Native resume can still use either half of an incomplete binding.
    if (this.#options.resumeScanId !== undefined) {
      const { operationId, usageScopeId } = JSON.parse(data);
      if (typeof operationId === "string") this.operationId = operationId;
      if (isNonEmptyString(usageScopeId)) this.#usageScopeId = usageScopeId;
      if (typeof operationId !== "string" || !isNonEmptyString(usageScopeId))
        throw new Error("Invalid scan telemetry binding.");
      return;
    }
    const schema = review ? reviewBinding : scanBinding;
    const saved = schema.safeParse(JSON.parse(data)).data;
    if (!saved) throw new Error("Invalid operation telemetry binding.");
    this.operationId = saved.operationId;
  }

  // Publish the complete review ID once, even when two clients arrive together.
  async #claimReview(path: string): Promise<string | null> {
    const temporary = join(this.#directory, `${this.attemptId}.tmp`);
    await writeFile(temporary, JSON.stringify(this.#bindingContents()), {
      mode: 0o600,
      flag: "wx",
    });
    try {
      await link(temporary, path);
      return null;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      return await readFile(path, "utf8");
    } finally {
      await unlink(temporary);
    }
  }

  #bindingContents() {
    return this.#options.command === "scan"
      ? { ...this.context, usageScopeId: this.#usageScopeId }
      : { operationId: this.operationId };
  }

  async bindOperation(bindingId: string): Promise<void> {
    if (
      this.#options.command === "scan" &&
      z.uuid().safeParse(bindingId).success
    )
      this.#registration = {
        scanId: bindingId,
        registrationMs: performance.now() - this.#started,
      };
    if (!this.#ready) return;
    try {
      // A concurrent resume must never read a truncated cumulative usage scope.
      await writeAtomicJson(
        this.#bindingPath(bindingId),
        this.#bindingContents(),
      );
    } catch (error) {
      this.#error(error);
    }
  }

  describe(metadata: Readonly<Record<string, string>>): void {
    this.#runtime = {
      pluginVersion: metadata["codex_security_plugin_version"],
      providerFamily: metadata["codex_security_provider"],
    };
  }

  configure(configuration: ScanConfigurationTelemetry): void {
    this.#scanConfiguration = configuration;
  }

  markReportReady(): void {
    this.#reportReadyMs ??= performance.now() - this.#started;
  }

  scanOutcome(result: ScanResult) {
    const deferredCount = deferredReviewCount(result.review);
    const status = {
      artifactComplete: result.manifest.scan.status === "completed",
      ...(deferredCount !== undefined && { deferredCount }),
    };
    if (!status.artifactComplete) return status;
    const severityCounts = emptySeverityCounts();
    for (const finding of result.findings.findings)
      severityCounts[finding.severity.level]++;
    const threshold = this.#scanConfiguration?.failureSeverity;
    return {
      ...status,
      findingCount: result.findings.findings.length,
      severityCounts,
      ...(threshold && {
        severityThresholdMet: result.hasFindingsAtOrAbove(threshold),
      }),
    };
  }

  async finish(
    outcome: OperationOutcome,
    details: Pick<OperationTelemetryEvent, (typeof finishDetails)[number]> = {},
  ): Promise<void> {
    if (this.#finished) return;
    this.#finished = true;
    if (this.#pendingStart && this.#options.deferPersistence === "workflow")
      this.#notify(
        this.#event("attempt_started", { observedAt: this.#pendingStart }),
      );
    this.#pendingStart = undefined;
    const { nativeFailure, trustedAccessStatus, budgetStop, measurement } =
      this;
    await this.#emit("attempt_finished", {
      outcome,
      reusedResult: this.reusedResult,
      durationMs: Math.max(0, performance.now() - this.#started),
      ...(this.#options.command === "scan" &&
        !this.reusedResult && {
          attemptStartedAt: this.#startedAt,
          ...(outcome === "completed" &&
            details.artifactComplete === true &&
            this.#reportReadyMs !== undefined && {
              reportReadyMs: this.#reportReadyMs,
            }),
          ...((outcome === "failed" || outcome === "canceled") && {
            reportReadyMs: null,
          }),
        }),
      ...this.#registration,
      ...(nativeFailure && { nativeFailure }),
      ...(this.policyRefusalObserved !== undefined && {
        policyRefusalObserved: this.policyRefusalObserved,
      }),
      ...(trustedAccessStatus && { trustedAccessStatus }),
      ...(budgetStop && { budgetStop }),
      ...(measurement && { measurement }),
      ...this.#runtime,
      ...details,
    });
  }

  #bindingPath(bindingId: string): string {
    return join(
      this.#directory,
      `${createHash("sha256").update(bindingId).digest("hex")}.binding.json`,
    );
  }

  #error(error: unknown): void {
    this.#collection.writeFailures++;
    try {
      this.#options.onError?.(error);
    } catch {}
  }

  async #persist(event: OperationTelemetryEvent): Promise<void> {
    // Include this append in the durable receipt, then commit the count on success.
    event.collection.persisted++;
    try {
      await appendFile(
        join(this.#directory, `${this.attemptId}.jsonl`),
        `${JSON.stringify(event)}\n`,
        { mode: 0o600 },
      );
      this.#collection.persisted++;
    } catch (error) {
      this.#error(error);
      event.collection = { ...this.#collection };
    }
  }

  #event(
    type: OperationTelemetryEvent["type"],
    details: Partial<OperationTelemetryEvent> = {},
  ): OperationTelemetryEvent {
    const time = new Date().toISOString();
    const mode = this.#options.mode;
    const scanConfiguration = this.#scanConfiguration;
    return {
      schemaVersion: 1,
      eventId: `${this.attemptId}:${type}`,
      ...this.context,
      usageScopeId: this.#usageScopeId,
      occurredAt: type === "attempt_started" ? this.#startedAt : time,
      observedAt: time,
      type,
      command: this.#options.command,
      surface: this.#options.surface,
      packageVersion: VERSION,
      ...(mode && SCAN_MODES.includes(mode) && { mode }),
      resumed: this.#options.resumeScanId !== undefined,
      ...(scanConfiguration && { scanConfiguration }),
      ...details,
      collection: { ...this.#collection },
    };
  }

  async #emit(
    type: OperationTelemetryEvent["type"],
    details?: Partial<OperationTelemetryEvent>,
  ): Promise<void> {
    const event = this.#event(type, details);
    if (this.#ready) await this.#persist(event);
    this.#notify(event);
  }

  #notify(event: OperationTelemetryEvent): void {
    // Observers cannot delay or fail the operation. Replay uses the same event ID.
    void Promise.resolve()
      .then(() => this.#options.onEvent?.(event))
      .catch(() => {});
  }
}

function validReceipt(event: OperationTelemetryEvent): boolean {
  if (
    event?.schemaVersion !== 1 ||
    !isNonEmptyString(event.eventId) ||
    !isNonEmptyString(event.attemptId) ||
    typeof event.operationId !== "string" ||
    (event.resumed !== undefined && typeof event.resumed !== "boolean") ||
    !isNonEmptyString(event.usageScopeId)
  )
    return false;
  if (event.type === "attempt_started")
    return (
      event.outcome === undefined &&
      finishDetails.every((field) => event[field] === undefined) &&
      event.policyRefusalObserved === undefined &&
      event.reportReadyMs === undefined &&
      event.durationMs === undefined &&
      event.reusedResult === undefined &&
      event.measurement === undefined
    );
  return (
    event.type === "attempt_finished" &&
    ["completed", "failed", "canceled", "unresolved"].includes(
      event.outcome ?? "",
    ) &&
    (event.reusedResult === undefined ||
      typeof event.reusedResult === "boolean") &&
    (event.policyRefusalObserved === undefined ||
      typeof event.policyRefusalObserved === "boolean") &&
    (event.reportReadyMs == null || validAmount(event.reportReadyMs)) &&
    (event.patchApplied === undefined ||
      typeof event.patchApplied === "boolean") &&
    (event.patchStatus === undefined ||
      (typeof event.patchStatus === "string" &&
        Object.hasOwn(patchStatusCounts, event.patchStatus))) &&
    (event.durationMs === undefined || validAmount(event.durationMs)) &&
    (event.measurement === undefined ||
      ["complete", "partial", "unavailable"].includes(
        event.measurement?.coverage,
      ))
  );
}

export function emptySeverityCounts(): Record<SeverityLevel, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
}

function validAmount(value: number | null | undefined): value is number {
  return value != null && Number.isFinite(value) && value >= 0;
}

/** Read durable receipts, retaining explicit evidence of truncated/corrupt records. */
export async function readOperationTelemetry(stateDirectory: string): Promise<{
  events: OperationTelemetryEvent[];
  parseFailures: number;
}> {
  const directory = join(stateDirectory, "telemetry");
  const events: OperationTelemetryEvent[] = [];
  let parseFailures = 0;
  const names = await readdir(directory).catch(
    (error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return [];
      throw error;
    },
  );
  for (const name of names.filter((name) => name.endsWith(".jsonl")).sort()) {
    for (const line of (await readFile(join(directory, name), "utf8")).split(
      "\n",
    )) {
      if (!line) continue;
      try {
        const event = JSON.parse(line) as OperationTelemetryEvent;
        if (validReceipt(event)) events.push(event);
        else parseFailures++;
      } catch {
        parseFailures++;
      }
    }
  }
  return { events, parseFailures };
}

/** @internal Deduplicate replayed events and prefer a terminal to a late start. */
export function collectAttempts(events: readonly OperationTelemetryEvent[]) {
  const seen = new Set<string>();
  const attempts = new Map<string, OperationTelemetryEvent>();
  const starts = new Map<string, string>();
  let duplicates = 0;
  for (const event of events) {
    if (!validReceipt(event)) continue;
    if (seen.has(event.eventId)) {
      duplicates++;
      continue;
    }
    seen.add(event.eventId);
    if (event.command === "scan" && event.type === "attempt_started")
      starts.set(event.attemptId, event.occurredAt);
    const previous = attempts.get(event.attemptId);
    if (
      previous?.type !== "attempt_finished" ||
      event.type === "attempt_finished"
    )
      attempts.set(event.attemptId, event);
  }
  // A scan can start before an SDK upgrade and resume afterward. Older
  // terminal receipts omit the start time, so pair them after replay.
  for (const [id, attemptStartedAt] of starts) {
    const attempt = attempts.get(id)!;
    if (attempt.type === "attempt_finished" && !attempt.attemptStartedAt)
      attempts.set(id, { ...attempt, attemptStartedAt });
  }
  return { attempts, duplicates };
}

/** @internal Nearest-rank percentiles over known nonnegative observations. */
export function distribution(values: (number | null | undefined)[]) {
  const samples = values.filter(validAmount).sort((a, b) => a - b);
  const percentile = (fraction: number) =>
    samples[Math.ceil(samples.length * fraction) - 1] ?? null;
  return {
    samples: samples.length,
    p50: percentile(0.5),
    p95: percentile(0.95),
  };
}

// A single attempt uses a monotonic clock. Resumes also need the
// wall-clock gap from the initial attempt, which may be absent in a replay.
function firstReportElapsed(
  attempts: readonly OperationTelemetryEvent[],
  ready: readonly OperationTelemetryEvent[],
) {
  if (attempts.length === 1 && ready[0]!.resumed === false)
    return ready[0]!.reportReadyMs!;
  function start(a: OperationTelemetryEvent) {
    const time =
      a.type === "attempt_started" ? a.occurredAt : a.attemptStartedAt;
    return typeof time === "string" ? Date.parse(time) : NaN;
  }
  const first = attempts
    .filter((a) => a.resumed === false)
    .reduce((min, a) => Math.min(min, start(a)), Infinity);
  let elapsed = Infinity;
  for (const attempt of ready) {
    const gap = start(attempt) - first;
    if (!validAmount(gap)) return null;
    elapsed = Math.min(elapsed, gap + attempt.reportReadyMs!);
  }
  return elapsed;
}

/** @internal Each group is one logical scan with deduplicated, non-cached attempts. */
export function summarizeScanOutcomes(
  groups: Iterable<{
    attempts: readonly OperationTelemetryEvent[];
    lifecycle?: ScanLifecycle;
  }>,
) {
  const reports = { ready: 0, notReturned: 0, unknown: 0 };
  const policyRefusals = {
    observed: 0,
    withReport: 0,
    withoutReport: 0,
    noneObserved: 0,
    unknown: 0,
  };
  const elapsed: (number | null)[] = [];
  for (const { attempts, lifecycle } of groups) {
    const ready = attempts.filter(
      (a) =>
        a.outcome === "completed" &&
        a.artifactComplete === true &&
        validAmount(a.reportReadyMs),
    );
    let state: keyof typeof reports = "unknown";
    if (ready.length && (!lifecycle || lifecycle.status === "completed")) {
      state = "ready";
      elapsed.push(firstReportElapsed(attempts, ready));
    } else if (
      lifecycle?.status !== "completed" &&
      lifecycle?.status !== "running" &&
      attempts.some((a) => a.resumed === false) &&
      attempts.every(
        (a) =>
          a.reportReadyMs === null &&
          (a.outcome === "failed" || a.outcome === "canceled"),
      )
    ) {
      state = "notReturned";
    }
    reports[state]++;
    if (
      attempts.some(
        (a) =>
          a.policyRefusalObserved === true ||
          a.nativeFailure === "policy_refusal",
      )
    ) {
      policyRefusals.observed++;
      if (state === "ready") policyRefusals.withReport++;
      if (state === "notReturned") policyRefusals.withoutReport++;
    } else if (attempts.some((a) => a.policyRefusalObserved === false)) {
      policyRefusals.noneObserved++;
    } else policyRefusals.unknown++;
  }
  const known = reports.ready + reports.notReturned;
  return {
    reports: {
      ...reports,
      readyRate: known && !reports.unknown ? reports.ready / known : null,
      elapsedMs: distribution(elapsed),
    },
    policyRefusals,
  };
}

const patchStatusCounts = {
  verified: 0,
  no_change: 0,
  blocked: 0,
  failed: 0,
} satisfies Record<PatchResult["status"], number>;

/** Attempts without a terminal receipt remain unresolved, including process loss. */
export function summarizeOperationTelemetry(
  events: readonly OperationTelemetryEvent[],
) {
  const { attempts, duplicates } = collectAttempts(events);
  // A damaged binding can assign multiple operation IDs to the same scope.
  // Join them before counting, including retries under any of those IDs.
  const aliases = new Map<string, string>();
  function root(id: string): string {
    let current = id;
    while (aliases.has(current)) current = aliases.get(current)!;
    if (id !== current) aliases.set(id, current);
    return current;
  }
  const origins = new Map<string, OperationTelemetryEvent>();
  for (const event of attempts.values()) {
    if (event.reusedResult === true) continue;
    const origin = origins.get(event.usageScopeId);
    if (origin) {
      const from = root(event.operationId);
      const to = root(origin.operationId);
      if (from !== to) aliases.set(from, to);
    }
    if (!origin || event.resumed !== true)
      origins.set(event.usageScopeId, event);
  }
  const operations = new Map<string, boolean>();
  const scans = new Map<string, OperationTelemetryEvent[]>();
  const patches = {
    status: { ...patchStatusCounts, unknown: 0 },
    application: { applied: 0, unchanged: 0, unknown: 0 },
  };
  const outcomes = { completed: 0, failed: 0, canceled: 0, unresolved: 0 };
  const usageCoverage = { complete: 0, partial: 0, unavailable: 0 };
  const durationMs: number[] = [];
  let observedCostUsd = 0;
  let pricedAttempts = 0;
  let reusedAttempts = 0;
  let measuredAttempts = 0;
  const tokensByScope = new Map<string, number>();
  const costsByScope = new Map<string, number>();
  for (const event of attempts.values()) {
    outcomes[event.outcome ?? "unresolved"]++;
    if (event.durationMs !== undefined) durationMs.push(event.durationMs);
    if (event.reusedResult === true) {
      reusedAttempts++;
      continue;
    }
    const origin = origins.get(event.usageScopeId)!;
    const operationId = root(event.operationId);
    if (event.command === "scan") {
      const group = scans.get(operationId) ?? [];
      group.push(event);
      scans.set(operationId, group);
    } else if (event.command === "patch") {
      patches.status[event.patchStatus ?? "unknown"]++;
      patches.application[
        event.patchApplied === true
          ? "applied"
          : event.patchApplied === false
            ? "unchanged"
            : "unknown"
      ]++;
    }
    operations.set(
      operationId,
      operations.get(operationId) === true || event.outcome === "completed",
    );
    usageCoverage[event.measurement?.coverage ?? "unavailable"]++;
    const estimate = event.measurement?.cost?.estimatedUsd;
    const priced = validAmount(estimate);
    if (priced) pricedAttempts++;
    // Without the initial attempt, resumed usage may overlap another scope.
    if (origin.resumed === true) continue;
    const usage = event.measurement?.usage;
    if (
      usage &&
      isSafeNonNegativeInteger(usage.total_tokens) &&
      normalizeTokenUsage({ ...usage })?.total_tokens === usage.total_tokens
    ) {
      tokensByScope.set(
        event.usageScopeId,
        Math.max(
          tokensByScope.get(event.usageScopeId) ?? 0,
          usage.total_tokens,
        ),
      );
      measuredAttempts++;
    }
    if (priced) {
      costsByScope.set(
        event.usageScopeId,
        Math.max(costsByScope.get(event.usageScopeId) ?? 0, estimate),
      );
    }
  }
  let tokenSum = 0;
  for (const tokens of tokensByScope.values()) tokenSum += tokens;
  const observedTokens = Number.isSafeInteger(tokenSum) ? tokenSum : null;
  const newAttempts = attempts.size - reusedAttempts;
  const complete =
    newAttempts > 0 &&
    usageCoverage.complete === newAttempts &&
    measuredAttempts === newAttempts;
  for (const cost of costsByScope.values()) observedCostUsd += cost;
  return {
    operations: operations.size,
    successfulOperations: [...operations.values()].filter(Boolean).length,
    scans: summarizeScanOutcomes(
      Array.from(scans.values(), (attempts) => ({ attempts })),
    ),
    patches,
    attempts: attempts.size,
    outcomes,
    usageCoverage,
    durationMs,
    observedTokens,
    totalTokens: complete ? observedTokens : null,
    observedCostUsd,
    totalEstimatedCostUsd:
      complete &&
      pricedAttempts === newAttempts &&
      costsByScope.size === origins.size
        ? observedCostUsd
        : null,
    pricedAttempts,
    reusedAttempts,
    duplicates,
  };
}
