import type { ComponentScanResult } from "./component-scan.js";
import type { ScanCostTracker, ParentProgressSource } from "./cost.js";
import type { ScanMode } from "./scan-modes.js";
import { asRecord } from "./record.js";
import { isSafeNonNegativeInteger } from "./value.js";
import { z } from "zod";
import {
  scanPhaseSchema,
  type ScanProgress,
  type ScanWorkerStatus,
} from "./worker-progress.js";

const deepProgressSchema = z
  .object({
    completed: z.int().nonnegative(),
    active: z.int().nonnegative(),
    maximum: z.int().positive(),
    consolidating: z.boolean().optional(),
  })
  .transform(({ consolidating, ...counts }) => ({
    ...counts,
    ...(consolidating === undefined ? {} : { consolidating }),
  }));

export interface DeepScanProgress extends z.output<typeof deepProgressSchema> {
  /** Whether the coordinator is reducing results or has finished. */
  consolidating?: boolean;
}

export function formatItemCount(count: number, singular: string): string {
  return count === 1 ? `1 ${singular}` : `${count} ${singular}s`;
}

export function formatComponentFailures(
  failed: number,
  notStarted = 0,
): string {
  return notStarted
    ? `${failed - notStarted} failed, ${notStarted} not started`
    : `${failed} failed`;
}

export function formatComponentSummary({
  sourceFindingCount = 0,
  findingCount = 0,
  deduplication,
}: ComponentScanResult): string {
  const counts = `${formatItemCount(sourceFindingCount, "finding")} → ${formatItemCount(findingCount, "group")}`;
  if (deduplication?.status === "failed") return `${counts} (matching failed)`;
  if (deduplication?.status === "skipped")
    return `${counts} (matching skipped under total cost limit)`;
  return counts;
}

export function formatDeepScanReviews(progress: DeepScanProgress): string {
  return `Reviews: ${progress.completed} completed, ${progress.active} active, cap ${progress.maximum}`;
}

interface ScanProgressTrackerOptions {
  read: (signal: AbortSignal) => Promise<unknown>;
  onProgress?: (progress: SavedScanProgress) => void;
  onDeepProgress?: (progress: DeepScanProgress) => void;
  onError?: (error: unknown) => void;
}

const PROGRESS_POLL_INTERVAL_MS = 5_000;

function reportChanges<T>(report: (update: T) => void) {
  let previous: string | undefined;
  return (update: T | null) => {
    if (update === null) return;
    const snapshot = JSON.stringify(update);
    if (snapshot === previous) return;
    previous = snapshot;
    report(update);
  };
}

export class ScanProgressTracker {
  readonly #options: ScanProgressTrackerOptions;
  #timer: NodeJS.Timeout | null = null;
  #pending: Promise<void> | null = null;
  readonly #abortController = new AbortController();
  readonly #reportScan;
  readonly #reportDeep;

  public constructor(options: ScanProgressTrackerOptions) {
    this.#options = options;
    this.#reportScan = options.onProgress && reportChanges(options.onProgress);
    this.#reportDeep =
      options.onDeepProgress && reportChanges(options.onDeepProgress);
  }

  public start(): void {
    if (this.#timer !== null || this.#abortController.signal.aborted) return;
    const poll = () => {
      if (this.#pending) return;
      void this.refresh().catch((error: unknown) => {
        this.#options.onError?.(error);
      });
    };
    this.#timer = setInterval(poll, PROGRESS_POLL_INTERVAL_MS);
    this.#timer.unref();
    poll();
  }

  public refresh(): Promise<void> {
    const { signal } = this.#abortController;
    if (signal.aborted) return Promise.resolve();
    if (this.#pending) return this.#pending;
    const { promise, resolve } = Promise.withResolvers<void>();
    this.#pending = promise.finally(() => {
      this.#pending = null;
    });
    resolve(this.#publishProgress(signal));
    return this.#pending;
  }

  async #publishProgress(signal: AbortSignal) {
    try {
      const result = await this.#options.read(signal);
      if (signal.aborted) return;
      this.#reportScan?.(scanProgressFromWorkbench(result));
      if (!signal.aborted)
        this.#reportDeep?.(deepScanProgressFromWorkbench(result));
    } catch (error) {
      if (!signal.aborted) throw error;
    }
  }

  public stop(): void {
    if (this.#abortController.signal.aborted) return;
    clearInterval(this.#timer ?? undefined);
    this.#timer = null;
    this.#abortController.abort();
  }
}

const savedProgressSchema = z.object({
  phase: scanPhaseSchema,
  coverage: z
    .object({
      filesTotal: z.int().nonnegative().nullable(),
      closedRows: z.int().nonnegative(),
      worklistRows: z.int().nonnegative(),
    })
    .refine(({ closedRows, worklistRows }) => closedRows <= worklistRows),
});

export interface SavedScanProgress {
  phase: ScanProgress["phase"];
  filesTotal: number | null;
  reviewItems: NonNullable<ScanProgress["reviewItems"]>;
}

function workbenchProgress(result: unknown) {
  const scan = asRecord(asRecord(result)?.["scan"]);
  return asRecord(scan?.["progress"]);
}

export function scanProgressFromWorkbench(
  result: unknown,
): SavedScanProgress | null {
  const progress = workbenchProgress(result);
  if (progress?.["coverage"] === undefined) return null;
  const parsed = savedProgressSchema.safeParse(progress);
  if (!parsed.success) {
    throw new Error("Codex Security workbench returned invalid scan progress.");
  }
  return {
    phase: parsed.data.phase,
    filesTotal: parsed.data.coverage.filesTotal,
    reviewItems: {
      completed: parsed.data.coverage.closedRows,
      total: parsed.data.coverage.worklistRows,
    },
  };
}

export function deepScanProgressFromWorkbench(
  result: unknown,
): DeepScanProgress | null {
  const independentReviews = workbenchProgress(result)?.["independentReviews"];
  if (independentReviews === undefined) return null;
  const parsed = deepProgressSchema.safeParse(independentReviews);
  if (parsed.success) return parsed.data;
  throw new Error(
    "Codex Security workbench returned invalid Deep Scan progress.",
  );
}

// Combine live markers, saved session progress and workbench totals for
// the SDK observer. Only an inventory can revise the accepted file scope.
export function createScanProgressReporter(
  tracker: ScanCostTracker,
  options: {
    mode: ScanMode;
    onProgress: (update: ScanProgress) => void;
    onWorkerStatus?: (status: ScanWorkerStatus) => void;
    isValidating?: () => boolean;
    onObservedPhase?: (phase: ScanProgress["phase"]) => void;
  },
) {
  let scopeFileCount: number | null = null;
  let reviewedFileCount = 0;
  let latestPhase: ScanProgress["phase"] = "preflight";
  let reviewItems: ScanProgress["reviewItems"];
  const report = reportChanges(options.onProgress);
  function setScope(count: number | null) {
    scopeFileCount = count;
    if (count !== null) tracker.setExpectedFilesTotal(count);
  }

  function reportCount(phase: ScanProgress["phase"]) {
    if (scopeFileCount !== null)
      reportProgress({
        phase,
        filesCompleted: reviewedFileCount,
        filesTotal: scopeFileCount,
      });
  }

  function advancePhase(phase: ScanProgress["phase"]) {
    const phases = scanPhaseSchema.options;
    if (phases.indexOf(phase) < phases.indexOf(latestPhase)) return false;
    latestPhase = phase;
    return true;
  }

  const reportProgress = (
    progress: ScanProgress,
    source?: ParentProgressSource,
  ): void => {
    const liveEvent = source?.reconciled === true ? undefined : source?.event;
    const accepted =
      liveEvent === undefined ||
      tracker.recordParentProgress(progress, liveEvent);
    const inventory =
      source?.inventory === true ||
      (progress.phase === "discovery" &&
        reviewedFileCount === 0 &&
        progress.filesCompleted === 0);
    const filesTotal = inventory ? progress.filesTotal : scopeFileCount;
    if (
      filesTotal === null ||
      progress.filesTotal > filesTotal ||
      (!inventory && progress.filesCompleted < reviewedFileCount)
    ) {
      if (accepted && liveEvent !== undefined)
        tracker.deferParentInventory(liveEvent);
      return;
    }
    // Only a direct coordinator message has a known observation time. A
    // command can quote a marker, and session replay may include older turns.
    if (
      options.onObservedPhase &&
      liveEvent !== undefined &&
      asRecord(liveEvent["item"])?.["type"] === "agent_message" &&
      (accepted || tracker.matchesCurrentParentProgress(liveEvent))
    )
      options.onObservedPhase(progress.phase);
    if (!accepted) return;
    if (inventory) setScope(filesTotal);
    reviewedFileCount = progress.filesCompleted;
    if (liveEvent !== undefined)
      tracker.acceptParentProgress(progress, liveEvent);
    if (source !== undefined || options.mode === "deep")
      latestPhase = progress.phase;
    else advancePhase(progress.phase);
    const items = reviewItems ?? progress.reviewItems;
    report({
      phase: options.isValidating?.() ? "validation" : latestPhase,
      filesCompleted: reviewedFileCount,
      filesTotal,
      ...(items && {
        reviewItems: { completed: items.completed, total: items.total },
      }),
    });
  };
  const reportWorkerStatus = (status: ScanWorkerStatus): void => {
    if (options.mode !== "deep") {
      const phase =
        status.phase === "ranking" || status.phase === "file_review"
          ? "discovery"
          : status.phase;
      if (!advancePhase(phase)) return;
    }
    options.onWorkerStatus?.(status);
  };

  return {
    get scopeFileCount() {
      return scopeFileCount;
    },
    register(registration: Record<string, unknown>) {
      latestPhase =
        scanPhaseSchema.safeParse(registration["phase"]).data ?? latestPhase;
      const count = registration["scopeFileCount"];
      setScope(isSafeNonNegativeInteger(count) ? count : null);
      reportCount(latestPhase);
    },
    onSessionProgress(progress: ScanProgress, source?: ParentProgressSource) {
      // Only worker counts use the last accepted parent phase.
      const worker =
        source === undefined || (source.reconciled === true && source.worker);
      reportProgress(
        worker && options.mode !== "deep"
          ? { ...progress, phase: latestPhase }
          : progress,
        source,
      );
    },
    onWorkbenchProgress(progress: SavedScanProgress) {
      reviewItems = progress.reviewItems;
      if (scopeFileCount === null) setScope(progress.filesTotal);
      reportCount(progress.phase);
    },
    startValidation() {
      latestPhase = "validation";
      reportCount(latestPhase);
    },
    reportProgress,
    reportWorkerStatus,
  };
}
