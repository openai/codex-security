import type { ComponentScanResult } from "./component-scan.js";
import type { ScanCostTracker, ParentProgressSource } from "./cost.js";
import type { ScanMode } from "./scan-modes.js";
import { asRecord, isRecord } from "./record.js";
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

export class ScanProgressTracker {
  readonly #options: ScanProgressTrackerOptions;
  #timer: NodeJS.Timeout | null = null;
  #pending: Promise<void> | null = null;
  readonly #abortController = new AbortController();
  #lastDeepProgress: DeepScanProgress | null = null;
  #lastScanProgress: string | null = null;

  public constructor(options: ScanProgressTrackerOptions) {
    this.#options = options;
  }

  public start(): void {
    if (this.#timer !== null || this.#abortController.signal.aborted) return;
    const poll = () => {
      void this.refresh().catch((error: unknown) => {
        this.#options.onError?.(error);
      });
    };
    this.#timer = setInterval(poll, PROGRESS_POLL_INTERVAL_MS);
    this.#timer.unref();
    poll();
  }

  public async refresh(): Promise<void> {
    if (this.#abortController.signal.aborted) return;
    if (this.#pending !== null) return await this.#pending;
    this.#pending = this.#poll();
    try {
      await this.#pending;
    } finally {
      this.#pending = null;
    }
  }

  async #poll(): Promise<void> {
    const { signal } = this.#abortController;
    try {
      const result = await this.#options.read(signal);
      if (signal.aborted) return;
      if (this.#options.onProgress !== undefined) {
        const progress = scanProgressFromWorkbench(result);
        if (progress !== null) {
          const key = JSON.stringify(progress);
          if (key !== this.#lastScanProgress) {
            this.#lastScanProgress = key;
            this.#options.onProgress(progress);
          }
        }
      }
      if (this.#options.onDeepProgress === undefined) return;
      const progress = deepScanProgressFromWorkbench(result);
      if (
        signal.aborted ||
        progress === null ||
        (progress.completed === this.#lastDeepProgress?.completed &&
          progress.active === this.#lastDeepProgress?.active &&
          progress.maximum === this.#lastDeepProgress?.maximum &&
          progress.consolidating === this.#lastDeepProgress?.consolidating)
      ) {
        return;
      }
      this.#lastDeepProgress = progress;
      this.#options.onDeepProgress(progress);
    } catch (error) {
      if (signal.aborted) return;
      throw error;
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
  if (!isRecord(result)) return null;
  const scan = asRecord(result["scan"]);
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
  },
) {
  let scopeFileCount: number | null = null;
  let reviewedFileCount = 0;
  let latestPhase: ScanProgress["phase"] = "preflight";
  let reviewItems: ScanProgress["reviewItems"];
  let lastProgress: string | null = null;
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

  const progressKey = (progress: ScanProgress): string =>
    `${progress.phase}:${progress.filesCompleted}:${progress.filesTotal}:${progress.reviewItems?.completed}:${progress.reviewItems?.total}`;
  const reportProgress = (
    progress: ScanProgress,
    source?: ParentProgressSource,
  ): void => {
    const liveEvent = source?.reconciled === true ? undefined : source?.event;
    if (
      liveEvent !== undefined &&
      !tracker.recordParentProgress(progress, liveEvent)
    )
      return;
    const inventory =
      source?.inventory === true ||
      (progress.phase === "discovery" &&
        reviewedFileCount === 0 &&
        progress.filesCompleted === 0);
    const filesTotal = inventory ? progress.filesTotal : scopeFileCount;
    if (
      filesTotal === null ||
      progress.filesTotal > filesTotal ||
      (source?.inventory !== true &&
        progress.filesCompleted < reviewedFileCount)
    ) {
      if (liveEvent !== undefined) tracker.deferParentInventory(liveEvent);
      return;
    }
    if (inventory) setScope(filesTotal);
    reviewedFileCount = progress.filesCompleted;
    if (liveEvent !== undefined)
      tracker.acceptParentProgress(progress, liveEvent);
    if (
      source !== undefined ||
      options.mode === "deep" ||
      scanPhaseSchema.options.indexOf(progress.phase) >
        scanPhaseSchema.options.indexOf(latestPhase)
    ) {
      latestPhase = progress.phase;
    }
    const update = {
      ...progress,
      phase: options.isValidating?.() ? ("validation" as const) : latestPhase,
      filesTotal,
      ...(reviewItems === undefined ? {} : { reviewItems }),
    };
    const key = progressKey(update);
    if (lastProgress === key) return;
    lastProgress = key;
    options.onProgress(update);
  };
  const reportWorkerStatus = (status: ScanWorkerStatus): void => {
    if (options.mode !== "deep") {
      const phase =
        status.phase === "ranking" || status.phase === "file_review"
          ? "discovery"
          : status.phase;
      if (
        scanPhaseSchema.options.indexOf(phase) <
        scanPhaseSchema.options.indexOf(latestPhase)
      )
        return;
      latestPhase = phase;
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
      setScope(
        typeof count === "number" && Number.isSafeInteger(count) && count >= 0
          ? count
          : null,
      );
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
