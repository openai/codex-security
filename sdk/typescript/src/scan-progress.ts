import type { ComponentScanResult } from "./component-scan.js";
import { isRecord } from "./record.js";
import { z } from "zod";
import { scanPhaseSchema, type ScanProgress } from "./worker-progress.js";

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
  read: (signal: AbortSignal, afterCursor?: number) => Promise<unknown>;
  onProgress?: (progress: SavedScanProgress) => void;
  onDeepProgress?: (progress: DeepScanProgress) => void;
  onError?: (error: unknown) => void;
}

export const PROGRESS_POLL_INTERVAL_MS = 5_000;

export class ScanProgressTracker {
  readonly #options: ScanProgressTrackerOptions;
  #timer: NodeJS.Timeout | null = null;
  #pending: Promise<void> | null = null;
  readonly #abortController = new AbortController();
  readonly #lastProgress = { scan: "", deep: "" };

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

  #changed<T>(kind: "scan" | "deep", progress: T | null): progress is T {
    if (progress === null) return false;
    const key = JSON.stringify(progress);
    if (key === this.#lastProgress[kind]) return false;
    this.#lastProgress[kind] = key;
    return true;
  }

  #report(result: unknown, signal: AbortSignal): void {
    const options = this.#options;
    if (!signal.aborted && options.onProgress) {
      const progress = scanProgressFromWorkbench(result);
      if (this.#changed("scan", progress)) options.onProgress(progress);
    }
    if (!signal.aborted && options.onDeepProgress) {
      const progress = deepScanProgressFromWorkbench(result);
      if (this.#changed("deep", progress)) options.onDeepProgress(progress);
    }
  }

  async #publishProgress(signal: AbortSignal) {
    try {
      this.#report(await this.#options.read(signal), signal);
    } catch (error) {
      if (!signal.aborted) throw error;
    }
  }

  /** The findings poll owns this read and handles pagination and terminal delivery. */
  public async readWithFindings(
    afterCursor: number,
    signal: AbortSignal,
  ): Promise<unknown> {
    const combined = AbortSignal.any([signal, this.#abortController.signal]);
    if (combined.aborted) return;
    let result: unknown;
    try {
      try {
        result = await this.#options.read(combined, afterCursor);
      } catch {
        // A failed combined command may still permit both standalone reads.
        if (!combined.aborted) await this.#publishProgress(combined);
        return;
      }
      this.#report(result, combined);
    } catch (error) {
      if (!combined.aborted) this.#options.onError?.(error);
    }
    if (combined.aborted || !isRecord(result)) return;
    if (typeof result["findingUpdatesError"] === "string")
      throw new Error(result["findingUpdatesError"]);
    return result["findingUpdates"];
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

export function scanProgressFromWorkbench(
  result: unknown,
): SavedScanProgress | null {
  if (!isRecord(result) || !isRecord(result["scan"])) return null;
  const progress = result["scan"]["progress"];
  if (!isRecord(progress) || progress["coverage"] === undefined) return null;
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
  if (!isRecord(result) || !isRecord(result["scan"])) return null;
  const progress = result["scan"]["progress"];
  if (!isRecord(progress)) return null;
  const independentReviews = progress["independentReviews"];
  if (independentReviews === undefined) return null;
  const parsed = deepProgressSchema.safeParse(independentReviews);
  if (parsed.success) return parsed.data;
  throw new Error(
    "Codex Security workbench returned invalid Deep Scan progress.",
  );
}
