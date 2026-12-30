import { isSafeNonNegativeInteger } from "./value.js";
import type { JsonObject } from "./config.js";
import { workbenchArgs } from "./workbench-arguments.js";
import { randomUUID } from "node:crypto";
import {
  lstat,
  mkdir,
  open,
  readFile,
  readdir,
  realpath,
  stat,
} from "node:fs/promises";
import { basename, dirname, join, relative, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { asRecord, isRecord } from "./record.js";
import { errorMessage } from "./errors.js";
import type { ActivityObservations } from "./observed-activities.js";
import { writeAtomicJson } from "./publication-state.js";
import { sessionLines } from "./session-lines.js";
import {
  addModelTokenUsage,
  addTokenUsage,
  estimateScanCostByModel,
  tokenUsage,
  type ModelTokenUsage,
  type ScanCost,
  type ScanPricingContext,
  type ScanTokenUsage,
} from "./cost-model.js";
import type { ScanActivity } from "./scan-activity.js";
import { isScanArtifactDirectory } from "./scan-sessions.js";
import type { ScanProgress } from "./worker-progress.js";
import {
  type MarkerPosition,
  type ProgressItem,
  compareMarkers,
  hasPosition,
  type SessionProgress,
  type SessionCompletion,
  type ParentProgressMarker,
  type ProgressOrder,
  type OrderedProgress,
  type LiveInventory,
  type InventoryEvidence,
  savedProgress,
  liveProgress,
  preferProgress,
  compareProgressOrder,
  compareSourceOrder,
  type StreamedProgressItem,
  progressKey,
} from "./progress-order.js";
import {
  type ScanAccountRateLimit,
  SessionUsage,
  type SessionObservers,
  createMessageProjections,
  readSessionEvent,
  shouldReplaceUsage,
  retainLatestRateLimit,
  isInventoryProgress,
  streamedProgressItem,
  progressItemKey,
  progressItemKeys,
} from "./session-usage.js";
export type {
  ScanAccountRateLimitWindow,
  ScanAccountRateLimit,
} from "./session-usage.js";

export {
  addTokenUsage,
  estimateScanCost,
  formatUsd,
  type ScanCost,
} from "./cost-model.js";

// Older workbenches report only the total.
function budgetModelUsage(value: unknown): ModelTokenUsage {
  const models: ModelTokenUsage = new Map();
  if (!Array.isArray(value)) return models;
  for (const entry of value) {
    const counts = asRecord(entry);
    const model = counts?.["model"];
    const usage = tokenUsage({
      input_tokens: counts?.["inputTokens"],
      cached_input_tokens: counts?.["cachedInputTokens"],
      cache_write_input_tokens: counts?.["cacheWriteInputTokens"],
      cache_write_input_tokens_reported:
        counts?.["cacheWriteInputTokensReported"] === true,
      output_tokens: counts?.["outputTokens"],
      reasoning_output_tokens: counts?.["reasoningOutputTokens"],
    });
    if (typeof model === "string" && usage)
      addModelTokenUsage(models, model, usage);
  }
  return models;
}

export async function readScanBudgetUsage(
  workbench: (args: readonly string[]) => Promise<JsonObject>,
  scanId: string,
  threadId: string,
  validationThreadId?: string | readonly string[],
  requireWorkerUsage = false,
) {
  const result = await workbench(
    workbenchArgs("read-scan-usage", { scanId, threadId, validationThreadId }),
  );
  const counts = {
    input_tokens: result["inputTokens"],
    cached_input_tokens: result["cachedInputTokens"],
    cache_write_input_tokens: result["cacheWriteInputTokens"],
    output_tokens: result["outputTokens"],
    reasoning_output_tokens: result["reasoningOutputTokens"],
  };
  const usage = Object.values(counts).every(Number.isSafeInteger)
    ? tokenUsage({
        ...counts,
        // Older workbenches sum writes without tracking omitted counters.
        cache_write_input_tokens_reported:
          result["cacheWriteInputTokensReported"] === true,
      })
    : null;
  const { coverageScope, warnings, threadCount, missingThreadCount, coverage } =
    result;
  const isStringArray = (value: unknown): value is string[] =>
    Array.isArray(value) && value.every((item) => typeof item === "string");
  const ownership = {
    ...(isStringArray(warnings) && warnings.length ? { warnings } : {}),
    ...(isSafeNonNegativeInteger(threadCount) ? { threadCount } : {}),
    ...(isSafeNonNegativeInteger(missingThreadCount)
      ? { missingThreadCount }
      : {}),
    ...(isStringArray(coverageScope) ? { coverageScope } : {}),
  };
  const models = budgetModelUsage(result["byModel"]);
  if (
    (coverage !== "complete" && coverage !== "partial") ||
    usage === null ||
    usage.total_tokens !== result["totalTokens"]
  )
    return { ...ownership, usage: null, complete: false };

  const workers = asRecord(result["byRole"])?.["workers"];
  const workerCount = asRecord(workers)?.["threadCount"];
  const missingWorkers =
    requireWorkerUsage &&
    (!isSafeNonNegativeInteger(workerCount) || workerCount === 0);
  return {
    ...ownership,
    usage,
    ...(models.size ? { models } : {}),
    complete: coverage === "complete" && !missingWorkers,
    ...(missingWorkers
      ? { missingThreadCount: Math.max(1, ownership.missingThreadCount ?? 0) }
      : {}),
  };
}

export interface ScanUsageObservation {
  /** Latest native measurement in the last reportable total, or null when its time is unknown. */
  readonly tokensUpdatedAt: string | null;
  readonly accountRateLimits: readonly ScanAccountRateLimit[];
}

/** A persisted worker session discovered during this run. Contains no model text. */
export interface ScanWorkerEvent {
  kind: "observed";
  /** Scan-local number shared with activity and session observers. */
  worker: number;
}

export interface ScanSessionEvent {
  threadId: string;
  parentThreadId: string | null;
  worker?: number;
  event: Record<string, unknown>;
}

type ProgressOccurrenceQueues = Map<
  string,
  { indexes: number[]; next: number }
>;

export type ParentProgressSource =
  | {
      event: Readonly<Record<string, unknown>>;
      worker?: never;
      inventory?: never;
    }
  | { event?: never; worker: boolean; inventory?: true };

type WorkerReceipt = {
  threadId: string | null;
  usage: ScanTokenUsage | null;
};

interface SessionReceipt {
  kind: "scan" | "validation" | "review";
  threadId: string;
  attemptId: string;
  startedAt: string;
  usage: ScanTokenUsage | null;
}

type MeasuredUsage = Awaited<ReturnType<typeof readScanBudgetUsage>> & {
  models?: ModelTokenUsage;
};

export interface ScanCostTrackerOptions {
  /** Validated resume session. Null identifies an undated log. */
  parentStartedAt?: number | null;
  codexHome: string;
  pricingContext?: ScanPricingContext;
  model: string;
  repository?: string;
  activityObservations?: ActivityObservations;
  scanDirectory?: string;
  reviewDirectory?: string;
  /** Host-bound store outside model-writable scan artifacts. */
  workerReceipts?: {
    directory: string;
    scanId: string;
    includeWorkers?: boolean;
  };
  maxCostUsd?: number;
  readBudgetUsage?: (
    threadId: string,
    additionalThreadIds: readonly string[],
  ) => ReturnType<typeof readScanBudgetUsage>;
  /** Incomplete costs are measured subtotals, usable for spending limits only. */
  onCost?: (cost: Readonly<ScanCost>, complete: boolean) => void;
  onUsage?: (usage: Readonly<ScanTokenUsage>) => void;
  onMeasurement?: (measurement: Readonly<ScanUsageMeasurement>) => void;
  onUsageObservation?: (observation: ScanUsageObservation) => void;
  onActivity?: (activity: ScanActivity) => void;
  onProgress?: (progress: ScanProgress, source: ParentProgressSource) => void;
  onSessionEvent?: (event: ScanSessionEvent) => void;
  onWorkerEvent?: (event: ScanWorkerEvent) => void;
  onError?: (error: unknown) => void;
  onObservationError?: (error: unknown) => void;
}

export interface ScanUsageMeasurement {
  usage: Readonly<ScanTokenUsage> | null;
  cost: Readonly<ScanCost> | null;
  /** Completeness of usage collection across sessions, not source-code coverage. */
  coverage: "complete" | "partial" | "unavailable";
  observedAt: string;
  threadCount: number;
  missingThreadCount: number;
  /** Known thread/attempt identities for reconciling coverage, not metric labels. */
  coverageScope?: string[];
  /** Workbench diagnostic codes explaining coverage or price completeness. */
  warnings?: string[];
}

/** A measured subtotal can be unpriced, even when every thread reported. */
type MeasuredTokens =
  | { coverage: "unavailable"; usage: null; cost: null }
  | {
      coverage: "partial" | "complete";
      usage: Readonly<ScanTokenUsage>;
      cost: Readonly<ScanCost> | null;
    };

type ObservedMeasurement = ScanUsageMeasurement & MeasuredTokens;

export interface ScanCostSnapshot {
  usage: Readonly<ScanTokenUsage> | null;
  cost: Readonly<ScanCost> | null;
  measurement: ObservedMeasurement;
}

const COST_POLL_INTERVAL_MS = 100;
const SESSION_READ_SIZE = 64 * 1_024;

export class ScanCostTracker {
  readonly #options: ScanCostTrackerOptions;
  #lastBudgetPoll = -Infinity;
  readonly #sessions = new Map<string, SessionUsage>();
  readonly #receipts = new Map<string, SessionReceipt>();
  readonly #workerReceipts = new Map<string, WorkerReceipt>();
  readonly #workers = new Map<string, number>();
  readonly #workerProgress = new Map<
    string,
    { startedAt: number; latest: OrderedProgress }
  >();
  readonly #reportedSessionPositions = new Map<
    string,
    {
      events: number;
      activities: number;
      progress: number;
      source: SessionUsage;
    }
  >();
  readonly #liveParentProgress = new Set<string>();
  readonly #liveParentItems: StreamedProgressItem[] = [];
  #liveParentEvents = new WeakMap<
    Readonly<Record<string, unknown>>,
    StreamedProgressItem
  >();
  #acceptedParent: StreamedProgressItem | null = null;
  // Global coverage admitted from either the live or saved parent projection.
  #parentProgress: OrderedProgress | null = null;
  readonly #parentFacts = new Map<number, OrderedProgress & MarkerPosition>();
  #parentInventory: ParentProgressMarker | null = null;
  #parentInventoryBoundary:
    (ProgressOrder & MarkerPosition & { reviewed: boolean }) | null = null;
  // A bound excludes inventories at or after it without locating the review.
  #parentReviewBefore: (ProgressOrder & { live: StreamedProgressItem }) | null =
    null;
  readonly #readyParentMarkers = new Map<
    ParentProgressMarker,
    StreamedProgressItem
  >();
  #inventoryFrontier: Omit<InventoryEvidence, "progress"> & {
    progress?: ScanProgress;
  } = {
    position: 0,
    markerIndex: -1,
    order: 0,
  };
  #progressOrder = 0;
  #displayedProgress:
    | (ProgressOrder & {
        update: ScanProgress;
        owner: "live" | "parent" | "worker";
      })
    | null = null;
  #matchedParentItems = 0;
  #parentCompletionCursor = 0;
  #indexedParentCompletions = 0;
  #indexedParentItems = 0;
  readonly #parentCompletionKeys: ProgressOccurrenceQueues = new Map();
  readonly #parentItemKeys: ProgressOccurrenceQueues = new Map();
  readonly #pendingParentMatches = new Set<number>();
  #parentSession: SessionUsage | null = null;
  #parentTurnStartKnown = true;
  #parentFrontier = { position: 0, markerIndex: -1 };
  #threadId: string | null = null;
  #observingWorkers = true;
  #timer: NodeJS.Timeout | null = null;
  #pendingUsage: Promise<void> = Promise.resolve();
  #observation?: Promise<void>;
  #measurement: ObservedMeasurement = {
    usage: null,
    cost: null,
    coverage: "unavailable",
    observedAt: new Date().toISOString(),
    threadCount: 0,
    missingThreadCount: 0,
  };

  get #snapshot(): ScanCostSnapshot {
    const measurement = this.#measurement;
    return measurement.coverage === "complete"
      ? { usage: measurement.usage, cost: measurement.cost, measurement }
      : { usage: null, cost: null, measurement };
  }

  #lastCost: string | null = null;
  #lastUsage: string | null = null;
  #lastMeasurement: string | null = null;
  #lastObservation: ScanUsageObservation | null = null;
  #highestFilesCompleted = 0;
  #expectedFilesTotal: number | undefined;
  #parentTurnFilesTotal: number | undefined;
  #inventoryNeedsReconciliation = false;

  public constructor(options: ScanCostTrackerOptions) {
    this.#options = options;
  }

  public setExpectedFilesTotal(filesTotal: number): void {
    this.#parentTurnFilesTotal ??= filesTotal;
    if (
      this.#expectedFilesTotal !== undefined &&
      this.#expectedFilesTotal !== filesTotal
    )
      this.#inventoryNeedsReconciliation = true;
    this.#expectedFilesTotal = filesTotal;
  }

  /** Called before launching a turn, after loading any resumed history. */
  public beginParentTurn(resumed = false): void {
    this.#options.activityObservations?.beginParentTurn();
    this.#parentTurnFilesTotal = this.#expectedFilesTotal;
    this.#parentTurnStartKnown = this.#parentSession !== null || !resumed;
    for (const live of this.#liveParentItems) {
      delete live.after;
    }
    this.#liveParentItems.length = 0;
    this.#liveParentEvents = new WeakMap();
    this.#acceptedParent = null;
    this.#parentInventory = null;
    this.#parentReviewBefore = null;
    if (this.#parentSession !== null) {
      // Retire unmatched copies and pending progress. Historical logs may
      // omit projection kinds emitted by the new turn.
      this.#parentSession.messages = createMessageProjections();
      this.#parentSession.progress.length = 0;
      this.#parentSession.completions.length = 0;
    }
    this.#readyParentMarkers.clear();
    this.#matchedParentItems = 0;
    this.#parentCompletionCursor = 0;
    this.#indexedParentCompletions = 0;
    this.#indexedParentItems = 0;
    this.#parentCompletionKeys.clear();
    this.#parentItemKeys.clear();
    this.#pendingParentMatches.clear();
    this.#liveParentProgress.clear();
  }

  /** Match repeated live output by occurrence only when tracking saved progress. */
  public recordParentItem(event: Readonly<Record<string, unknown>>): void {
    if (this.#options.onProgress === undefined) return;
    const item = event["item"];
    if (
      event["type"] !== "item.completed" ||
      !isRecord(item) ||
      (item["type"] !== "command_execution" &&
        item["type"] !== "agent_message") ||
      this.#liveParentEvents.has(event)
    )
      return;
    const live: StreamedProgressItem = {
      markers: [],
      item: streamedProgressItem(event),
      position: null,
    };
    this.#liveParentItems.push(live);
    this.#liveParentEvents.set(event, live);
    this.#matchParentCompletions();
  }

  /** Observe source identity before applying display/count guards. */
  public recordParentProgress(
    progress: ScanProgress,
    event: Readonly<Record<string, unknown>>,
  ): boolean {
    this.recordParentItem(event);
    const live = this.#liveParentEvents.get(event);
    if (live === undefined) return true;
    // Parsed rows were observed before this live marker even when their
    // file.close is still pending. Do not give that old snapshot a later order.
    for (const session of this.#sessions.values())
      if (session.threadId === this.#threadId)
        for (const saved of session.progress)
          saved.order ??= ++this.#progressOrder;
    const marker = {
      progress,
      index: live.markers.length,
      order: ++this.#progressOrder,
      accepted: false,
    };
    live.markers.push(marker);
    if (isInventoryProgress(progress)) this.#parentInventory = marker;
    if (live.position === null) return true;
    this.#readyParentMarkers.set(marker, live);
    const current = isInventoryProgress(progress)
      ? this.#retainedInventory()
      : this.#parentFacts.get(progress.filesTotal);
    const order = compareMarkers(
      { position: live.position, markerIndex: marker.index },
      this.#parentFrontier,
    );
    return (
      order > 0 ||
      // Polling can admit this completion before live delivery. Its live copy
      // restores progress after worker output or an unmatched live completion;
      // older proved positions and earlier markers remain stale.
      ((this.#displayedProgress?.owner === "worker" ||
        (this.#displayedProgress?.owner === "live" &&
          this.#displayedProgress.position === undefined)) &&
        (order === 0 ||
          (current !== undefined &&
            compareMarkers(current, this.#parentFrontier) === 0 &&
            progressKey(current.progress) === progressKey(progress))))
    );
  }

  /** The session poll may have accepted this report before its live copy. */
  public matchesCurrentParentProgress(
    event: Readonly<Record<string, unknown>>,
  ): boolean {
    const live = this.#liveParentEvents.get(event);
    const marker = live?.markers.at(-1);
    const current = this.#parentProgress;
    if (!live || !marker || !this.#parentIsEligible(current)) return false;
    const order = compareSourceOrder(liveProgress(live, marker), current);
    return (
      order !== undefined &&
      order >= 0 &&
      progressKey(marker.progress) === progressKey(current.progress)
    );
  }

  /** Source acceptance is independent of duplicate observer notifications. */
  public deferParentInventory(event: Readonly<Record<string, unknown>>): void {
    const marker = this.#liveParentEvents.get(event)?.markers.at(-1);
    // Parent inventory can invalidate provisional worker coverage. Reconcile
    // it before displaying anything, so still-eligible coverage never drops.
    if (
      marker !== undefined &&
      marker === this.#parentInventory &&
      this.#parentCoverage() === 0
    )
      marker.accepted = true;
  }

  public acceptParentProgress(
    progress: ScanProgress,
    event: Readonly<Record<string, unknown>>,
  ): void {
    const live = this.#liveParentEvents.get(event);
    if (live === undefined) return;
    const marker = live.markers.at(-1);
    if (marker === undefined) return;
    marker.accepted = true;
    if (progress.filesCompleted > 0) live.reviewMarker ??= marker.index;
    this.#acceptedParent = live;
    const provenance = liveProgress(live, marker);
    this.#parentProgress = { ...provenance, progress };
    this.#rememberParentFact(this.#parentProgress);
    const update = {
      ...progress,
      filesTotal: this.#expectedFilesTotal ?? progress.filesTotal,
    };
    this.#displayedProgress = { update, owner: "live", ...provenance };
    this.#highestFilesCompleted = Math.max(
      this.#highestFilesCompleted,
      progress.filesCompleted,
    );
    this.#liveParentProgress.add(progressKey(progress));
    this.#recordParentBoundary(this.#parentProgress, live, true);
    if (live.position !== null)
      this.#advanceParentFrontier({
        position: live.position,
        markerIndex: marker.index,
      });
  }

  #rememberParentFact(candidate: OrderedProgress): void {
    // Unbound live markers stay in the existing completion queue until their
    // saved occurrence resolves. Inventory markers have their own frontier.
    if (
      !hasPosition(candidate) ||
      !this.#parentSourceIsEligible(candidate) ||
      isInventoryProgress(candidate.progress)
    )
      return;
    const total = candidate.progress.filesTotal;
    const previous = this.#parentFacts.get(total);
    if (
      previous === undefined ||
      !this.#parentSourceIsEligible(previous) ||
      preferProgress(candidate, previous)
    )
      this.#parentFacts.set(total, candidate);
  }

  #parentSourceIsEligible(
    candidate: OrderedProgress,
    projection?: StreamedProgressItem,
  ): boolean {
    const marker = (candidate.live ?? projection)?.markers[
      candidate.markerIndex ?? 0
    ];
    return (
      // Inventory establishes scope; only coverage is bounded by its prefix.
      isInventoryProgress(candidate.progress) ||
      candidate.progress.filesTotal <=
        (candidate.source?.scopeFilesTotal ??
          marker?.scopeFilesTotal ??
          Number.MAX_SAFE_INTEGER)
    );
  }

  #parentIsEligible(
    candidate: OrderedProgress | null,
  ): candidate is OrderedProgress {
    return (
      candidate !== null &&
      this.#parentSourceIsEligible(candidate) &&
      candidate.progress.filesTotal <=
        (this.#expectedFilesTotal ?? Number.MAX_SAFE_INTEGER)
    );
  }

  #parentCoverage() {
    return this.#parentIsEligible(this.#parentProgress)
      ? this.#parentProgress.progress.filesCompleted
      : 0;
  }

  #parentInventoryWitness(): ProgressOrder | undefined {
    const accepted = this.#acceptedParent;
    if (accepted === null) return undefined;
    let witness: ProgressOrder | undefined;
    // Compute one proof for the accepted live prefix. Later unpositioned items
    // keep their predecessors' ordering evidence without gaining a position.
    for (const live of this.#liveParentItems) {
      for (const marker of live.markers) {
        if (isInventoryProgress(marker.progress)) continue;
        const at =
          live.position === null
            ? marker.projection
            : { position: live.position, markerIndex: marker.index };
        if (at === undefined) continue;
        const candidate = { ...at, order: marker.order, live };
        if (
          witness === undefined ||
          (compareSourceOrder(candidate, witness) ?? 0) > 0
        )
          witness = candidate;
      }
      if (live === accepted) break;
    }
    return witness;
  }

  #retainedInventory(): InventoryEvidence | undefined {
    const { progress, ...source } = this.#inventoryFrontier;
    return progress === undefined ? undefined : { progress, ...source };
  }

  #acceptedInventory(): LiveInventory | undefined {
    let accepted: LiveInventory | undefined;
    let precedingAnchor: MarkerPosition | undefined;
    for (const live of this.#liveParentItems) {
      for (const marker of live.markers) {
        if (
          !marker.accepted ||
          !isInventoryProgress(marker.progress) ||
          (live.position !== null &&
            !this.#inventoryPrecedesReview(
              { position: live.position, markerIndex: marker.index },
              live,
            )) ||
          // An unresolved command follows the whole preceding exact completion.
          // That lower bound can exclude it without assigning it a position.
          (live.position === null &&
            precedingAnchor !== undefined &&
            !this.#inventoryPrecedesReview(precedingAnchor))
        )
          continue;
        const candidate = { ...liveProgress(live, marker), marker };
        if (this.#inventoryFollowsReview(candidate)) continue;
        if (
          accepted === undefined ||
          compareProgressOrder(candidate, accepted) > 0
        )
          accepted = candidate;
      }
      if (live.position !== null)
        precedingAnchor = {
          position: live.position,
          markerIndex: live.markers.length,
        };
    }
    return accepted;
  }

  #savedInventorySupersedes(
    saved: InventoryEvidence,
    live: LiveInventory,
    native = this.#parentSession?.completions.some(
      (completion) => completion.kind === "command",
    ),
  ): boolean {
    const source = this.#inventorySourceOrder(saved, live);
    if (source !== undefined) {
      return source >= 0;
    } else if (live.live.after === undefined && !native) {
      // Older logs omit command completions. Their later phase receipts still
      // provide the existing best-effort evidence for a saved inventory.
      const phase = this.#parentFacts.get(saved.progress.filesTotal);
      const row = this.#parentSession?.progress.find(
        (row) => compareMarkers(row, saved) === 0,
      );
      const evidence =
        phase !== undefined && (compareSourceOrder(phase, saved) ?? 0) > 0
          ? phase
          : row === undefined || !this.#unboundParentCopy(row)
            ? saved
            : undefined;
      if (evidence !== undefined && compareProgressOrder(evidence, live) >= 0) {
        // Keep admitted relative authority when a later anchor only narrows
        // an unknown occurrence. Exact source order can still supersede it.
        saved.afterLive = live.live;
        return true;
      }
    }
    return false;
  }

  #inventorySourceOrder(
    saved: InventoryEvidence,
    live: LiveInventory,
  ): number | undefined {
    const source = compareSourceOrder(saved, live);
    if (source !== undefined) return source;
    const projection = saved.source?.projection;
    const marker = projection?.markers[saved.markerIndex];
    // A complete bounded projection preserves live inventory order without
    // identifying the saved occurrence. Count rejection cannot erase that proof.
    if (
      projection !== undefined &&
      marker !== undefined &&
      progressKey(marker.progress) === progressKey(saved.progress)
    )
      return (
        compareSourceOrder(
          { order: marker.order, markerIndex: marker.index, live: projection },
          live,
        ) ?? marker.order - live.order
      );
    return saved.afterLive === live.live ? 1 : undefined;
  }

  #projectParentInventory(): void {
    const saved = this.#retainedInventory();
    const live = this.#acceptedInventory();
    const selected =
      saved !== undefined &&
      (live === undefined || this.#savedInventorySupersedes(saved, live))
        ? saved
        : live;
    if (selected === saved && saved !== undefined) {
      if (saved.source !== undefined) saved.source.inventoryAdmitted = true;
      if (saved.afterLive !== undefined)
        this.#inventoryFrontier.afterLive = saved.afterLive;
    }
    const invalidated =
      selected === undefined &&
      this.#liveParentItems.some((item) =>
        item.markers.some(
          (marker) => marker.accepted && isInventoryProgress(marker.progress),
        ),
      );
    // Empty source history does not override a caller's explicit scope update.
    // Roll back only when observed inventory authority has lost eligibility.
    const filesTotal =
      selected?.progress.filesTotal ??
      (invalidated ? this.#parentTurnFilesTotal : undefined);
    if (filesTotal !== undefined) {
      // Scope recovered here has not necessarily reached the API, including
      // its first assignment when registration supplied no file count.
      if (filesTotal !== this.#expectedFilesTotal)
        this.#inventoryNeedsReconciliation = true;
      this.setExpectedFilesTotal(filesTotal);
    }
  }

  #recordParentBoundary(
    candidate: OrderedProgress,
    projection?: StreamedProgressItem,
    admitted = false,
  ): void {
    const { progress, position, markerIndex = 0 } = candidate;
    let reviewed = progress.filesCompleted > 0;
    const eligible = this.#parentSourceIsEligible(candidate, projection);
    if (position === undefined) {
      if (reviewed && admitted && projection?.after !== undefined && eligible) {
        const marker = projection.markers[markerIndex]!;
        const previous = this.#parentReviewBefore;
        if (
          previous === null ||
          projection.after < previous.live.after! ||
          (projection.after === previous.live.after &&
            marker.order < previous.order)
        )
          this.#parentReviewBefore = {
            order: marker.order,
            markerIndex,
            live: projection,
          };
      }
      return;
    }
    const boundary = this.#parentInventoryBoundary;
    const order = boundary
      ? compareMarkers({ position, markerIndex }, boundary)
      : 0;
    // Eligible source progress can start review without winning the display.
    // Merely locating a rejected oversized marker cannot fix that cutoff.
    if (reviewed && !eligible) {
      if (boundary?.reviewed && order === 0)
        // Retire the contradicted cutoff while preserving its source position
        // as an ordering witness for preceding inventory.
        boundary.reviewed = false;
      if (projection === undefined) return;
      // A bounded current completion still orders its preceding inventory.
      // Scope-ineligible progress supplies that witness, not a reviewed cutoff.
      reviewed = false;
    }
    if (isInventoryProgress(progress)) return;
    const orderInLive = projection?.markers[markerIndex]?.order ?? 0;
    // Before review starts, each later phase can establish its preceding
    // inventory. Once coverage starts, preserve the first reviewed boundary.
    if (
      boundary === null ||
      (reviewed
        ? !boundary.reviewed || order < 0
        : !boundary.reviewed && order > 0)
    )
      this.#parentInventoryBoundary = {
        position,
        markerIndex,
        reviewed,
        live: projection,
        order: orderInLive,
      };
    else if (order === 0 && projection !== undefined) {
      boundary.live = projection;
      boundary.order = orderInLive;
    }
  }

  #recordParentSourceBoundaries(
    acceptedAtStart: StreamedProgressItem | null,
  ): InventoryEvidence | undefined {
    const session = this.#parentSession;
    if (session === null) return;
    const native = session.completions.some(
      (completion) => completion.kind === "command",
    );
    const projectedItems = new Set<StreamedProgressItem>();
    for (const completion of session.completions)
      if (completion.projection !== undefined)
        projectedItems.add(completion.projection);
    this.#parentReviewBefore = null;
    for (const live of this.#liveParentItems) {
      for (const marker of live.markers) delete marker.projection;
      if (
        live.position === null &&
        live.after !== undefined &&
        !projectedItems.has(live)
      )
        // Complete projections get their eligibility from the ordered rows
        // below. Only omitted admitted reviews contribute this upper bound.
        for (const marker of live.markers)
          if (marker.accepted && marker.progress.filesCompleted > 0)
            this.#recordParentBoundary(liveProgress(live, marker), live, true);
    }
    const authority = this.#acceptedInventory();
    // Legacy logs without command positions keep the established live scope.
    // An old copied preview cannot replace it merely by being read later.
    let filesTotal =
      !native &&
      authority?.live.position === null &&
      authority.live.after === undefined
        ? authority.progress.filesTotal
        : this.#parentTurnFilesTotal;
    let inventory: InventoryEvidence | LiveInventory | undefined;
    let savedInventory: InventoryEvidence | undefined;
    const scopeAt = (
      candidate: InventoryEvidence,
      completion?: SessionCompletion,
    ) => {
      if (
        !native ||
        inventory !== undefined ||
        authority?.live.position !== null ||
        Number.isFinite(authority.live.after)
      )
        return filesTotal;
      if (
        candidate.markerIndex < authority.marker.index &&
        completion?.item?.kind === "command" &&
        completion.item.outputDigest === authority.live.item?.outputDigest
      )
        // Complete output agreement proves marker layout, not occurrence.
        // A command's later inventory cannot justify its own earlier coverage.
        return filesTotal;
      // An initial estimate is not source proof against an admitted inventory
      // missing from persistence. Keep it for rows known or observed before
      // that live authority; unresolved later rows retain the admitted scope.
      const order =
        this.#inventorySourceOrder(candidate, authority) ??
        (candidate.order === 0 ? 1 : candidate.order - authority.order);
      return order < 0 ? filesTotal : authority.progress.filesTotal;
    };
    let liveIndex = 0;
    const applyBounds = (position: number) => {
      while (liveIndex < this.#liveParentItems.length) {
        const live = this.#liveParentItems[liveIndex]!;
        if (live.position !== null || live.after === undefined) {
          liveIndex++;
          continue;
        }
        if (live.after > position) break;
        liveIndex++;
        // Every marker remains available. A rejected trailing zero must not
        // replace inventory whose order still proves it precedes review.
        for (const marker of live.markers) {
          if (
            !isInventoryProgress(marker.progress) ||
            // A bound orders a lossy inventory but does not admit its scope.
            // Unaccepted inventory needs a complete projection or corroboration.
            (!marker.accepted && !projectedItems.has(live))
          )
            continue;
          const bounded = { ...liveProgress(live, marker), marker };
          if (
            // An upper bound does not place this inventory at the anchor.
            // Unknown relative order cannot revoke already admitted scope.
            !this.#inventoryFollowsReview(bounded) &&
            (inventory === undefined ||
              ("marker" in inventory
                ? compareProgressOrder(inventory, bounded) < 0
                : !this.#savedInventorySupersedes(inventory, bounded, native)))
          ) {
            inventory = bounded;
            filesTotal = bounded.progress.filesTotal;
          }
        }
      }
    };
    const recordInventory = (candidate: InventoryEvidence) => {
      const retained = this.#retainedInventory();
      inventory =
        retained !== undefined && compareMarkers(retained, candidate) === 0
          ? retained
          : candidate;
      savedInventory = inventory;
      filesTotal = candidate.progress.filesTotal;
    };
    let completionIndex = 0;
    const remainingMarkers = (completion: SessionCompletion) => {
      applyBounds(completion.position);
      const live = completion.projection;
      if (
        completion.kind !== "command" ||
        live?.position !== completion.position
      )
        return;
      // Exact command identity also locates markers omitted by persistence.
      // Finish that command before examining the next saved source position.
      for (
        let index = (completion.lastCommandProgress?.markerIndex ?? -1) + 1;
        index < live.markers.length;
        index++
      ) {
        const marker = live.markers[index]!;
        const candidate = {
          ...liveProgress(live, marker),
          position: completion.position,
        };
        marker.scopeFilesTotal = scopeAt(candidate, completion);
        if (isInventoryProgress(marker.progress)) {
          if (this.#inventoryPrecedesReview(candidate, live))
            recordInventory(candidate);
        } else this.#recordParentBoundary(candidate);
      }
    };
    for (const saved of session.progress) {
      while (
        completionIndex < session.completions.length &&
        session.completions[completionIndex]!.position < saved.position
      )
        remainingMarkers(session.completions[completionIndex++]!);
      const completion = session.completions[completionIndex];
      applyBounds(saved.position);
      saved.projection =
        completion?.position === saved.position
          ? completion.projection
          : undefined;
      const projected = saved.projection?.markers[saved.markerIndex];
      if (saved.kind === "duplicate") continue;
      const candidate = savedProgress(saved);
      const progress = candidate.progress;
      saved.scopeFilesTotal = scopeAt(
        candidate,
        completion?.position === saved.position ? completion : undefined,
      );
      const exact = completion?.projection?.position === saved.position;
      const nativeOccurrence =
        this.#parentTurnStartKnown && saved.kind === "completion";
      if (projected !== undefined) {
        projected.scopeFilesTotal = saved.scopeFilesTotal;
        if (progressKey(projected.progress) === progressKey(progress))
          projected.projection = {
            position: saved.position,
            markerIndex: saved.markerIndex,
          };
      }
      if (isInventoryProgress(progress)) {
        // Source eligibility follows the inventory at this position, not the
        // display scope at the start or end of a poll. The retained rows make
        // this ordered pass identical for every partition of the same input.
        if (this.#inventoryPrecedesReview(saved, saved.projection, saved)) {
          if (exact || nativeOccurrence || !this.#unboundParentCopy(saved))
            recordInventory(candidate);
          else if (
            authority !== undefined &&
            progressKey(progress) === progressKey(authority.progress) &&
            (compareSourceOrder(candidate, authority) ?? 0) >= 0
          ) {
            // A duplicate can restate the admitted legacy scope without proving
            // an occurrence or becoming eligible for another notification.
            inventory = authority;
            filesTotal = authority.progress.filesTotal;
          }
        }
        continue;
      }
      if (
        projected !== undefined ||
        // Native current-turn review rows have their own source evidence. Their
        // eligibility does not depend on the provisional display frontier.
        (nativeOccurrence && progress.filesCompleted > 0) ||
        this.#savedParentProgressIsCurrent(saved, acceptedAtStart) ||
        (saved.kind !== "receipt" &&
          progress.filesCompleted > 0 &&
          this.#liveParentProgress.has(progressKey(progress)))
      )
        this.#recordParentBoundary(
          candidate,
          projected === undefined ? undefined : saved.projection,
        );
    }
    while (completionIndex < session.completions.length)
      remainingMarkers(session.completions[completionIndex++]!);
    return savedInventory;
  }

  #precedesParentBoundary(at: MarkerPosition): boolean {
    const first = this.#parentInventoryBoundary;
    return first !== null && compareMarkers(at, first) < 0;
  }

  #inventoryAllowedInCompletion(
    live: StreamedProgressItem | undefined,
    markerIndex: number,
  ): boolean {
    return (
      live?.reviewMarker === undefined ||
      markerIndex < live.reviewMarker ||
      live.markers[markerIndex]?.accepted !== false
    );
  }

  #inventoryPrecedesReview(
    at: MarkerPosition,
    live?: StreamedProgressItem,
    source?: SessionProgress,
  ): boolean {
    return (
      (source?.inventoryAdmitted === true ||
        this.#inventoryAllowedInCompletion(live, at.markerIndex)) &&
      at.position < (this.#parentReviewBefore?.live.after ?? Infinity) &&
      (this.#parentInventoryBoundary?.reviewed !== true ||
        this.#precedesParentBoundary(at))
    );
  }

  #inventoryFollowsReview(inventory: LiveInventory): boolean {
    const { live, marker } = inventory;
    const projection = marker.projection;
    // A complete projection can exclude this inventory even though its live
    // occurrence remains unknown. A mere upper bound cannot do so.
    if (projection !== undefined && !this.#inventoryPrecedesReview(projection))
      return true;
    if (!this.#inventoryAllowedInCompletion(live, marker.index)) return true;

    const follows = (review: ProgressOrder) => {
      const relation = compareSourceOrder(inventory, review);
      if (relation !== undefined) return relation >= 0;
      // Resolved projections and bounded omitted reviews preserve live order
      // without assigning a saved position to either completion.
      return review.live !== undefined && inventory.order >= review.order;
    };
    const boundary = this.#parentInventoryBoundary;
    return (
      (boundary?.reviewed === true && follows(boundary)) ||
      (this.#parentReviewBefore !== null && follows(this.#parentReviewBefore))
    );
  }

  #advanceParentFrontier(at: Partial<MarkerPosition>): void {
    if (hasPosition(at) && compareMarkers(at, this.#parentFrontier) > 0)
      this.#parentFrontier = {
        position: at.position,
        markerIndex: at.markerIndex,
      };
  }

  #boundParentCommands(
    session: SessionUsage,
    start = 0,
    end = this.#liveParentItems.length,
    completionIndex = 0,
  ): void {
    const items = this.#liveParentItems;
    const { completions } = session;
    // Exact-only intervals require neither source scans nor alias indexes.
    while (start < end && items[start]!.position !== null) start++;
    if (
      start === end ||
      !this.#parentTurnStartKnown ||
      !completions.some((completion) => completion.kind === "command")
    )
      return;
    while (start < end) {
      if (items[start]!.position !== null) {
        start++;
        continue;
      }
      let stop = start;
      while (stop < end && items[stop]!.position === null) stop++;
      const before = items[start - 1]?.position ?? 0;
      const after = items[stop]?.position ?? Infinity;
      type Copies = {
        rows: SessionCompletion[];
        seen: number;
        taken: number[];
      };
      const saved = new Map<string, Copies>();
      while (
        completionIndex < completions.length &&
        completions[completionIndex]!.position < after
      ) {
        const completion = completions[completionIndex++]!;
        if (
          completion.position <= before ||
          completion.item?.kind !== "command"
        )
          continue;
        // Bounded projections are derived from this interval, not occurrences.
        // Rebuild them when a later completion provides a tighter bound.
        if (completion.projection?.position === null)
          delete completion.projection;
        const key = completion.item.outputDigest;
        const copies = saved.get(key);
        if (copies) copies.rows.push(completion);
        else saved.set(key, { rows: [completion], seen: 0, taken: [] });
      }
      // Count every preceding command with the same persisted output. Only
      // earlier reservations of this exact full output don't need a copy.
      function fullOutput(item: ProgressItem) {
        if (item.outputDigest !== item.persistedOutputDigest)
          return saved.get(item.outputDigest);
      }
      for (let index = start; index < stop; index++) {
        const { item } = items[index]!;
        if (item?.kind !== "command") continue;
        const full = fullOutput(item);
        const persisted = saved.get(item.persistedOutputDigest);
        const direct = full?.rows[full.taken.length];
        const copy =
          persisted?.rows[persisted.seen - (full?.taken.length ?? 0)];
        if (persisted) persisted.seen++;
        if (full && direct && (!copy || direct.position < copy.position))
          full.taken.push(index);
      }
      // Undo each reservation in reverse to recover the counts before that
      // command. Only a choice of the full output needs to be remembered.
      let bound = after;
      function latestCopy(copies: Copies | undefined, first: number) {
        if (!copies) return;
        const { rows } = copies;
        while (rows.length && rows.at(-1)!.position >= bound) rows.pop();
        if (rows.length > first) return rows.at(-1);
      }
      for (let index = stop - 1; index >= start; index--) {
        const live = items[index]!;
        bound = Math.min(bound, live.after ?? Infinity);
        const progress = live.markers.at(-1)?.progress;
        const item = live.item?.kind === "command" ? live.item : undefined;
        const full = item && fullOutput(item);
        const persisted = item && saved.get(item.persistedOutputDigest);
        if (full?.taken.at(-1) === index) full.taken.pop();
        if (persisted) persisted.seen--;
        if (!item || progress === undefined) {
          if (bound !== Infinity) live.after = bound;
          continue;
        }
        const first = full?.taken.length ?? 0;
        const shared = persisted ? persisted.seen - first : 0;
        const direct = latestCopy(full, first);
        const copy = latestCopy(persisted, shared);
        const latest =
          copy && (!direct || copy.position > direct.position) ? copy : direct;
        if (
          !latest &&
          first === 0 &&
          shared === 0 &&
          bound === Infinity &&
          !isInventoryProgress(progress)
        )
          continue;
        const visible = latest?.lastCommandProgress;
        if (
          bound !== Infinity &&
          latest &&
          visible &&
          visible.markerIndex === live.markers.length - 1 &&
          progressKey(visible.update) === progressKey(progress)
        ) {
          latest.projection = live;
          // A preceding completion ends before this projection's inclusive edge.
          live.after = Math.min(live.after ?? Infinity, visible.position + 1);
          bound = Math.min(bound, visible.position);
        } else live.after = bound;
      }
      start = stop + 1;
    }
  }

  #matchParentCompletions(): void {
    if (this.#parentSession === null || !this.#parentTurnStartKnown) return;
    const completions = this.#parentSession.completions;
    // Ordinary live completions can be dropped by native queue backpressure.
    // Match ordered signatures, not list indexes. Identical output signatures
    // remain ambiguous; use the earliest compatible occurrence after our anchor.
    const items = this.#liveParentItems;
    // Keep unmatched candidates across polls if a partial replay fails.
    const pending = this.#pendingParentMatches;
    const recorded = this.#parentCompletionKeys;
    const streamed = this.#parentItemKeys;
    function refresh(key: string) {
      const queue = streamed.get(key);
      if (!queue) return;
      const index = queue.indexes[queue.next]!;
      if (recorded.has(key)) pending.add(index);
      else if (pending.has(index)) {
        // A skipped signature may leave the full or truncated copy available.
        const keys = progressItemKeys(items[index]!.item!);
        if (!keys.some((other) => recorded.has(other))) pending.delete(index);
      }
    }
    function add(index: number, key: string, queues: ProgressOccurrenceQueues) {
      const queue = queues.get(key);
      if (queue) queue.indexes.push(index);
      else queues.set(key, { indexes: [index], next: 0 });
      refresh(key);
    }
    while (this.#indexedParentCompletions < completions.length) {
      const index = this.#indexedParentCompletions++;
      const item = completions[index]!.item;
      if (item !== null) add(index, progressItemKey(item), recorded);
    }
    while (this.#indexedParentItems < items.length) {
      const index = this.#indexedParentItems++;
      const item = items[index]!.item;
      if (item !== null)
        for (const key of progressItemKeys(item)) add(index, key, streamed);
    }
    // Each pending index is the earliest live occurrence of a saved key.
    // A match consumes every preceding item, so none are scanned twice.
    const first = this.#matchedParentItems;
    for (let index = first; pending.size && index < items.length; index++) {
      if (!pending.delete(index)) continue;
      const live = items[index]!;
      if (live.item === null) continue;
      let matched = Infinity;
      for (const key of progressItemKeys(live.item)) {
        const queue = recorded.get(key);
        if (queue) matched = Math.min(matched, queue.indexes[queue.next]!);
      }
      if (matched === Infinity) continue;
      live.position = completions[matched]!.position;
      completions[matched]!.projection = live;
      for (const marker of live.markers)
        this.#readyParentMarkers.set(marker, live);
      this.#boundParentCommands(
        this.#parentSession,
        this.#matchedParentItems,
        index + 1,
        this.#parentCompletionCursor,
      );
      const changed = new Set<string>();
      const remove = (key: string, queues: ProgressOccurrenceQueues) => {
        const queue = queues.get(key)!;
        if (++queue.next === queue.indexes.length) queues.delete(key);
        changed.add(key);
      };
      // A compatible later anchor lets both prefixes advance. Without an
      // anchor, retain compact unmatched signatures: reads can precede writes
      // or native persistence can fail and later retry. Neither blocks other
      // compatible signatures, and each occurrence is indexed/consumed once.
      while (this.#matchedParentItems <= index) {
        const previous = items[this.#matchedParentItems++]!;
        if (previous.position === null && previous.item?.kind !== "command")
          previous.after = Math.min(previous.after ?? Infinity, live.position);
        if (previous.item === null) continue;
        for (const key of progressItemKeys(previous.item))
          remove(key, streamed);
        if (previous.position !== null) previous.item = null;
      }
      while (this.#parentCompletionCursor <= matched) {
        const saved = completions[this.#parentCompletionCursor++]!;
        if (saved.item === null) continue;
        remove(progressItemKey(saved.item), recorded);
        if (saved.position === live.position) saved.item = null;
      }
      for (const key of changed) refresh(key);
    }
  }

  #corroboratedInventory(
    live: StreamedProgressItem,
    marker: ParentProgressMarker,
    inventoryWitness?: ProgressOrder,
  ): InventoryEvidence | undefined {
    if (
      !this.#parentTurnStartKnown ||
      marker.progress.filesCompleted === 0 ||
      live.position === null
    )
      return undefined;
    let inventory: ParentProgressMarker | undefined;
    let pending: StreamedProgressItem | undefined;
    for (
      let index = this.#liveParentItems.indexOf(live) - 1;
      index >= 0;
      index--
    ) {
      const candidate = this.#liveParentItems[index]!;
      inventory = candidate.markers.findLast(
        (observed) =>
          (observed.accepted || observed === this.#parentInventory) &&
          isInventoryProgress(observed.progress) &&
          observed.progress.filesTotal === marker.progress.filesTotal,
      );
      if (inventory !== undefined) {
        pending = candidate;
        break;
      }
    }
    if (
      inventory === undefined ||
      pending === undefined ||
      !this.#inventoryAllowedInCompletion(pending, inventory.index)
    )
      return undefined;
    let position = pending.position;
    if (position === null) {
      const item = pending.item;
      if (item?.kind !== "command") return undefined;
      for (const completion of this.#parentSession?.completions ?? []) {
        if (
          completion.item?.kind !== "command" ||
          completion.item.outputDigest !== item.persistedOutputDigest
        )
          continue;
        if (position !== null) return undefined;
        position = completion.position;
      }
    }
    // A retained source row may have supplied scope before its lossy live copy
    // arrived. Reusing that receipt does not locate the live command.
    const source = this.#inventoryFrontier.source;
    const admittedSource =
      source?.inventoryAdmitted === true &&
      source.position === position &&
      source.markerIndex === inventory.index &&
      progressKey(source.update) === progressKey(inventory.progress);
    if (position === null) return undefined;
    const after = {
      position,
      markerIndex: inventory.index,
      order: inventory.order,
    };
    const review = { position: live.position, markerIndex: marker.index };
    // A lossy copy bounds the whole command. Only an exact match can
    // distinguish its markers, or a retained source can confirm admission.
    const exact = pending.position !== null;
    const bounded = exact
      ? compareMarkers(after, this.#inventoryFrontier) >= 0 &&
        compareMarkers(after, review) < 0
      : (position > this.#inventoryFrontier.position ||
          (position === this.#inventoryFrontier.position && admittedSource)) &&
        position < review.position;
    if (
      !bounded ||
      !this.#inventoryPrecedesReview(
        exact ? after : { position, markerIndex: 0 },
      )
    )
      return undefined;
    const later = this.#parentSession?.progress.findLast(
      (saved) =>
        saved.kind !== "duplicate" &&
        isInventoryProgress(saved.update) &&
        (exact
          ? compareMarkers(saved, after) > 0
          : saved.position > position) &&
        compareMarkers(saved, review) < 0 &&
        this.#parentInventoryAdmission(
          saved,
          null,
          { live: pending, after },
          inventoryWitness,
        ) !== "retained",
    );
    if (later !== undefined) {
      later.order ??= ++this.#progressOrder;
      return { ...savedProgress(later), afterLive: pending };
    }
    // Corroboration admits scope without relocating the inventory to the review.
    if (exact) return { ...after, progress: inventory.progress };
    inventory.accepted = true;
  }

  #reconcileParentProgress(): ProgressOrder | undefined {
    const ready = [...this.#readyParentMarkers];
    this.#readyParentMarkers.clear();
    for (const [marker, live] of ready) {
      if (live.position === null) continue;
      const candidate = liveProgress(live, marker);
      this.#rememberParentFact(candidate);
      if (!marker.accepted) continue;
      this.#recordParentBoundary(candidate, live);
      const source = { position: live.position, markerIndex: marker.index };
      if (this.#parentProgress?.order === marker.order)
        Object.assign(this.#parentProgress, source);
      if (
        this.#displayedProgress?.owner !== "worker" &&
        this.#displayedProgress?.order === marker.order
      )
        Object.assign(this.#displayedProgress, source);
    }
    if (this.#parentSession !== null)
      this.#boundParentCommands(this.#parentSession);
    const acceptedAtStart = this.#acceptedParent;
    // Source proof and its eligible review cutoff precede inventory admission.
    // A count-rejected review can invalidate a later provisional inventory.
    const sourceInventory = this.#recordParentSourceBoundaries(acceptedAtStart);
    let witnessParent = this.#acceptedParent;
    let inventoryWitness = this.#parentInventoryWitness();
    if (
      !this.#inventoryPrecedesReview(
        this.#inventoryFrontier,
        this.#inventoryFrontier.live ??
          this.#inventoryFrontier.source?.projection,
        this.#inventoryFrontier.source,
      )
    )
      this.#inventoryFrontier = { position: 0, markerIndex: -1, order: 0 };
    const acceptedInventory = this.#acceptedInventory();
    let corrected:
      (OrderedProgress & { owner: "worker" | "live" | "parent" }) | null = null;
    for (const [marker, live] of ready) {
      const position = live.position;
      if (position === null) continue;
      const at = { position, markerIndex: marker.index };
      const corroborated = this.#corroboratedInventory(
        live,
        marker,
        inventoryWitness,
      );
      const progress = corroborated?.progress ?? marker.progress;
      if (
        marker === this.#parentInventory &&
        !marker.accepted &&
        this.#parentCoverage() > 0 &&
        this.#parentInventoryBoundary?.reviewed !== true
      ) {
        // A read can reach EOF before the next completion is appended, then
        // receive both live items while file.close is pending. Keep the compact
        // inventory proof until the admitted review's source position resolves.
        this.#readyParentMarkers.set(marker, live);
        continue;
      }
      if (
        (corroborated !== undefined ||
          ((marker === acceptedInventory?.marker ||
            marker === this.#parentInventory) &&
            this.#inventoryPrecedesReview(at, live))) &&
        isInventoryProgress(progress) &&
        compareMarkers(at, this.#inventoryFrontier) >= 0
      ) {
        // A saved occurrence remains authoritative when its live copy arrives
        // after polling consumed it, even if provisional coverage rejects it.
        // Inventory may precede already-admitted review even when its full live
        // marker arrives later. For lossy output, the real matched review marks
        // the scope-proof boundary; the missing inventory position stays unknown.
        this.#inventoryFrontier = corroborated ?? {
          ...liveProgress(live, marker),
          position,
        };
      }
    }
    if (
      acceptedInventory !== undefined &&
      acceptedInventory.marker === this.#parentInventory &&
      acceptedInventory.live.position === null &&
      this.#parentCoverage() === 0 &&
      acceptedInventory.order > (this.#parentProgress?.order ?? 0)
    ) {
      // This live inventory was accepted for deferred scope reconciliation;
      // its saved occurrence remains unknown until source matching resolves it.
      this.#acceptedParent = acceptedInventory.live;
      this.#parentProgress = acceptedInventory;
      this.#liveParentProgress.add(progressKey(acceptedInventory.progress));
      corrected = { ...acceptedInventory, owner: "live" };
      witnessParent = this.#acceptedParent;
      inventoryWitness = this.#parentInventoryWitness();
    }
    // Recover eligible retained source authority before a baseline rollback
    // could temporarily revive an out-of-scope parent or worker phase.
    if (
      this.#retainedInventory() === undefined &&
      this.#acceptedInventory() === undefined &&
      sourceInventory?.source !== undefined
    ) {
      const admission = this.#parentInventoryAdmission(
        sourceInventory.source,
        acceptedAtStart,
        undefined,
        inventoryWitness,
      );
      if (admission === "current" || admission === "proven")
        this.#inventoryFrontier = sourceInventory;
    }
    const inventory = this.#retainedInventory();
    this.#projectParentInventory();
    const inventoryChanged = this.#inventoryNeedsReconciliation;
    this.#inventoryNeedsReconciliation = false;
    const parentIneligible =
      this.#parentProgress !== null &&
      !this.#parentIsEligible(this.#parentProgress);
    const inventoryReconciled = inventoryChanged || parentIneligible;
    let workerCoverage: number;
    if (inventoryReconciled) {
      let retainedWorker: OrderedProgress | null = null;
      // Rebuild from eligible receipts before choosing a phase. A newly
      // admitted marker can still lose to another rollout of the same worker.
      const admitted = new Set<OrderedProgress>();
      this.#workerProgress.clear();
      for (const {
        source: session,
      } of this.#reportedSessionPositions.values()) {
        if (session.threadId === null || session.threadId === this.#threadId)
          continue;
        for (const [total, pending] of session.pendingWorkerProgress) {
          const latest = session.latestProgress?.progress;
          if (
            total > this.#expectedFilesTotal! ||
            (latest &&
              (total !== latest.filesTotal ||
                pending.progress.filesCompleted < latest.filesCompleted))
          )
            continue;
          if (preferProgress(pending, session.latestProgress))
            session.latestProgress = pending;
          session.pendingWorkerProgress.delete(total);
          admitted.add(pending);
        }
        const latest = session.latestProgress;
        if (latest && latest.progress.filesTotal <= this.#expectedFilesTotal!)
          this.#retainWorkerProgress(
            session.threadId,
            session.startedAt,
            latest,
          );
      }
      for (const { latest } of this.#workerProgress.values()) {
        if (retainedWorker === null || latest.order > retainedWorker.order)
          retainedWorker = latest;
        if (
          (parentIneligible || admitted.has(latest)) &&
          (corrected === null || latest.order > corrected.order)
        )
          corrected = { ...latest, owner: "worker" };
      }
      const parent = parentIneligible ? null : this.#parentProgress;
      const parentCount = parent?.progress.filesCompleted ?? 0;
      // Project the phase from the greatest eligible coverage. A zero-count
      // inventory establishes scope but cannot mask restored worker progress.
      workerCoverage = this.#workerCoverage;
      if (
        retainedWorker !== null &&
        workerCoverage > parentCount &&
        (corrected === null ||
          (corrected.owner !== "worker" &&
            workerCoverage > corrected.progress.filesCompleted))
      )
        corrected = { ...retainedWorker, owner: "worker" };
      this.#highestFilesCompleted = Math.max(parentCount, workerCoverage);
      if (this.#parentSession !== null)
        this.#parentSession.latestProgress = parent && {
          progress: parent.progress,
          order: parent.order,
        };
    } else workerCoverage = this.#workerCoverage;
    // Compare a parent against aggregate worker coverage, not the last shard's count.
    const preferCorrection = (candidate: OrderedProgress) =>
      preferProgress(
        candidate,
        corrected,
        corrected?.owner === "worker" ? workerCoverage : undefined,
      );
    for (const currentCompletion of this.#liveParentItems) {
      if (
        currentCompletion.position !== null ||
        // Unfamiliar projections supply no source identity. Keep the existing
        // recovery of an admitted completion's remaining parsed markers.
        (currentCompletion.item === null &&
          !currentCompletion.markers.some((marker) => marker.accepted))
      )
        continue;
      // A bound orders other completions; it does not retire later markers
      // inside any retained completion. Scope can make those markers eligible
      // after provisional worker coverage prevented their live admission.
      for (const marker of currentCompletion.markers) {
        const progress = marker.progress;
        const candidate = liveProgress(currentCompletion, marker);
        if (
          marker.accepted ||
          !this.#parentIsEligible(candidate) ||
          // Inventory has its own admission path. A rejected inventory cannot
          // become a phase merely because coverage later falls to zero.
          isInventoryProgress(progress) ||
          progress.filesCompleted < this.#highestFilesCompleted ||
          (this.#parentProgress !== null &&
            compareProgressOrder(candidate, this.#parentProgress) < 0)
        )
          continue;
        marker.accepted = true;
        this.#acceptedParent = currentCompletion;
        this.#recordParentBoundary(candidate, currentCompletion, true);
        this.#parentProgress = candidate;
        this.#liveParentProgress.add(progressKey(progress));
        this.#highestFilesCompleted = progress.filesCompleted;
        if (preferCorrection(candidate))
          corrected = { ...candidate, owner: "live" };
      }
    }
    for (const [marker, live] of ready) {
      const position = live.position;
      const progress = marker.progress;
      const deferredCoverage =
        !marker.accepted &&
        progress.filesCompleted > this.#highestFilesCompleted;
      if (position === null) continue;
      const at = { position, markerIndex: marker.index };
      const order = compareMarkers(at, this.#parentFrontier);
      if (
        !deferredCoverage &&
        order <= 0 &&
        !(inventoryChanged && marker === this.#parentInventory && order === 0)
      )
        continue;
      const candidate = liveProgress(live, marker);
      // Do not let a newer, lower-coverage worker candidate mask a valid parent
      // correction before the final display guards can consider it.
      const preferCandidate = preferCorrection(candidate);
      if (!marker.accepted) {
        if (
          (this.#expectedFilesTotal !== undefined &&
            progress.filesTotal > this.#expectedFilesTotal) ||
          progress.filesTotal >
            (marker.scopeFilesTotal ?? Number.MAX_SAFE_INTEGER) ||
          progress.filesCompleted < this.#highestFilesCompleted ||
          (isInventoryProgress(progress) &&
            !this.#inventoryPrecedesReview(at, live))
        ) {
          // Saved inventory can admit the live receipt or invalidate provisional
          // worker coverage. Keep only the parsed fact until it is eligible.
          this.#readyParentMarkers.set(marker, live);
          continue;
        }
        marker.accepted = true;
        this.#acceptedParent = live;
        const selectedParent = this.#parentProgress;
        if (
          !this.#parentIsEligible(selectedParent) ||
          progress.filesCompleted !== selectedParent.progress.filesCompleted ||
          compareProgressOrder(candidate, selectedParent) >= 0
        )
          this.#parentProgress = candidate;
        this.#recordParentBoundary(candidate);
        this.#liveParentProgress.add(progressKey(progress));
        this.#highestFilesCompleted = progress.filesCompleted;
        if (preferCandidate) corrected = { ...candidate, owner: "live" };
      } else if (
        this.#parentIsEligible(candidate) &&
        this.#displayedProgress?.owner === "parent" &&
        compareProgressOrder(candidate, this.#displayedProgress) > 0 &&
        preferCandidate
      ) {
        corrected = { ...candidate, owner: "live" };
      }
      this.#advanceParentFrontier(at);
    }
    if (witnessParent !== this.#acceptedParent)
      inventoryWitness = this.#parentInventoryWitness();
    // Parent facts outlive display admission and queue draining. Preserve the
    // greatest eligible coverage for each original inventory, then source order.
    let eligible = this.#parentIsEligible(this.#parentProgress)
      ? this.#parentProgress
      : null;
    const candidates = [
      ...this.#parentFacts.values(),
      ...(inventory === undefined ? [] : [inventory]),
    ];
    const history = candidates.length
      ? this.#parentSession?.progress
      : undefined;
    // Saved markers are in source order. Admission is unchanged while we
    // choose between retained phases, so the first unapplied inventory
    // blocks every later phase until that inventory has been considered.
    const pending = history?.find((saved) => {
      const admission = this.#parentInventoryAdmission(
        saved,
        acceptedAtStart,
        undefined,
        inventoryWitness,
      );
      return admission === "current" || admission === "proven";
    });
    for (const candidate of candidates) {
      if (
        (pending !== undefined && compareMarkers(pending, candidate) < 0) ||
        !this.#parentIsEligible(candidate) ||
        candidate.progress.filesCompleted < workerCoverage
      )
        continue;
      if (preferProgress(candidate, eligible)) eligible = candidate;
    }
    if (eligible !== null) {
      this.#parentProgress = eligible;
      this.#advanceParentFrontier(eligible);
      this.#recordParentBoundary(eligible, eligible.live);
      this.#highestFilesCompleted = Math.max(
        workerCoverage,
        eligible.progress.filesCompleted,
      );
      if (this.#parentSession !== null)
        this.#parentSession.latestProgress = {
          progress: eligible.progress,
          order: eligible.order,
        };
      if (preferCorrection(eligible))
        corrected = { ...eligible, owner: "parent" };
    }
    const displayed = this.#displayedProgress;
    const displayedParentIneligible =
      displayed !== null &&
      displayed.owner !== "worker" &&
      !this.#parentIsEligible({
        ...displayed,
        // Scope recovery can replace the parent before changing the display.
        // Requalify the receipt that actually supplied the displayed phase.
        progress:
          displayed.live?.markers[displayed.markerIndex ?? 0]?.progress ??
          displayed.source?.update ??
          displayed.update,
      });
    if (!inventoryReconciled && corrected === null) return inventoryWitness;
    const correctedCoverage =
      corrected?.owner === "worker"
        ? workerCoverage
        : (corrected?.progress.filesCompleted ?? 0);
    // A scope change can make an earlier-observed rollout win. The
    // superseded worker receipt no longer owns the phase, even at a tie.
    const supersededWorker =
      inventoryReconciled &&
      displayed?.owner === "worker" &&
      corrected?.owner === "worker" &&
      !this.#workerProgress
        .values()
        .some(({ latest }) => latest.order === displayed.order);
    const replacePhase =
      corrected !== null &&
      correctedCoverage >= this.#highestFilesCompleted &&
      (displayed === null ||
        displayedParentIneligible ||
        supersededWorker ||
        correctedCoverage > displayed.update.filesCompleted ||
        compareProgressOrder(corrected, displayed) >= 0);
    const selected = replacePhase ? corrected : displayed;
    const parent = this.#parentProgress;
    const parentAtEqualCoverage =
      selected?.owner === "worker" &&
      this.#parentIsEligible(parent) &&
      parent.progress.filesCompleted === this.#highestFilesCompleted;
    const phase = parentAtEqualCoverage
      ? parent.progress.phase
      : replacePhase
        ? corrected!.progress.phase
        : (displayed?.update.phase ?? "discovery");
    const progress = {
      phase,
      filesCompleted: this.#highestFilesCompleted,
      filesTotal:
        this.#expectedFilesTotal ??
        corrected?.progress.filesTotal ??
        displayed!.update.filesTotal,
    };
    const key = progressKey(progress);
    // An initial zero-count discovery already reported this inventory. Other
    // equal raw keys can still require synchronization of the API's file total.
    const inventoryReported = isInventoryProgress(progress);
    const duplicate =
      displayed !== null &&
      progressKey(displayed.update) === key &&
      (!inventoryReconciled || inventoryReported);
    const displaySource = parentAtEqualCoverage
      ? { ...parent, owner: "parent" as const }
      : selected;
    this.#displayedProgress = {
      ...displaySource,
      update: progress,
      owner: displaySource?.owner ?? "live",
      order: displaySource?.order ?? 0,
    };
    if (duplicate) return inventoryWitness;
    this.#options.onProgress?.(progress, {
      worker: displaySource?.owner === "worker",
      // Recovered prefix scope can invalidate coverage even when a later
      // inventory restores the same total. Synchronize the API's count too.
      ...(inventoryReconciled ? { inventory: true } : {}),
    });
    return inventoryWitness;
  }

  #savedParentProgressIsCurrent(
    saved: SessionProgress,
    acceptedAtStart: StreamedProgressItem | null,
  ): boolean {
    if (compareMarkers(saved, this.#parentFrontier) <= 0) return false;
    const live = this.#acceptedParent;
    if (live === null) return true;
    // An outer tool result has its own completion order. Native output does not
    // identify whether its text was copied from a nested command or emitted
    // directly, so text equality and call-start time cannot establish a copy.
    // Treat it as a receipt; a copied truncated preview can consequently hide
    // omitted same-count phases from its earlier command. This is best effort.
    // Only a live item already accepted at the start of this pass can bound
    // an independent receipt behind its unresolved, lossy command output.
    if (
      saved.kind === "receipt" &&
      (live !== acceptedAtStart || live.position !== null)
    )
      return true;
    // A later saved occurrence may legitimately repeat an earlier live tuple,
    // including progress recovered only from the original multipart response.
    if (live.position !== null) return saved.position > live.position;
    if (live.after !== undefined) return saved.position >= live.after;
    return !this.#unboundParentCopy(saved);
  }

  #unboundParentCopy(saved: SessionProgress): boolean {
    const live = this.#acceptedParent;
    return (
      saved.kind !== "receipt" &&
      live?.position === null &&
      live.after === undefined &&
      this.#liveParentProgress.has(progressKey(saved.update))
    );
  }

  public recordUsage(
    usage: unknown,
    threadId = this.#threadId,
    kind: SessionReceipt["kind"] = threadId === this.#threadId
      ? "scan"
      : "review",
  ): void {
    if (threadId === null) return;
    const normalized = tokenUsage(usage);
    const previous = this.#receipts.get(threadId);
    // A resumed thread reports its cumulative total. Its start event and
    // repeated completion receipts must not erase or charge earlier usage.
    if (
      previous &&
      (!normalized || !shouldReplaceUsage(previous.usage, normalized, true))
    )
      return;
    const receipt = {
      kind,
      threadId,
      startedAt: previous?.startedAt ?? new Date().toISOString(),
      attemptId: previous?.attemptId ?? `session-${randomUUID()}`,
      usage: normalized,
    };
    this.#receipts.set(threadId, receipt);
    const store = this.#options.workerReceipts;
    if (store)
      this.#pendingUsage = this.#pendingUsage
        .then(() => writeSessionReceipt(store, receipt))
        .catch((error) => this.#options.onError?.(error));
  }

  // Inventory can start polling before Standard supplies its session ID.
  public start(threadId?: string): void {
    if (this.#threadId !== null) return;
    this.#threadId = threadId ?? null;
    if (this.#timer !== null) return;
    let polling = false;
    let rerun = false;
    const pollUsage = () => {
      if (polling) {
        rerun = true;
        return;
      }
      polling = true;
      void this.#queueUsage(true)
        .catch((error: unknown) => {
          this.#options.onError?.(error);
        })
        .finally(() => {
          polling = false;
          if (rerun && this.#timer !== null) {
            rerun = false;
            pollUsage();
          }
        });
    };
    const poll = () => {
      // Budget catch-up reads must not trigger extra archive walks.
      if (!this.#observation) void this.#observeSessions();
      pollUsage();
    };
    this.#timer = setInterval(poll, COST_POLL_INTERVAL_MS);
    this.#timer.unref();
    poll();
  }

  public async refresh(): Promise<ScanCostSnapshot> {
    const update = this.#queueUsage(false);
    // Resume needs current session history and stop must drain observers,
    // even if the budget read fails. Neither wait belongs in the usage queue.
    const observation = this.#observeSessions();
    try {
      await update;
    } finally {
      await observation;
    }
    return this.#snapshot;
  }

  #queueUsage(polling: boolean): Promise<void> {
    const update = this.#pendingUsage.then(async () => {
      try {
        await this.#refreshUsage(polling);
      } catch (error) {
        const previous = this.#measurement;
        this.#setSnapshot(
          {
            ...previous,
            complete: false,
            missingThreadCount: Math.max(1, previous.missingThreadCount),
          },
          previous.cost,
        );
        throw error;
      }
    });
    this.#pendingUsage = update.catch(() => {});
    return update;
  }

  #observeSessions(): Promise<void> | undefined {
    // Without an index the session logs themselves supply the measured cost.
    if (
      !this.#options.readBudgetUsage ||
      !(
        this.#options.onActivity ||
        this.#options.activityObservations?.verifyDirectory ||
        this.#options.onProgress ||
        this.#options.onWorkerEvent ||
        this.#options.onSessionEvent ||
        this.#options.onUsageObservation
      )
    )
      return;
    const observation = (this.#observation ?? Promise.resolve())
      .then(() => this.#readSessions())
      .catch((error) => this.#options.onObservationError?.(error))
      // A failing warning callback must not reject a detached poll.
      .catch(() => {})
      .finally(() => {
        if (this.#observation === observation) this.#observation = undefined;
      });
    this.#observation = observation;
    return observation;
  }

  async #refreshUsage(polling: boolean): Promise<void> {
    const { readBudgetUsage } = this.#options;
    if (readBudgetUsage === undefined) return this.#readSessions();
    const root = this.#threadId ?? this.#receipts.keys().next().value;
    if (root === undefined) return;
    // Reading the indexed graph is more expensive than tailing session activity.
    // Always get fresh usage when stopping, even after a recent live poll.
    if (polling && performance.now() - this.#lastBudgetPoll < 1_000) return;
    const measured: MeasuredUsage = await readBudgetUsage(
      root,
      [...this.#receipts.keys()].filter((id) => id !== root),
    );
    this.#lastBudgetPoll = performance.now();
    // The workbench reconciles individual threads. An older workbench or
    // an in-flight index read may still return less than the SDK alone saw.
    // A subtotal can stop a scan, but cannot prove complete worker coverage.
    let subtotal: ScanTokenUsage | null | undefined;
    let threadCount = 0;
    const scope = new Set(measured.coverageScope);
    for (const { usage, threadId } of this.#receipts.values()) {
      scope.add(`thread:${threadId}`);
      if (!usage) continue;
      subtotal = addTokenUsage(subtotal, usage);
      threadCount++;
    }
    // Either more tokens or more spending exposes a stale index. The two
    // snapshots can overlap, so use the higher price without adding them.
    if (subtotal === undefined) return this.#updateCost(measured);
    const receiptUsd = this.#estimateCost(subtotal)?.estimatedUsd ?? 0;
    const indexedUsd = this.#estimateCost(measured.usage)?.estimatedUsd ?? 0;
    if (
      subtotal === null ||
      subtotal.total_tokens > (measured.usage?.total_tokens ?? 0) ||
      receiptUsd > indexedUsd
    ) {
      const useIndex = subtotal === null || indexedUsd > receiptUsd;
      this.#updateCost({
        usage: useIndex ? measured.usage : subtotal,
        ...(useIndex && measured.models ? { models: measured.models } : {}),
        complete: false,
        threadCount: useIndex ? measured.threadCount : threadCount,
        missingThreadCount: measured.missingThreadCount,
        warnings: [
          ...new Set([...(measured.warnings ?? []), "usage_scope_incomplete"]),
        ],
        coverageScope: [...scope].sort(),
      });
      return;
    }
    this.#updateCost(measured);
  }

  public async stop(fallbackUsage?: unknown): Promise<ScanCostSnapshot> {
    clearInterval(this.#timer ?? undefined);
    this.#timer = null;
    if (fallbackUsage !== undefined) this.recordUsage(fallbackUsage);
    try {
      await this.refresh();
    } finally {
      this.#observingWorkers = false;
    }
    if (
      this.#options.readBudgetUsage ||
      this.#receipts.size > 0 ||
      this.#measurement.threadCount > 0 ||
      this.#measurement.missingThreadCount > 0
    )
      return this.#snapshot;
    const usage = tokenUsage(fallbackUsage);
    this.#updateCost({
      usage,
      complete: usage !== null,
      missingThreadCount: 0,
    });
    return this.#snapshot;
  }

  async #readSessions(): Promise<void> {
    if (this.#threadId === null && !this.#receipts.size) return;
    const observeUsage = this.#options.onUsageObservation !== undefined;
    const { onActivity, activityObservations: observations } = this.#options;
    const observers: SessionObservers = {
      parent: this.#threadId ?? undefined,
      progress: !!this.#options.onProgress,
      repository: onActivity && this.#options.repository,
      aliases:
        onActivity || observations?.verifyDirectory
          ? observations?.repository
          : undefined,
    };
    const collectionErrors: unknown[] = [];
    const observeHealthySessions =
      this.#options.maxCostUsd === undefined &&
      (this.#options.onActivity !== undefined ||
        this.#options.onProgress !== undefined ||
        this.#options.onSessionEvent !== undefined ||
        this.#options.onWorkerEvent !== undefined);
    const unreadable = new Map<SessionUsage, unknown>();
    let blockingReadError: unknown;
    directories: for (const directory of ["sessions", "archived_sessions"]) {
      try {
        for await (const path of sessionFiles(
          join(this.#options.codexHome, directory),
        )) {
          let session = this.#sessions.get(path);
          if (session === undefined) {
            session = new SessionUsage(observeUsage);
            this.#sessions.set(path, session);
          }
          try {
            await readSessionUsage(path, session, observers, undefined, true);
          } catch (error) {
            if (session.threadId !== null) unreadable.set(session, error);
            else if (isRecord(error) && typeof error["syscall"] === "string") {
              blockingReadError ??= error;
              if (!observeHealthySessions || !isBlockedLogRead(error))
                break directories;
            } else if (
              directory !== "archived_sessions" ||
              !path.endsWith(".zst")
            ) {
              collectionErrors.push(error);
            }
            // A damaged cold archive with no readable identity cannot be
            // attributed to this scan. Registered threads still require usage.
          }
        }
      } catch (error) {
        // Retain the blocking read if traversal also stops on a later entry.
        if (blockingReadError === undefined) collectionErrors.push(error);
      }
    }

    // A known thread without a receipt has unknown usage, not zero.
    const usages = new Map<string, ScanTokenUsage | null>();
    if (this.#threadId !== null) usages.set(this.#threadId, null);
    for (const [id, receipt] of this.#receipts) usages.set(id, receipt.usage);
    await readWorkerReceipts(
      this.#options.workerReceipts,
      this.#workerReceipts,
      usages,
      collectionErrors,
    );
    // Retained attempts survive a failed read and can acquire a thread ID later.
    // A native rollout must confirm the cumulative total for each known worker.
    let missingThreadCount = 0;
    const pendingWorkers = new Map<string, ScanTokenUsage | null>();
    for (const { threadId, usage } of this.#workerReceipts.values()) {
      if (threadId === null) missingThreadCount++;
      else retainThreadUsage(pendingWorkers, threadId, usage);
    }
    const hasWorkerReceipt = pendingWorkers.size > 0;
    for (const [threadId, receipt] of pendingWorkers)
      retainThreadUsage(usages, threadId, receipt);
    if (this.#options.scanDirectory !== undefined) {
      const scanStartedAt =
        [...this.#sessions.values()].find(
          (session) => session.threadId === this.#threadId,
        )?.startedAt ?? null;
      for (const session of this.#sessions.values()) {
        if (
          session.threadId !== null &&
          !usages.has(session.threadId) &&
          session.parentThreadId === null &&
          session.workingDirectory !== null &&
          (session.workingDirectory === this.#options.reviewDirectory ||
            (scanStartedAt !== null &&
              session.startedAt !== null &&
              session.startedAt >= scanStartedAt &&
              isScanArtifactDirectory(
                this.#options.scanDirectory,
                session.workingDirectory,
              )))
        ) {
          usages.set(session.threadId, null);
        }
      }
    }
    let previousSize: number;
    do {
      previousSize = usages.size;
      for (const session of this.#sessions.values()) {
        if (
          session.threadId !== null &&
          session.parentThreadId !== null &&
          usages.has(session.parentThreadId) &&
          !usages.has(session.threadId)
        ) {
          usages.set(session.threadId, null);
        }
      }
    } while (usages.size !== previousSize);
    for (const [session, error] of unreadable) {
      if (session.threadId !== null && usages.has(session.threadId)) {
        if (isBlockedLogRead(error)) blockingReadError ??= error;
        else collectionErrors.push(error);
      }
    }
    if (blockingReadError !== undefined)
      collectionErrors.unshift(blockingReadError);

    // SDK totals retain measured usage when a rollout is unavailable.
    // Native rollouts also establish descendant coverage.
    const overflowed = new Set<string>();
    let interrupted = false;
    // Copies of one rollout repeat its receipts. Use the most complete copy.
    const receipts = new Map<string, SessionUsage>();
    for (const [path, tracked] of this.#sessions) {
      const threadId = tracked.threadId;
      if (threadId === null || !usages.has(threadId)) continue;
      let session = tracked;
      const observe =
        !unreadable.has(tracked) &&
        (blockingReadError === undefined || observeHealthySessions);
      if (observe && path.endsWith(".zst") && !tracked.compressedRead) {
        // The metadata pass associates this archive with the scan. A full read
        // starts at the beginning, including when retrying a partial decode.
        const archive = new SessionUsage(
          observeUsage,
          this.#options.onSessionEvent !== undefined,
        );
        try {
          await readSessionUsage(path, archive, observers);
        } catch (error) {
          collectionErrors.push(error);
        }
        if (
          archive.threadId === threadId &&
          archive.eventPosition >= tracked.eventPosition
        ) {
          session = archive;
          this.#sessions.set(path, archive);
        }
      } else if (
        observe &&
        this.#options.onSessionEvent !== undefined &&
        session.events === undefined
      ) {
        const replay = new SessionUsage(false, true);
        try {
          // Replay raw events only through the tracked snapshot. Keep its progress,
          // usage and decoder so a failed read cannot replace authoritative state.
          await readSessionUsage(path, replay, undefined, session.offset);
          if (
            replay.offset === session.offset &&
            replay.threadId === threadId
          ) {
            session.events = replay.events;
            if (this.#timer === null)
              await readSessionUsage(path, session, observers, "file-size");
          }
        } catch (error) {
          collectionErrors.push(error);
        }
      }
      interrupted ||= session.interrupted;
      // A shorter copy or fallback receipt cannot cover an overflowed thread.
      if (session.responseUsage === null) overflowed.add(threadId);
      if (
        (session.responseUsage?.total_tokens ?? 0) >
        (receipts.get(threadId)?.responseUsage?.total_tokens ?? 0)
      )
        receipts.set(threadId, session);
      if (
        session.usage !== null &&
        session.usage.total_tokens >=
          (pendingWorkers.get(threadId)?.total_tokens ?? 0)
      )
        pendingWorkers.delete(threadId);
      retainThreadUsage(usages, threadId, session.usage);
      if (!observe) continue;
      const parent = threadId === this.#threadId;
      let worker: number | undefined;
      if (!parent) {
        worker = this.#workers.get(threadId);
        if (worker === undefined) {
          worker = this.#workers.size + 1;
          this.#workers.set(threadId, worker);
          if (this.#observingWorkers)
            this.#options.onWorkerEvent?.({ kind: "observed", worker });
        }
      }
      // Archives and compressed copies retain the same append-only event order.
      // A new rollout for the same thread has a new initial metadata timestamp.
      const eventStream = JSON.stringify([threadId, session.startedAt]);
      const reported = this.#reportedSessionPositions.get(eventStream) ?? {
        events: 0,
        activities: 0,
        progress: 0,
        source: session,
      };
      for (const { position, value: event } of session.events?.splice(0) ??
        []) {
        if (position <= reported.events) continue;
        this.#options.onSessionEvent?.({
          threadId,
          parentThreadId: session.parentThreadId,
          worker,
          event,
        });
      }
      // A failed replay can leave activity/progress available without raw events.
      if (session.events !== undefined)
        reported.events = Math.max(reported.events, session.eventPosition);
      if (worker === undefined) {
        // Inventory polling can start before the primary thread ID is known.
        session.activities.length = 0;
        session.calls.clear();
      } else {
        for (const {
          position,
          value: activity,
          source,
        } of session.activities.splice(0)) {
          if (position <= reported.activities) continue;
          if (source?.event && observations) {
            source.paths = await observations.workerPaths(
              threadId,
              path,
              activity,
              source.event,
            );
            source.event = undefined;
          }
          onActivity?.({
            ...activity,
            paths: source?.paths ?? activity.paths,
            id: `${threadId}:${activity.id}`,
            worker,
          });
        }
        reported.activities = Math.max(
          reported.activities,
          session.eventPosition,
        );
      }
      const prior = reported.source;
      const parentStartedAt = this.#parentSession
        ? this.#parentSession.startedAt
        : this.#options.parentStartedAt;
      if (
        parent &&
        parentStartedAt !== undefined &&
        session.startedAt !== parentStartedAt
      ) {
        // Live matches belong to one parent rollout. Other generations of the
        // same thread still contribute usage and events, but have their own positions.
        session.progress.length = 0;
        session.completions.length = 0;
      } else if (session === prior || session.position > reported.progress) {
        if (session !== prior) {
          // A live event can index parsed completions before file.close settles.
          // Keep that prefix even when a failed close delayed reporting it.
          const indexed =
            prior.completions[this.#indexedParentCompletions - 1]?.position ??
            0;
          if (session.position < indexed) continue;
          const through = Math.max(indexed, reported.progress);
          const continueAfter = <T extends { position: number }>(
            previous: T[],
            next: T[],
          ) =>
            previous
              .filter((item) => item.position <= through)
              .concat(next.filter((item) => item.position > through));
          session.progress = continueAfter(prior.progress, session.progress);
          session.completions = continueAfter(
            prior.completions,
            session.completions,
          );
          session.latestProgress = prior.latestProgress;
          session.pendingWorkerProgress = prior.pendingWorkerProgress;
          reported.source = session;
        }
        reported.progress = session.position;
        let inventoryWitness: ProgressOrder | undefined;
        if (parent) {
          this.#parentSession = session;
          for (const saved of session.progress)
            if (saved.order !== undefined && saved.kind !== "duplicate")
              this.#rememberParentFact(savedProgress(saved));
          this.#matchParentCompletions();
          inventoryWitness = this.#reconcileParentProgress();
        }
        const acceptedAtStart = this.#acceptedParent;
        const reviewed = this.#parentInventoryBoundary?.reviewed === true;
        this.#reportSessionProgress(
          session,
          parent,
          acceptedAtStart,
          inventoryWitness,
        );
        if (parent) {
          // A newly admitted review locates inventories parked earlier in this
          // batch. Reconsider them before the final refresh returns.
          if (!reviewed && this.#parentInventoryBoundary?.reviewed)
            this.#reportSessionProgress(
              session,
              true,
              acceptedAtStart,
              inventoryWitness,
            );
          this.#reconcileParentProgress();
        }
      }
      this.#reportedSessionPositions.set(eventStream, reported);
    }
    let usage: ScanTokenUsage | null | undefined;
    let threadCount = 0;
    for (const [threadId, value] of usages) {
      if (value === null) {
        missingThreadCount += 1;
        continue;
      }
      threadCount += 1;
      if (pendingWorkers.has(threadId) || overflowed.has(threadId))
        missingThreadCount += 1;
      usage = addTokenUsage(usage, value);
    }
    const models: ModelTokenUsage = new Map();
    for (const session of receipts.values())
      for (const [model, value] of session.models)
        addModelTokenUsage(models, model, value);
    if (collectionErrors.length > 0)
      missingThreadCount = Math.max(1, missingThreadCount);
    const complete = missingThreadCount === 0 && usage != null && !interrupted;
    if (observeUsage) this.#reportUsageObservation(usages, complete);
    if (this.#options.readBudgetUsage === undefined)
      this.#updateCost(
        {
          usage: usage ?? null,
          models,
          complete,
          threadCount,
          missingThreadCount,
          ...(interrupted && { warnings: ["turn_interrupted"] }),
          coverageScope:
            collectionErrors.length === 0
              ? [
                  ...Array.from(usages.keys(), (id) => `thread:${id}`),
                  ...Array.from(
                    this.#workerReceipts.keys(),
                    (id) => `worker-attempt:${id}`,
                  ),
                ].sort()
              : undefined,
        },
        // A blocking read leaves a native-only subtotal unconfirmed until the retry.
        blockingReadError === undefined ||
          this.#receipts.size > 0 ||
          hasWorkerReceipt,
      );
    // Preserve measured usage and every diagnostic when several logs fail together.
    if (collectionErrors.length === 1) throw collectionErrors[0];
    if (collectionErrors.length > 1)
      throw new AggregateError(
        collectionErrors,
        collectionErrors.map(errorMessage).join("\n"),
      );
  }

  #estimateCost(
    usage: ScanTokenUsage | null,
    models?: ModelTokenUsage,
  ): ScanCost | null {
    return estimateScanCostByModel(
      this.#options.model,
      usage,
      models,
      this.#options.pricingContext,
    );
  }

  #updateCost(measured: MeasuredUsage, reportCost = true): void {
    const { usage, models, complete } = measured;
    const cost = this.#estimateCost(usage, models);
    this.#setSnapshot(measured, cost);
    if (complete && usage !== null) {
      const signature = JSON.stringify(usage);
      if (signature !== this.#lastUsage) {
        this.#lastUsage = signature;
        this.#options.onUsage?.(usage);
      }
    }
    if (reportCost && cost !== null) {
      const signature = JSON.stringify([cost, complete]);
      if (signature !== this.#lastCost) {
        this.#lastCost = signature;
        this.#options.onCost?.(cost, complete);
      }
    }
  }

  #setSnapshot(measured: MeasuredUsage, cost: ScanCost | null): void {
    const { usage, complete, coverageScope, warnings } = measured;
    const tokens: MeasuredTokens =
      usage === null
        ? { usage, cost: null, coverage: "unavailable" }
        : { usage, cost, coverage: complete ? "complete" : "partial" };
    const data = {
      ...tokens,
      threadCount: measured.threadCount ?? (usage === null ? 0 : 1),
      missingThreadCount:
        measured.missingThreadCount ?? (complete || warnings?.length ? 0 : 1),
      ...(coverageScope === undefined ? {} : { coverageScope }),
      ...(warnings === undefined ? {} : { warnings }),
    };
    const measurement = { ...data, observedAt: new Date().toISOString() };
    this.#measurement = measurement;
    const signature = JSON.stringify(data);
    if (signature === this.#lastMeasurement) return;
    this.#lastMeasurement = signature;
    this.#options.onMeasurement?.(measurement);
  }

  #reportUsageObservation(
    usages: ReadonlyMap<string, ScanTokenUsage | null>,
    complete: boolean,
  ): void {
    const limits = new Map<string, ScanAccountRateLimit>();
    const timed = new Set<string>();
    let tokensUpdatedAt: string | null = null;
    for (const session of this.#sessions.values()) {
      const id = session.threadId;
      if (id === null || !usages.has(id) || session.accountRateLimits === null)
        continue;
      for (const limit of session.accountRateLimits.values())
        retainLatestRateLimit(limits, limit);
      if (
        session.tokensUpdatedAt !== null &&
        isDeepStrictEqual(usages.get(id), session.usage)
      ) {
        timed.add(id);
        if (session.tokensUpdatedAt > (tokensUpdatedAt ?? ""))
          tokensUpdatedAt = session.tokensUpdatedAt;
      }
    }
    if (!complete && this.#lastUsage !== null) {
      // Keep the last complete total's time while a worker is unmeasured.
      tokensUpdatedAt = this.#lastObservation?.tokensUpdatedAt ?? null;
    } else if (
      usages
        .entries()
        .some(([id, usage]) => (usage?.total_tokens ?? 0) > 0 && !timed.has(id))
    ) {
      // A newer SDK fallback can supersede its thread's timestamped rollout receipt.
      tokensUpdatedAt = null;
    }
    if (
      this.#lastObservation === null &&
      tokensUpdatedAt === null &&
      limits.size === 0
    )
      return;
    const observation = {
      tokensUpdatedAt,
      accountRateLimits: [...limits.values()],
    };
    if (isDeepStrictEqual(observation, this.#lastObservation)) return;
    this.#lastObservation = observation;
    this.#options.onUsageObservation?.(observation);
  }

  #parentInventoryAdmission(
    saved: SessionProgress,
    acceptedAtStart: StreamedProgressItem | null,
    corroboration?: { live: StreamedProgressItem; after: ProgressOrder },
    inventoryWitness?: ProgressOrder,
  ): "current" | "proven" | "retained" | undefined {
    if (!isInventoryProgress(saved.update)) return undefined;
    if (
      saved.kind === "duplicate" ||
      compareMarkers(saved, this.#inventoryFrontier) <= 0 ||
      !this.#inventoryPrecedesReview(saved, saved.projection, saved)
    )
      return "retained";
    const authority = this.#acceptedInventory();
    const source = savedProgress(saved);
    // A matched review can order an inventory after a compatible truncated
    // prefix without identifying the live command's occurrence. That proof
    // applies to its own inventory, not a newer independent live authority.
    const relation =
      authority === undefined
        ? 0
        : (this.#inventorySourceOrder(source, authority) ??
          (corroboration?.live === authority.live
            ? compareSourceOrder(source, corroboration.after)
            : undefined) ??
          (authority.live.after === undefined ? 0 : -1));
    if (
      this.#precedesParentBoundary(saved) &&
      (this.#parentInventoryBoundary?.reviewed === true ||
        this.#parentCoverage() === 0 ||
        (inventoryWitness !== undefined &&
          (compareSourceOrder(source, inventoryWitness) ?? 0) < 0)) &&
      relation >= 0
    )
      return "proven";
    if (
      this.#parentCoverage() > 0 ||
      !this.#savedParentProgressIsCurrent(saved, acceptedAtStart)
    )
      return "retained";
    return "current";
  }

  // A thread contributes its greatest eligible coverage exactly once. For
  // equal counts, use the newer rollout's phase regardless of poll order.
  #retainWorkerProgress(
    threadId: string,
    started: number | null,
    latest: OrderedProgress,
  ): boolean {
    const startedAt = started ?? -Infinity;
    const prior = this.#workerProgress.get(threadId);
    if (prior) {
      const delta =
        latest.progress.filesCompleted - prior.latest.progress.filesCompleted;
      if (delta < 0 || (delta === 0 && startedAt < prior.startedAt))
        return false;
    }
    this.#workerProgress.set(threadId, { startedAt, latest });
    return true;
  }

  get #workerCoverage(): number {
    return Math.min(
      this.#expectedFilesTotal ?? Number.MAX_SAFE_INTEGER,
      this.#workerProgress
        .values()
        .reduce((sum, { latest }) => sum + latest.progress.filesCompleted, 0),
    );
  }

  #reportSessionProgress(
    session: SessionUsage,
    parent: boolean,
    acceptedAtStart: StreamedProgressItem | null,
    inventoryWitness?: ProgressOrder,
  ): void {
    if (this.#options.onProgress === undefined || session.threadId === null) {
      return;
    }
    // Parent rows are source evidence, not a notification queue. Admission or
    // temporary scope exclusion cannot discard an unresolved occurrence.
    // Worker receipts are independent and retain their compact summaries below.
    for (const saved of parent
      ? session.progress
      : session.progress.splice(0)) {
      const progress = saved.update;
      const inventory = parent
        ? this.#parentInventoryAdmission(
            saved,
            acceptedAtStart,
            undefined,
            inventoryWitness,
          )
        : undefined;
      if (inventory === "retained") continue;
      const inventoryMarker = inventory !== undefined;
      const provenInventory = inventory === "proven";
      // Source order governs equal-count phases. Fresh and parked receipts can
      // both add coverage after a scope correction makes that coverage eligible.
      const greaterCoverage =
        progress.filesCompleted > this.#highestFilesCompleted;
      if (
        parent &&
        saved.kind !== "duplicate" &&
        !inventoryMarker &&
        !this.#unboundParentCopy(saved)
      ) {
        saved.order ??= ++this.#progressOrder;
        this.#rememberParentFact(savedProgress(saved));
      }
      if (
        parent &&
        !provenInventory &&
        !greaterCoverage &&
        !this.#savedParentProgressIsCurrent(saved, acceptedAtStart)
      )
        continue;
      if (saved.kind === "duplicate") {
        if (parent) this.#advanceParentFrontier(saved);
        continue;
      }
      const expectedFilesTotal = this.#expectedFilesTotal;
      const parentInventory = inventoryMarker;
      const order = (saved.order ??= ++this.#progressOrder);
      const latest = session.latestProgress?.progress;
      if (
        latest &&
        ((!parent && progress.filesTotal !== latest.filesTotal) ||
          (!parentInventory && progress.filesCompleted < latest.filesCompleted))
      )
        continue;
      if (
        !parentInventory &&
        ((expectedFilesTotal !== undefined &&
          progress.filesTotal > expectedFilesTotal) ||
          (parent &&
            progress.filesTotal >
              (saved.scopeFilesTotal ?? Number.MAX_SAFE_INTEGER)))
      ) {
        if (!parent) {
          const pending = session.pendingWorkerProgress.get(
            progress.filesTotal,
          );
          if (
            pending === undefined ||
            progress.filesCompleted >= pending.progress.filesCompleted
          )
            session.pendingWorkerProgress.set(progress.filesTotal, {
              progress,
              order,
            });
        }
        continue;
      }
      session.latestProgress = { progress, order };
      if (parentInventory && this.#highestFilesCompleted > 0) {
        // An inventory behind admitted review changes scope without replaying
        // its earlier phase. At zero coverage it follows normal source-ordered
        // phase admission below, including when the inventory total changes.
        if (this.#parentCoverage() === 0) {
          const candidate = {
            progress,
            order,
            position: saved.position,
            markerIndex: saved.markerIndex,
          };
          if (
            this.#parentProgress === null ||
            this.#parentProgress.progress.phase !== "discovery" ||
            compareProgressOrder(candidate, this.#parentProgress) >= 0
          )
            this.#parentProgress = candidate;
        }
        this.#advanceParentFrontier(saved);
        this.#inventoryFrontier = savedProgress(saved);
        this.#projectParentInventory();
        continue;
      }
      // Parent markers already describe global coverage, including its workers.
      // Only worker-local counts belong in the delegated shard sum.
      if (
        !parent &&
        !this.#retainWorkerProgress(
          session.threadId,
          session.startedAt,
          session.latestProgress,
        )
      )
        continue;
      const filesCompleted = parent
        ? progress.filesCompleted
        : this.#workerCoverage;
      if (filesCompleted < this.#highestFilesCompleted) {
        // A provisional worker can exceed this global parent receipt, then
        // become ineligible when the parent's earlier inventory is recovered.
        // Keep the parsed parent fact for that correction, without displaying
        // a count decrease while the worker coverage remains eligible.
        continue;
      }
      // A worker-local phase cannot replace eligible global parent authority
      // when the aggregate count adds no reviewed files. Counts remain above.
      if (
        !parent &&
        this.#parentIsEligible(this.#parentProgress) &&
        filesCompleted === this.#parentProgress.progress.filesCompleted
      )
        continue;
      const provenance = savedProgress(saved);
      if (parent) this.#recordParentBoundary(provenance);
      // Known parent positions outrank observation order: polling can park a
      // newer completion before an earlier live completion is displayed.
      const displayed = this.#displayedProgress;
      const newerProgress =
        parent &&
        displayed !== null &&
        displayed.owner !== "worker" &&
        filesCompleted === displayed.update.filesCompleted &&
        compareProgressOrder(provenance, displayed) < 0
          ? displayed
          : null;
      const update = newerProgress?.update ?? {
        ...progress,
        filesCompleted,
        filesTotal: parent
          ? progress.filesTotal
          : (expectedFilesTotal ??
            Math.max(progress.filesTotal, filesCompleted)),
      };
      // Retaining a newer parent phase retains that whole receipt, including
      // its actual inventory. Mixing an older total with its phase would discard
      // valid parent coverage when a later inventory correction arrives.
      if (parent && newerProgress === null) this.#parentProgress = provenance;
      const key = progressKey(update);
      if (parent) {
        // An original multipart response can expose progress absent from its
        // concatenated native projection. Its admitted source position still
        // prevents an older live completion from replaying over that progress.
        this.#advanceParentFrontier(saved);
        if (parentInventory) {
          if (newerProgress === null) saved.inventoryAdmitted = true;
          this.#inventoryFrontier = savedProgress(saved);
        }
      }
      this.#highestFilesCompleted = update.filesCompleted;
      this.#displayedProgress =
        newerProgress !== null
          ? { ...newerProgress, update }
          : {
              update,
              owner: parent ? "parent" : "worker",
              ...(parent ? provenance : { order }),
            };
      // Distinct equal-valued receipts still advance source ownership/order.
      if (displayed !== null && progressKey(displayed.update) === key) continue;
      this.#options.onProgress(update, { worker: !parent });
    }
  }
}

async function writeSessionReceipt(
  { directory, scanId }: NonNullable<ScanCostTrackerOptions["workerReceipts"]>,
  receipt: SessionReceipt,
): Promise<void> {
  if (basename(directory) !== scanId)
    throw new Error("Invalid scan usage directory.");
  for (const path of [dirname(directory), directory]) {
    await mkdir(path, { mode: 0o700 }).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== "EEXIST") throw error;
    });
    if (!(await lstat(path)).isDirectory())
      throw new Error(`Expected a real usage directory: ${path}`);
  }
  await writeAtomicJson(join(directory, `${receipt.attemptId}.json`), {
    schemaVersion: 1,
    source: "codex_sdk",
    usageScope: "thread_cumulative",
    scanId,
    ...receipt,
    observedAt: new Date().toISOString(),
  });
}

// A thread can be observed through the SDK, worker receipts and native logs.
// Equal totals can fill gaps in cache write counts without adding another turn.
function retainThreadUsage(
  usages: Map<string, ScanTokenUsage | null>,
  threadId: string,
  usage: ScanTokenUsage | null,
): void {
  const previous = usages.get(threadId);
  if (previous) {
    if (!usage || usage.total_tokens < previous.total_tokens) return;
    if (usage.total_tokens === previous.total_tokens) {
      if (previous.cache_write_input_tokens_reported !== false) return;
      if (
        usage.cache_write_input_tokens_reported === false &&
        usage.cache_write_input_tokens <= previous.cache_write_input_tokens
      )
        return;
    }
  }
  usages.set(threadId, usage);
}

async function readWorkerReceipts(
  store: ScanCostTrackerOptions["workerReceipts"],
  retained: Map<string, WorkerReceipt>,
  sessions: Map<string, ScanTokenUsage | null>,
  errors: unknown[],
): Promise<void> {
  if (store === undefined) return;
  const attempts = new Set<string>();
  const { directory, scanId } = store;
  try {
    const directoryInfo = await lstat(directory);
    if (
      !directoryInfo.isDirectory() ||
      relative(resolve(directory), await realpath(directory)) !== ""
    )
      throw new Error(
        `Worker usage directory must use a canonical directory: ${directory}`,
      );
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
      const session = entry.name.startsWith("session-");
      if (!session && store.includeWorkers === false) continue;
      let receipt: unknown;
      try {
        receipt = JSON.parse(
          await readFile(join(directory, entry.name), "utf8"),
        );
      } catch (error) {
        if (!isMissingFile(error)) errors.push(error);
        continue;
      }
      if (
        !isRecord(receipt) ||
        receipt["schemaVersion"] !== 1 ||
        receipt["source"] !== "codex_sdk" ||
        receipt["usageScope"] !== "thread_cumulative" ||
        receipt["scanId"] !== scanId ||
        typeof receipt["attemptId"] !== "string" ||
        entry.name !== `${receipt["attemptId"]}.json` ||
        attempts.has(receipt["attemptId"])
      )
        continue;
      const threadId =
        typeof receipt["threadId"] === "string" ? receipt["threadId"] : null;
      const usage = tokenUsage(receipt["usage"]);
      if (session) {
        if (threadId !== null) retainThreadUsage(sessions, threadId, usage);
        continue;
      }
      attempts.add(receipt["attemptId"]);
      retained.set(receipt["attemptId"], { threadId, usage });
    }
  } catch (error) {
    if (!isMissingFile(error)) errors.push(error);
  }
}

export async function* sessionFiles(directory: string): AsyncGenerator<string> {
  let entries;
  try {
    entries = await readdir(directory, { withFileTypes: true });
  } catch (error) {
    if (isMissingFile(error)) return;
    throw error;
  }
  for (const entry of entries) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      yield* sessionFiles(path);
    } else if (
      entry.isFile() &&
      (entry.name.endsWith(".jsonl") || entry.name.endsWith(".jsonl.zst"))
    ) {
      yield path;
    }
  }
}

async function readSessionUsage(
  path: string,
  session: SessionUsage,
  observers?: SessionObservers,
  throughOffset?: number | "file-size",
  metadataOnly = false,
): Promise<void> {
  if (session.unreadable) return;
  if (path.endsWith(".zst")) {
    if (session.compressedRead) return;
    if (metadataOnly && session.threadId !== null) return;
    try {
      for await (const line of sessionLines(path)) {
        readSessionEvent(line, session, observers);
        if (metadataOnly && session.threadId !== null) return;
      }
    } catch (error) {
      if (isMissingFile(error)) return;
      throw error;
    }
    session.compressedRead = true;
    return;
  }
  let file;
  try {
    const metadata = await stat(path);
    if (metadata.isFile() && metadata.size === session.offset) return;
    if (throughOffset === "file-size") throughOffset = metadata.size;
    file = await open(path, "r");
  } catch (error) {
    if (isMissingFile(error)) return;
    throw error;
  }
  try {
    const buffer = Buffer.alloc(SESSION_READ_SIZE);
    while (throughOffset === undefined || session.offset < throughOffset) {
      const { bytesRead } = await file.read(
        buffer,
        0,
        throughOffset === undefined
          ? buffer.length
          : Math.min(buffer.length, throughOffset - session.offset),
        session.offset,
      );
      if (bytesRead === 0) return;
      session.offset += bytesRead;
      try {
        const lines = session.decoder
          .write(buffer.subarray(0, bytesRead))
          .split("\n");
        session.pendingLine.push(lines[0]!);
        for (const line of lines.slice(1)) {
          readSessionEvent(session.pendingLine.join(""), session, observers);
          session.pendingLine = [line];
        }
      } catch (error) {
        session.unreadable = true;
        session.pendingLine = [];
        throw error;
      }
    }
  } finally {
    await file.close();
  }
}

function isBlockedLogRead(error: unknown): boolean {
  return (
    isRecord(error) &&
    (error["code"] === "EACCES" ||
      error["code"] === "EPERM" ||
      error["code"] === "EIO") &&
    (error["syscall"] === "open" || error["syscall"] === "read")
  );
}

function isMissingFile(error: unknown): boolean {
  return isRecord(error) && error["code"] === "ENOENT";
}
