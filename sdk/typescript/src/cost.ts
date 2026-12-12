import { splitCommand } from "./command-words.js";
import { isSafeNonNegativeInteger, parseJson } from "./value.js";
import type { JsonObject } from "./config.js";
import { workbenchArgs } from "./workbench-arguments.js";
import { createHash } from "node:crypto";
import {
  lstat,
  open,
  readFile,
  readdir,
  realpath,
  stat,
} from "node:fs/promises";
import { join, relative, resolve } from "node:path";
import { createReadStream } from "node:fs";
import { on } from "node:events";
import { pipeline } from "node:stream";
import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import { isRecord } from "./record.js";
import { errorMessage } from "./errors.js";
import {
  compressedSessionThreadId,
  sessionFiles,
  sessionLines,
} from "./session-lines.js";
import { createZstdDecompress } from "./session-decompression.js";
import {
  estimateScanCost,
  estimateScanCostLowerBound,
  subtractTokenUsage,
  tokenUsage,
  type ScanCost,
  type ScanPricingContext,
  type ScanTokenUsage,
} from "./cost-model.js";
import {
  proseActivity,
  scanActivityFromSessionEvent,
  sessionContentText,
  sessionProse,
  sessionReasoningUpdate,
  type ScanActivity,
} from "./scan-activity.js";
import {
  attributedScanThreads,
  recordedScanCodexHome,
  isAttributedScanEvent,
  isScanArtifactDirectory,
  sessionOwnsTurn,
  sessionParentThreadId,
  sessionStartedAt,
  type ScanExecutionAttribution,
} from "./scan-sessions.js";
import {
  scanProgressUpdatesFromText,
  type ScanProgress,
} from "./worker-progress.js";

export { estimateScanCost, formatUsd, type ScanCost } from "./cost-model.js";

function workbenchTokens(
  result: Record<string, unknown>,
  cacheWritesReported: boolean,
): ScanTokenUsage | null {
  const counts = {
    input_tokens: result["inputTokens"],
    cached_input_tokens: result["cachedInputTokens"],
    cache_write_input_tokens: result["cacheWriteInputTokens"],
    output_tokens: result["outputTokens"],
    reasoning_output_tokens: result["reasoningOutputTokens"],
  };
  return Object.values(counts).every(Number.isSafeInteger)
    ? tokenUsage({
        ...counts,
        cache_write_input_tokens_reported: cacheWritesReported,
      })
    : null;
}

export async function readScanBudgetUsage(
  workbench: (args: readonly string[]) => Promise<JsonObject>,
  scanId: string,
  threadId: string,
  validationThreadId?: string,
  requireWorkerUsage = false,
) {
  const result = await workbench(
    workbenchArgs("read-scan-usage", { scanId, threadId, validationThreadId }),
  );
  // Older workbenches sum writes without tracking omitted counters.
  const usage = workbenchTokens(
    result,
    result["cacheWriteInputTokensReported"] === true,
  );
  const scope = result["coverageScope"];
  const warnings = result["warnings"];
  const ownership = {
    ...(Array.isArray(warnings) &&
    warnings.length > 0 &&
    warnings.every((item): item is string => typeof item === "string")
      ? { warnings }
      : {}),
    ...(isSafeNonNegativeInteger(result["threadCount"])
      ? { threadCount: result["threadCount"] }
      : {}),
    ...(isSafeNonNegativeInteger(result["missingThreadCount"])
      ? { missingThreadCount: result["missingThreadCount"] }
      : {}),
    ...(Array.isArray(scope) &&
    scope.every((item): item is string => typeof item === "string")
      ? { coverageScope: scope }
      : {}),
  };
  const roles = result["byRole"];
  const workers = isRecord(roles) ? roles["workers"] : undefined;
  const coverage = result["coverage"];
  if (
    (coverage !== "complete" && coverage !== "partial") ||
    usage === null ||
    usage.total_tokens !== result["totalTokens"]
  )
    return { ...ownership, usage: null, complete: false };

  const hasWorkers =
    isRecord(workers) &&
    typeof workers["threadCount"] === "number" &&
    workers["threadCount"] > 0;
  const parts = result["modelUsage"];
  const modelUsage = Array.isArray(parts)
    ? parts.map((part) => {
        if (!isRecord(part)) return null;
        const tokens = workbenchTokens(
          part,
          part["cacheWriteInputTokensReported"] !== false,
        );
        if (!tokens || tokens.total_tokens !== part["totalTokens"]) return null;
        return { ...tokens, model: part["model"] };
      })
    : undefined;
  return {
    ...ownership,
    usage: modelUsage === undefined ? usage : { ...usage, modelUsage },
    complete: coverage === "complete" && (!requireWorkerUsage || hasWorkers),
    ...(requireWorkerUsage && !hasWorkers
      ? { missingThreadCount: Math.max(1, ownership.missingThreadCount ?? 0) }
      : {}),
  };
}

export interface ScanAccountRateLimitWindow {
  readonly usedPercent: number;
  readonly windowMinutes: number | null;
  /** Unix time in seconds. */
  readonly resetsAt: number | null;
}

export interface ScanAccountRateLimit {
  readonly limitId: string;
  readonly observedAt: string;
  readonly primary: ScanAccountRateLimitWindow | null;
  readonly secondary: ScanAccountRateLimitWindow | null;
}

export interface ScanUsageObservation {
  /** Latest native measurement in the last reportable total, or null when its time is unknown. */
  readonly tokensUpdatedAt: string | null;
  readonly accountRateLimits: readonly ScanAccountRateLimit[];
}

const rateLimitWindow = z
  .object({
    used_percent: z.number(),
    window_minutes: z.number().int().nullish(),
    resets_at: z.number().int().nullish(),
  })
  .transform((window): ScanAccountRateLimitWindow => ({
    usedPercent: window.used_percent,
    windowMinutes: window.window_minutes ?? null,
    resetsAt: window.resets_at ?? null,
  }));
const rateLimitSnapshot = z.object({
  limit_id: z.string().nullish(),
  primary: rateLimitWindow.nullish(),
  secondary: rateLimitWindow.nullish(),
});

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

type SessionReasoning = ReturnType<typeof createSessionReasoning>;

function createSessionReasoning(id: string, text = "") {
  return { id, text, raw: false, activity: null as ScanActivity | null };
}

type SessionObservation<T> = { position: number; value: T };

interface SessionProgress {
  update: ScanProgress;
  order?: number;
  position: number;
  markerIndex: number;
  // Only native completions retain duplicate markers, for parent ordering.
  kind: "message" | "receipt" | "completion" | "duplicate";
  // This saved occurrence already supplied scope before a delayed live copy.
  inventoryAdmitted?: true;
  scopeFilesTotal?: number;
  projection?: StreamedProgressItem;
}

interface ProgressItem {
  kind: "message" | "command";
  outputDigest: string;
  persistedOutputDigest: string;
  commandDigest?: string;
}

type ProgressOccurrenceQueues = Map<
  string,
  { indexes: number[]; next: number }
>;

interface SessionCompletion {
  position: number;
  item: ProgressItem | null;
  kind?: ProgressItem["kind"];
  lastCommandProgress?: SessionProgress;
  // An exact completion, or a complete projection bounded by an exact anchor.
  // The latter does not identify the live command's occurrence.
  projection?: StreamedProgressItem;
}

interface UnresolvedParentCommand {
  live: StreamedProgressItem;
  after: number;
}

export type ParentProgressSource =
  | {
      event: Readonly<Record<string, unknown>>;
      reconciled?: false;
      inventory?: never;
    }
  | { reconciled: true; inventory?: true; worker?: true };

interface ParentProgressMarker {
  progress: ScanProgress;
  index: number;
  order: number;
  accepted: boolean;
  scopeFilesTotal?: number;
  // Source coordinates of a complete saved projection, not a live occurrence.
  projection?: { position: number; markerIndex: number };
}

interface ProgressOrder {
  order: number;
  position?: number;
  markerIndex?: number;
  live?: StreamedProgressItem;
  source?: SessionProgress;
}

interface OrderedProgress extends ProgressOrder {
  progress: ScanProgress;
}

interface LiveInventory extends OrderedProgress {
  marker: ParentProgressMarker;
  live: StreamedProgressItem;
}

interface InventoryEvidence extends OrderedProgress {
  position: number;
  markerIndex: number;
  afterLive?: StreamedProgressItem;
}

function savedProgress(source: SessionProgress) {
  return {
    progress: source.update,
    position: source.position,
    markerIndex: source.markerIndex,
    order: source.order ?? 0,
    source,
  };
}

// A live parent keeps authority over an unresolved saved prefix. Once an exact
// anchor bounds that prefix, source order also governs admission and display.
// Independent workers and legacy projections still use observation order.
function compareProgressOrder(
  left: ProgressOrder,
  right: ProgressOrder,
): number {
  const source = compareSourceOrder(left, right);
  if (source !== undefined) return source;
  // A display preference is not source proof. Keep current live authority over
  // an unresolved prefix, while retaining that prefix for later reconciliation.
  if (left.live?.after !== undefined && right.position !== undefined) return 1;
  if (right.live?.after !== undefined && left.position !== undefined) return -1;
  const observedOrder = (candidate: ProgressOrder) => {
    const marker =
      candidate.source?.projection?.markers[candidate.markerIndex ?? 0];
    // A complete source projection retains its originating live order even
    // when polling observes that copy after a newer unpositioned phase.
    return marker !== undefined &&
      progressKey(marker.progress) === progressKey(candidate.source!.update)
      ? marker.order
      : candidate.order;
  };
  return observedOrder(left) - observedOrder(right);
}

function compareSourceOrder(
  left: ProgressOrder,
  right: ProgressOrder,
): number | undefined {
  const leftPosition = left.position ?? left.live?.position ?? undefined;
  const rightPosition = right.position ?? right.live?.position ?? undefined;
  if (leftPosition !== undefined && rightPosition !== undefined)
    return (
      leftPosition - rightPosition ||
      (left.markerIndex ?? 0) - (right.markerIndex ?? 0)
    );
  if (leftPosition !== undefined && right.live?.after !== undefined)
    return leftPosition >= right.live.after ? 1 : undefined;
  if (rightPosition !== undefined && left.live?.after !== undefined)
    return rightPosition >= left.live.after ? -1 : undefined;
  return undefined;
}

interface StreamedProgressItem {
  markers: ParentProgressMarker[];
  // Live review admission rejects later zero inventories in this same item,
  // even if recovered scope subsequently invalidates that review's cutoff.
  reviewMarker?: number;
  item: ProgressItem | null;
  position: number | null;
  // First saved position proved to follow an otherwise unpositioned live item.
  after?: number;
}

type ModelUsage = Map<string | null, ScanTokenUsage>;

interface TurnUsage {
  firstCounter?: {
    total: number;
    baseline: ScanTokenUsage | null;
    model: string | null;
  };
  receiptCounter?: number;
  model?: string | null;
  receipts: ModelUsage;
  counters: ModelUsage;
  beforeReset?: ModelUsage;
}

interface SessionUsage {
  messages: ReturnType<typeof createMessageProjections>;
  offset: number;
  compressedSize: number | null;
  pendingLine: Buffer[];
  unreadable: boolean;
  threadId: string | null;
  parentThreadId: string | null;
  workingDirectory: string | null;
  startedAt: number | null;
  inheritedUsage: ScanTokenUsage | null;
  replaying: boolean;
  ownedTurnStarted: boolean;
  interrupted: boolean;
  firstReplayCounter: boolean;
  usage: ScanTokenUsage | null;
  tokensUpdatedAt: string | null;
  accountRateLimits: Map<string, ScanAccountRateLimit> | null;
  untaggedReceipt?: ScanTokenUsage;
  counterUsage: ScanTokenUsage | null;
  model: string | null;
  modelUsage: Map<string | null, ScanTokenUsage>;
  counterModelUsage: Map<string | null, ScanTokenUsage>;
  turnUsage: Map<string | null, TurnUsage>;
  receiptTotal?: number;
  counterBoundary?: {
    usage: ScanTokenUsage | null;
    receipt: number;
    turn: string | null;
  };
  priorCounterEpochs: ScanTokenUsage | null;
  currentTurnId: string | null;
  previousUsage: ScanTokenUsage | null;
  responseIds: Set<string>;
  responseTurns: Set<string | null>;
  confirmedLegacyPrefix: number;
  responseTokens: number;
  expectedResponseTokens: number | null;
  responseRanges: { start: number; end: number; at: number | null }[];
  responseBaseline: number;
  responseEpochUsageObserved: boolean;
  incompleteResponseEpoch: boolean;
  regressedTurns: Set<string | null>;
  calls: Map<string, ScanActivity>;
  activities: SessionObservation<ScanActivity>[];
  progress: SessionProgress[];
  position: number;
  completions: SessionCompletion[];
  latestWorkerProgress: OrderedProgress | null;
  pendingWorkerProgress: Map<number, { progress: ScanProgress; order: number }>;

  filesCompleted: number;
  filesTotal: number | null;
  prose: Set<string>;
  reasoning: SessionReasoning | null;
  reasoningCount: number;
  eventPosition: number;
  events?: SessionObservation<Record<string, unknown>>[];
}

type WorkerReceipt = {
  threadId: string | null;
  usage: ScanTokenUsage | null;
  comparison: boolean;
};

function sessionObservation<T>(
  session: SessionUsage,
  value: T,
): SessionObservation<T> {
  return { position: session.eventPosition, value };
}

interface ScanCostTrackerOptions {
  codexHome: string;
  pricingContext?: ScanPricingContext;
  model: string;
  repository?: string;
  scanDirectory?: string;
  /** Host-bound store outside model-writable scan artifacts, for Deep scans only. */
  workerReceipts?: { directory: string; scanId: string };
  maxCostUsd?: number;
  readBudgetUsage?: (
    threadId: string,
  ) => ReturnType<typeof readScanBudgetUsage>;
  expectedFilesTotal?: number;
  /** Incomplete costs are measured subtotals, usable for spending limits only. */
  onCost?: (cost: Readonly<ScanCost>, complete: boolean) => void;
  // Only reported when the full public estimate is unavailable.
  onCostLowerBound?: (cost: Readonly<ScanCost>) => void;
  onUsage?: (usage: Readonly<ScanTokenUsage>) => void;
  onMeasurement?: (measurement: Readonly<ScanUsageMeasurement>) => void;
  onUsageObservation?: (observation: ScanUsageObservation) => void;
  onActivity?: (activity: ScanActivity) => void;
  onProgress?: (progress: ScanProgress, source?: ParentProgressSource) => void;
  onSessionEvent?: (event: ScanSessionEvent) => void;
  onWorkerEvent?: (event: ScanWorkerEvent) => void;
  onError?: (error: unknown) => void;
  onObservationError?: (error: unknown) => void;
}

export interface ScanUsageMeasurement {
  usage: Readonly<ScanTokenUsage> | null;
  cost: Readonly<ScanCost> | null;
  coverage: "complete" | "partial" | "unavailable";
  observedAt: string;
  threadCount: number;
  missingThreadCount: number;
  /** Known thread/attempt identities for reconciling coverage, not metric labels. */
  coverageScope?: string[];
  /** Workbench diagnostic codes explaining coverage or price completeness. */
  warnings?: string[];
}

export interface ScanCostSnapshot {
  usage: unknown;
  cost: ScanCost | null;
  measurement: ScanUsageMeasurement;
}

const COST_POLL_INTERVAL_MS = 100;
const SESSION_READ_SIZE = 64 * 1_024;

function createMessageProjections() {
  return {
    unpaired: new Map<string, number>(),
    progressIds: new Map<string, number>(),
    progress: [] as number[],
    next: { native: 0, event: 0, response: 0 },
  };
}

function createSessionUsage(observeUsage: boolean): SessionUsage {
  return {
    offset: 0,
    compressedSize: null,
    pendingLine: [],
    unreadable: false,
    threadId: null as string | null,
    parentThreadId: null as string | null,
    workingDirectory: null as string | null,
    startedAt: null as number | null,
    inheritedUsage: null as ScanTokenUsage | null,
    replaying: false,
    ownedTurnStarted: false,
    interrupted: false,
    firstReplayCounter: false,
    usage: null,
    tokensUpdatedAt: null,
    accountRateLimits: observeUsage ? new Map() : null,
    counterUsage: null,
    model: null,
    modelUsage: new Map(),
    counterModelUsage: new Map(),
    turnUsage: new Map(),
    priorCounterEpochs: null,
    currentTurnId: null,
    previousUsage: null,
    responseIds: new Set(),
    responseTurns: new Set(),
    confirmedLegacyPrefix: 0,
    responseTokens: 0,
    expectedResponseTokens: 0,
    responseRanges: [],
    responseBaseline: 0,
    responseEpochUsageObserved: false,
    incompleteResponseEpoch: false,
    regressedTurns: new Set(),
    calls: new Map(),
    activities: [],
    progress: [],
    position: 0,
    completions: [] as SessionCompletion[],
    latestWorkerProgress: null as OrderedProgress | null,
    pendingWorkerProgress: new Map<
      number,
      { progress: ScanProgress; order: number }
    >(),
    messages: createMessageProjections(),
    filesCompleted: 0,
    filesTotal: null as number | null,
    prose: new Set<string>(),
    reasoning: null as SessionReasoning | null,
    reasoningCount: 0,
    eventPosition: 0,
  };
}

export class ScanCostTracker {
  readonly #options: ScanCostTrackerOptions;
  #lastBudgetPoll = -Infinity;
  #indexedUsageUnavailable = false;
  readonly #sessions = new Map<string, SessionUsage>();
  readonly #receipts = new Map<string, ScanTokenUsage | null>();
  readonly #workerReceipts = new Map<string, WorkerReceipt>();
  readonly #workers = new Map<string, number>();
  readonly #workerProgress = new Map<string, number>();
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
  readonly #parentFacts = new Map<number, OrderedProgress>();
  #parentInventory: ParentProgressMarker | null = null;
  #parentInventoryBoundary: {
    position: number;
    markerIndex: number;
    reviewed: boolean;
    projection?: ProgressOrder & { live: StreamedProgressItem };
  } | null = null;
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
    progress: undefined as ScanProgress | undefined,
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
  readonly #parentMatches: number[] = [];
  readonly #pendingParentMatches = new Set<number>();
  #parentSession: SessionUsage | null = null;
  #parentTurnStartKnown = true;
  #parentFrontier = { position: 0, markerIndex: -1 };
  #threadId: string | null = null;
  #observingWorkers = true;
  #timer: NodeJS.Timeout | null = null;
  #pending: Promise<void> = Promise.resolve();
  #snapshot: ScanCostSnapshot = {
    usage: null,
    cost: null,
    measurement: {
      usage: null,
      cost: null,
      coverage: "unavailable",
      observedAt: new Date().toISOString(),
      threadCount: 0,
      missingThreadCount: 0,
    },
  };
  #lastCost: string | null = null;
  #lastCostLowerBound: string | null = null;
  #lastUsage: string | null = null;
  #lastMeasurement: string | null = null;
  #lastObservation: ScanUsageObservation | null = null;
  #highestFilesCompleted = 0;
  #expectedFilesTotal: number | undefined;
  #attribution: ScanExecutionAttribution | null = null;
  #readAttribution:
    | ((
        force?: boolean,
      ) => Promise<ScanExecutionAttribution | null | undefined>)
    | undefined;
  #parentTurnFilesTotal: number | undefined;
  #inventoryNeedsReconciliation = false;

  public constructor(options: ScanCostTrackerOptions) {
    this.#options = options;
    if (options.expectedFilesTotal !== undefined)
      this.setExpectedFilesTotal(options.expectedFilesTotal);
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

  public setAttributionReader(
    reader: (
      force?: boolean,
    ) => Promise<ScanExecutionAttribution | null | undefined>,
  ): void {
    this.#readAttribution = reader;
  }

  /** Called before launching a turn, after loading any resumed history. */
  public beginParentTurn(resumed = false): void {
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
    }
    for (const completion of this.#parentSession?.completions ?? []) {
      completion.item = null;
      delete completion.kind;
      delete completion.lastCommandProgress;
      delete completion.projection;
    }
    this.#readyParentMarkers.clear();
    this.#matchedParentItems = 0;
    this.#parentCompletionCursor = this.#parentSession?.completions.length ?? 0;
    this.#indexedParentCompletions = this.#parentCompletionCursor;
    this.#indexedParentItems = 0;
    this.#parentCompletionKeys.clear();
    this.#parentItemKeys.clear();
    this.#parentMatches.length = 0;
    this.#pendingParentMatches.clear();
    this.#liveParentProgress.clear();
  }

  /** Observe every supported completion so repeated output keeps its occurrence. */
  public recordParentItem(event: Readonly<Record<string, unknown>>): void {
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
    if (live.position !== null) this.#readyParentMarkers.set(marker, live);
    const current = isInventoryProgress(progress)
      ? this.#retainedInventory()
      : this.#parentFacts.get(progress.filesTotal);
    return (
      live.position === null ||
      this.#afterParentFrontier(live.position, marker.index) ||
      // Polling can admit this completion before live delivery. Its live copy
      // restores progress after worker output or an unmatched live completion;
      // older proved positions and earlier markers remain stale.
      ((this.#displayedProgress?.owner === "worker" ||
        (this.#displayedProgress?.owner === "live" &&
          this.#displayedProgress.position === undefined)) &&
        ((live.position === this.#parentFrontier.position &&
          marker.index === this.#parentFrontier.markerIndex) ||
          (current?.position === this.#parentFrontier.position &&
            current.markerIndex === this.#parentFrontier.markerIndex &&
            progressKey(current.progress) === progressKey(progress))))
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
      (!this.#parentIsEligible(this.#parentProgress) ||
        this.#parentProgress.progress.filesCompleted === 0)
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
    const provenance = {
      order: marker.order,
      live,
      markerIndex: marker.index,
      ...(live.position === null ? {} : { position: live.position }),
    };
    this.#parentProgress = { progress, ...provenance };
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
    this.#recordParentBoundary(
      progress,
      live.position ?? undefined,
      marker.index,
      true,
      undefined,
      live,
    );
    if (live.position !== null)
      this.#advanceParentFrontier(live.position, marker.index);
  }

  #rememberParentFact(candidate: OrderedProgress): void {
    // Unbound live markers stay in the existing completion queue until their
    // saved occurrence resolves. Inventory markers have their own frontier.
    if (
      candidate.position === undefined ||
      !this.#parentSourceIsEligible(candidate) ||
      isInventoryProgress(candidate.progress)
    )
      return;
    const total = candidate.progress.filesTotal;
    const previous = this.#parentFacts.get(total);
    if (
      previous === undefined ||
      !this.#parentSourceIsEligible(previous) ||
      candidate.progress.filesCompleted > previous.progress.filesCompleted ||
      (candidate.progress.filesCompleted === previous.progress.filesCompleted &&
        compareProgressOrder(candidate, previous) > 0)
    )
      this.#parentFacts.set(total, candidate);
  }

  #parentSourceIsEligible(candidate: OrderedProgress): boolean {
    const marker = candidate.live?.markers[candidate.markerIndex ?? 0];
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

  #parentInventoryWitness(): ProgressOrder | undefined {
    const accepted = this.#acceptedParent;
    if (accepted === null) return undefined;
    let witness: ProgressOrder | undefined;
    // Compute one proof for the accepted live prefix. Later unpositioned items
    // keep their predecessors' ordering evidence without gaining a position.
    for (const live of this.#liveParentItems) {
      for (const marker of live.markers) {
        if (isInventoryProgress(marker.progress)) continue;
        const position = live.position ?? marker.projection?.position;
        if (position === undefined) continue;
        const candidate = {
          position,
          markerIndex:
            live.position === null
              ? marker.projection!.markerIndex
              : marker.index,
          order: marker.order,
          live,
        };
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
    let precedingAnchor: StreamedProgressItem | undefined;
    for (const live of this.#liveParentItems) {
      for (const marker of live.markers) {
        if (
          !marker.accepted ||
          !isInventoryProgress(marker.progress) ||
          (live.position !== null &&
            !this.#inventoryPrecedesReview(
              live.position,
              marker.index,
              live,
            )) ||
          // An unresolved command follows the whole preceding exact completion.
          // That lower bound can exclude it without assigning it a position.
          (live.position === null &&
            precedingAnchor !== undefined &&
            !this.#inventoryPrecedesReview(
              precedingAnchor.position!,
              precedingAnchor.markers.length,
            ))
        )
          continue;
        const candidate = {
          progress: marker.progress,
          marker,
          live,
          position: live.position ?? undefined,
          markerIndex: marker.index,
          order: marker.order,
        };
        if ((this.#inventoryReviewOrder(candidate) ?? -1) >= 0) continue;
        if (
          accepted === undefined ||
          compareProgressOrder(candidate, accepted) > 0
        )
          accepted = candidate;
      }
      if (live.position !== null) precedingAnchor = live;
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
        (row) =>
          row.position === saved.position &&
          row.markerIndex === saved.markerIndex,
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
    progress: ScanProgress,
    position: number | undefined,
    markerIndex: number,
    admitted = false,
    filesTotal?: number,
    projection?: StreamedProgressItem,
  ): void {
    let reviewed = progress.filesCompleted > 0;
    filesTotal ??= projection?.markers[markerIndex]?.scopeFilesTotal;
    if (position === undefined) {
      if (
        reviewed &&
        admitted &&
        projection?.after !== undefined &&
        progress.filesTotal <= (filesTotal ?? Number.MAX_SAFE_INTEGER)
      ) {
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
    // Eligible source progress can start review without winning the display.
    // Merely locating a rejected oversized marker cannot fix that cutoff.
    if (
      reviewed &&
      progress.filesTotal > (filesTotal ?? Number.MAX_SAFE_INTEGER)
    ) {
      const boundary = this.#parentInventoryBoundary;
      if (
        boundary?.reviewed === true &&
        boundary.position === position &&
        boundary.markerIndex === markerIndex
      )
        // Retire the contradicted cutoff while preserving its source position
        // as an ordering witness for preceding inventory.
        boundary.reviewed = false;
      if (projection === undefined) return;
      // A bounded current completion still orders its preceding inventory.
      // Scope-ineligible progress supplies that witness, not a reviewed cutoff.
      reviewed = false;
    }
    if (isInventoryProgress(progress)) return;
    const boundary = this.#parentInventoryBoundary;
    const order =
      boundary === null
        ? 0
        : position - boundary.position || markerIndex - boundary.markerIndex;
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
        projection:
          projection === undefined
            ? reviewed
              ? undefined
              : boundary?.projection
            : {
                position,
                markerIndex,
                order: projection.markers[markerIndex]!.order,
                live: projection,
              },
      };
    else if (order === 0 && projection !== undefined)
      boundary.projection = {
        position,
        markerIndex,
        order: projection.markers[markerIndex]!.order,
        live: projection,
      };
  }

  #recordParentSourceBoundaries(
    command?: UnresolvedParentCommand,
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
            this.#recordParentBoundary(
              marker.progress,
              undefined,
              marker.index,
              true,
              undefined,
              live,
            );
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
          const bounded = {
            progress: marker.progress,
            marker,
            live,
            markerIndex: marker.index,
            order: marker.order,
          };
          if (
            // An upper bound does not place this inventory at the anchor.
            // Unknown relative order cannot revoke already admitted scope.
            (this.#inventoryReviewOrder(bounded) ?? -1) < 0 &&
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
        retained?.position === candidate.position &&
        retained.markerIndex === candidate.markerIndex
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
          progress: marker.progress,
          position: completion.position,
          markerIndex: marker.index,
          order: marker.order,
          live,
        };
        marker.scopeFilesTotal = scopeAt(candidate, completion);
        if (isInventoryProgress(marker.progress)) {
          if (
            this.#inventoryPrecedesReview(
              completion.position,
              marker.index,
              live,
            )
          )
            recordInventory(candidate);
        } else
          this.#recordParentBoundary(
            marker.progress,
            completion.position,
            marker.index,
            marker.accepted,
            marker.scopeFilesTotal,
          );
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
        if (
          this.#inventoryPrecedesReview(
            saved.position,
            saved.markerIndex,
            saved.projection,
            saved,
          )
        ) {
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
        (this.#savedParentProgressIsCurrent(saved) &&
          (command === undefined ||
            command.live !== this.#acceptedParent ||
            command.live.position !== null ||
            saved.position >= command.after)) ||
        (saved.kind !== "receipt" &&
          progress.filesCompleted > 0 &&
          this.#liveParentProgress.has(progressKey(progress)))
      )
        this.#recordParentBoundary(
          progress,
          saved.position,
          saved.markerIndex,
          exact && (projected?.accepted ?? false),
          saved.scopeFilesTotal,
          projected === undefined ? undefined : completion!.projection,
        );
    }
    while (completionIndex < session.completions.length)
      remainingMarkers(session.completions[completionIndex++]!);
    return savedInventory;
  }

  #precedesParentBoundary(position: number, markerIndex: number): boolean {
    const first = this.#parentInventoryBoundary;
    return (
      first !== null &&
      (position < first.position ||
        (position === first.position && markerIndex < first.markerIndex))
    );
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
    position: number,
    markerIndex: number,
    live?: StreamedProgressItem,
    source?: SessionProgress,
  ): boolean {
    return (
      (source?.inventoryAdmitted === true ||
        this.#inventoryAllowedInCompletion(live, markerIndex)) &&
      position < (this.#parentReviewBefore?.live.after ?? Infinity) &&
      (this.#parentInventoryBoundary?.reviewed !== true ||
        this.#precedesParentBoundary(position, markerIndex))
    );
  }

  #inventoryReviewOrder(inventory: ProgressOrder): number | undefined {
    const projection =
      inventory.live?.markers[inventory.markerIndex ?? 0]?.projection;
    if (
      // A complete projection can exclude this inventory even though its live
      // occurrence remains unknown. A mere upper bound cannot do so.
      (projection !== undefined &&
        !this.#inventoryPrecedesReview(
          projection.position,
          projection.markerIndex,
        )) ||
      !this.#inventoryAllowedInCompletion(
        inventory.live,
        inventory.markerIndex ?? 0,
      )
    )
      return 1;
    const boundary = this.#parentInventoryBoundary;
    const reviews: ProgressOrder[] = [];
    if (boundary?.reviewed === true)
      reviews.push({
        position: boundary.position,
        markerIndex: boundary.markerIndex,
        live: boundary.projection?.live,
        order: boundary.projection?.order ?? 0,
      });
    if (this.#parentReviewBefore !== null)
      reviews.push(this.#parentReviewBefore);
    let order: number | undefined = -1;
    for (const review of reviews) {
      const relation =
        compareSourceOrder(inventory, review) ??
        // A resolved projection or bounded omitted review preserves the live
        // sequence, including marker order within one command. It does not
        // assign either completion an otherwise unknown saved occurrence.
        (inventory.live !== undefined && review.live !== undefined
          ? inventory.order - review.order
          : undefined);
      if (relation !== undefined && relation >= 0) return relation;
      if (relation === undefined) order = undefined;
    }
    return order;
  }

  #afterParentFrontier(position: number, index: number): boolean {
    return (
      position > this.#parentFrontier.position ||
      (position === this.#parentFrontier.position &&
        index > this.#parentFrontier.markerIndex)
    );
  }

  #advanceParentFrontier(position: number, markerIndex: number): void {
    if (this.#afterParentFrontier(position, markerIndex))
      this.#parentFrontier = { position, markerIndex };
  }

  #unresolvedParentCommand(): UnresolvedParentCommand | undefined {
    const live = this.#acceptedParent;
    if (
      live?.position !== null ||
      live.after === undefined ||
      !live.markers.some((marker) => marker.accepted)
    )
      return undefined;
    return { live, after: live.after };
  }

  #boundParentCommands(
    session: SessionUsage,
    start = 0,
    end = this.#liveParentItems.length,
    completionIndex = 0,
  ): void {
    // Exact-only intervals require neither source scans nor alias indexes.
    while (start < end && this.#liveParentItems[start]!.position !== null)
      start++;
    if (
      start === end ||
      !this.#parentTurnStartKnown ||
      !session.completions.some((completion) => completion.kind === "command")
    )
      return;
    while (start < end) {
      if (this.#liveParentItems[start]!.position !== null) {
        start++;
        continue;
      }
      let stop = start;
      while (stop < end && this.#liveParentItems[stop]!.position === null)
        stop++;
      const before = this.#liveParentItems[start - 1]?.position ?? 0;
      const after = this.#liveParentItems[stop]?.position ?? Infinity;
      const saved = new Map<string, SessionCompletion[]>();
      while (
        completionIndex < session.completions.length &&
        session.completions[completionIndex]!.position < after
      ) {
        const completion = session.completions[completionIndex++]!;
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
        const occurrences = saved.get(key);
        if (occurrences === undefined) saved.set(key, [completion]);
        else occurrences.push(completion);
      }
      const evidence = new Map<
        number,
        { saved: SessionCompletion[]; first: number }[]
      >();
      const seenPersisted = new Map<string, number>();
      const reservedFull = new Map<string, number>();
      for (let index = start; index < stop; index++) {
        const live = this.#liveParentItems[index]!;
        if (live.item?.kind !== "command") continue;
        const { outputDigest, persistedOutputDigest } = live.item;
        // Only oversized outputs have two signatures. Each determines one
        // persisted form and is too large to be any other persisted form.
        const full =
          outputDigest === persistedOutputDigest
            ? undefined
            : saved.get(outputDigest);
        const persisted = saved.get(persistedOutputDigest);
        const previous = seenPersisted.get(persistedOutputDigest) ?? 0;
        const firstFull = reservedFull.get(outputDigest) ?? 0;
        // Reserve independently for each pair of signatures. Every preceding
        // item with this persisted form competes for a copy, except those
        // that took an earlier copy of this particular full output.
        const firstPersisted =
          persisted === undefined
            ? 0
            : Math.min(persisted.length, previous - firstFull);
        if (live.markers.length > 0) {
          const candidates = [];
          if (full !== undefined)
            candidates.push({ saved: full, first: firstFull });
          if (persisted !== undefined)
            candidates.push({ saved: persisted, first: firstPersisted });
          evidence.set(index, candidates);
        }
        if (persisted !== undefined)
          seenPersisted.set(persistedOutputDigest, previous + 1);
        if (
          (full?.[firstFull]?.position ?? Infinity) <
          (persisted?.[firstPersisted]?.position ?? Infinity)
        )
          reservedFull.set(outputDigest, firstFull + 1);
      }
      // Later complete projections constrain earlier compatible copies. A
      // bound narrows the interval without assigning a live occurrence.
      let bound = after;
      for (let index = stop - 1; index >= start; index--) {
        const live = this.#liveParentItems[index]!;
        bound = Math.min(bound, live.after ?? Infinity);
        const progress = live.markers.at(-1)?.progress;
        if (live.item?.kind !== "command" || progress === undefined) {
          if (bound !== Infinity) live.after = bound;
          continue;
        }
        const candidates = evidence.get(index)!;
        let latest: SessionCompletion | undefined;
        for (const { saved, first } of candidates) {
          // The bound only moves earlier. Trim these interval-local lists
          // from the end so all remaining reservation indexes stay valid.
          while (saved.length > 0 && saved.at(-1)!.position >= bound)
            saved.pop();
          const candidate = saved.length > first ? saved.at(-1) : undefined;
          if (
            candidate !== undefined &&
            (latest === undefined || candidate.position > latest.position)
          )
            latest = candidate;
        }
        if (
          latest === undefined &&
          candidates.every(({ first }) => first === 0) &&
          bound === Infinity &&
          !isInventoryProgress(progress)
        )
          continue;
        const visible = latest?.lastCommandProgress;
        const fullProjection =
          bound !== Infinity &&
          visible !== undefined &&
          visible.markerIndex === live.markers.length - 1 &&
          progressKey(visible.update) === progressKey(progress);
        if (fullProjection) latest!.projection = live;
        live.after = Math.min(
          live.after ?? Infinity,
          fullProjection ? visible.position + 1 : bound,
        );
        // A preceding completion ends before this projection's inclusive edge.
        bound = Math.min(bound, fullProjection ? visible.position : live.after);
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
    const add = (
      index: number,
      key: string,
      queues: ProgressOccurrenceQueues,
    ) => {
      let queue = queues.get(key);
      if (queue === undefined) {
        queue = { indexes: [], next: 0 };
        queues.set(key, queue);
      }
      queue.indexes.push(index);
      this.#queueParentMatch(key);
    };
    while (this.#indexedParentCompletions < completions.length) {
      const index = this.#indexedParentCompletions++;
      const item = completions[index]!.item;
      if (item !== null)
        add(index, progressItemKey(item), this.#parentCompletionKeys);
    }
    while (this.#indexedParentItems < this.#liveParentItems.length) {
      const index = this.#indexedParentItems++;
      const item = this.#liveParentItems[index]!.item;
      if (item !== null)
        for (const key of progressItemKeys(item))
          add(index, key, this.#parentItemKeys);
    }
    while (this.#parentMatches.length > 0) {
      const index = takeFirstIndex(this.#parentMatches);
      this.#pendingParentMatches.delete(index);
      if (index < this.#matchedParentItems) continue;
      const live = this.#liveParentItems[index]!;
      if (live.item === null) continue;
      let matched: number | undefined;
      for (const key of progressItemKeys(live.item)) {
        const queue = this.#parentCompletionKeys.get(key);
        const savedIndex = queue?.indexes[queue.next];
        if (
          savedIndex !== undefined &&
          (matched === undefined || savedIndex < matched)
        )
          matched = savedIndex;
      }
      if (matched === undefined) continue;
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
        const previous = this.#liveParentItems[this.#matchedParentItems++]!;
        if (previous.position === null) {
          if (previous.item?.kind !== "command") {
            previous.after = Math.min(
              previous.after ?? Infinity,
              live.position,
            );
          }
        }
        if (previous.item !== null) {
          for (const key of progressItemKeys(previous.item))
            remove(key, this.#parentItemKeys);
          if (previous.position !== null) previous.item = null;
        }
      }
      while (this.#parentCompletionCursor <= matched) {
        const saved = completions[this.#parentCompletionCursor++]!;
        if (saved.item !== null) {
          remove(progressItemKey(saved.item), this.#parentCompletionKeys);
          if (saved.position === live.position) {
            saved.item = null;
          }
        }
      }
      for (const key of changed) this.#queueParentMatch(key);
    }
  }

  #queueParentMatch(key: string): void {
    if (!this.#parentCompletionKeys.has(key)) return;
    const queue = this.#parentItemKeys.get(key);
    const index = queue?.indexes[queue.next];
    if (index === undefined || this.#pendingParentMatches.has(index)) return;
    this.#pendingParentMatches.add(index);
    insertIndex(this.#parentMatches, index);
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
    // A matched review can corroborate an accepted inventory or admit a lost
    // inventory without assigning its command a guessed occurrence. A later
    // inventory still wins, and duplicate lossy output remains ambiguous.
    const bounded =
      position !== null &&
      (position > this.#inventoryFrontier.position ||
        (position === this.#inventoryFrontier.position &&
          ((pending.position !== null &&
            inventory.index >= this.#inventoryFrontier.markerIndex) ||
            admittedSource))) &&
      (position < live.position ||
        (pending.position !== null &&
          position === live.position &&
          inventory.index < marker.index));
    if (
      !bounded ||
      !this.#inventoryPrecedesReview(
        position!,
        pending.position === null ? 0 : inventory.index,
      )
    )
      return undefined;
    const later = this.#parentSession?.progress.findLast(
      (saved) =>
        saved.kind !== "duplicate" &&
        isInventoryProgress(saved.update) &&
        (saved.position > position! ||
          (pending.position !== null &&
            saved.position === position &&
            saved.markerIndex > inventory.index)) &&
        (saved.position < live.position! ||
          (saved.position === live.position &&
            saved.markerIndex < marker.index)) &&
        this.#parentInventoryAdmission(
          saved,
          undefined,
          {
            live: pending,
            after: {
              position: position!,
              markerIndex: inventory.index,
              order: inventory.order,
            },
          },
          inventoryWitness,
        ) !== "retained",
    );
    // Corroboration admits scope without relocating the inventory to the review.
    // Its original live order continues to participate alongside newer scopes.
    if (later === undefined && pending.position === null) {
      inventory.accepted = true;
      return undefined;
    }
    return later === undefined
      ? {
          progress: inventory.progress,
          position: pending.position!,
          markerIndex: inventory.index,
          order: inventory.order,
        }
      : {
          progress: later.update,
          position: later.position,
          markerIndex: later.markerIndex,
          order: (later.order ??= ++this.#progressOrder),
          afterLive: pending,
          source: later,
        };
  }

  #reconcileParentProgress(): ProgressOrder | undefined {
    const ready = [...this.#readyParentMarkers];
    this.#readyParentMarkers.clear();
    for (const [marker, live] of ready) {
      if (live.position !== null) {
        this.#rememberParentFact({
          progress: marker.progress,
          order: marker.order,
          position: live.position,
          markerIndex: marker.index,
          live,
        });
        if (marker.accepted)
          this.#recordParentBoundary(
            marker.progress,
            live.position,
            marker.index,
            true,
            marker.scopeFilesTotal,
            live,
          );
      }
      if (marker.accepted && live.position !== null) {
        const source = { position: live.position, markerIndex: marker.index };
        if (this.#parentProgress?.order === marker.order)
          Object.assign(this.#parentProgress, source);
        if (
          this.#displayedProgress?.owner !== "worker" &&
          this.#displayedProgress?.order === marker.order
        )
          Object.assign(this.#displayedProgress, source);
      }
    }
    if (this.#parentSession !== null)
      this.#boundParentCommands(this.#parentSession);
    const unresolvedCommand = this.#unresolvedParentCommand();
    // Source proof and its eligible review cutoff precede inventory admission.
    // A count-rejected review can invalidate a later provisional inventory.
    const sourceInventory =
      this.#recordParentSourceBoundaries(unresolvedCommand);
    let witnessParent = this.#acceptedParent;
    let inventoryWitness = this.#parentInventoryWitness();
    if (
      !this.#inventoryPrecedesReview(
        this.#inventoryFrontier.position,
        this.#inventoryFrontier.markerIndex,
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
      const corroborated = this.#corroboratedInventory(
        live,
        marker,
        inventoryWitness,
      );
      const progress = corroborated?.progress ?? marker.progress;
      if (
        marker === this.#parentInventory &&
        !marker.accepted &&
        this.#parentProgress !== null &&
        this.#parentProgress.progress.filesCompleted > 0 &&
        this.#parentIsEligible(this.#parentProgress) &&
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
          marker === acceptedInventory?.marker ||
          (marker === this.#parentInventory &&
            this.#inventoryPrecedesReview(position, marker.index, live))) &&
        (corroborated !== undefined ||
          this.#inventoryPrecedesReview(position, marker.index, live)) &&
        isInventoryProgress(progress) &&
        (position > this.#inventoryFrontier.position ||
          (position === this.#inventoryFrontier.position &&
            marker.index >= this.#inventoryFrontier.markerIndex))
      ) {
        // A saved occurrence remains authoritative when its live copy arrives
        // after polling consumed it, even if provisional coverage rejects it.
        // Inventory may precede already-admitted review even when its full live
        // marker arrives later. For lossy output, the real matched review marks
        // the scope-proof boundary; the missing inventory position stays unknown.
        this.#inventoryFrontier = corroborated ?? {
          position,
          markerIndex: marker.index,
          order: marker.order,
          progress,
          live,
        };
      }
    }
    if (
      acceptedInventory !== undefined &&
      acceptedInventory.marker === this.#parentInventory &&
      acceptedInventory.live.position === null &&
      (!this.#parentIsEligible(this.#parentProgress) ||
        this.#parentProgress.progress.filesCompleted === 0) &&
      acceptedInventory.order > (this.#parentProgress?.order ?? 0)
    ) {
      // This live inventory was accepted for deferred scope reconciliation;
      // its saved occurrence remains unknown until source matching resolves it.
      const progress = acceptedInventory.marker.progress;
      this.#acceptedParent = acceptedInventory.live;
      this.#parentProgress = {
        progress,
        order: acceptedInventory.order,
        live: acceptedInventory.live,
        markerIndex: acceptedInventory.marker.index,
      };
      this.#liveParentProgress.add(progressKey(progress));
      corrected = { ...this.#parentProgress, owner: "live" };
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
        unresolvedCommand,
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
    if (inventoryReconciled) {
      let retainedWorker: OrderedProgress | null = null;
      // Reconsider compact worker receipts under the proven inventory. Keep an
      // oversized receipt available without counting it as reviewed coverage.
      for (const {
        source: session,
      } of this.#reportedSessionPositions.values()) {
        if (session.threadId === null || session.threadId === this.#threadId)
          continue;
        for (const [total, pending] of session.pendingWorkerProgress) {
          const progress = pending.progress;
          if (
            total > this.#expectedFilesTotal! ||
            (session.filesTotal !== null && total !== session.filesTotal) ||
            progress.filesCompleted < session.filesCompleted
          )
            continue;
          session.filesTotal = total;
          session.filesCompleted = progress.filesCompleted;
          const latest = session.latestWorkerProgress;
          if (
            latest === null ||
            progress.filesCompleted > latest.progress.filesCompleted ||
            pending.order > latest.order
          )
            session.latestWorkerProgress = pending;
          session.pendingWorkerProgress.delete(total);
          if (corrected === null || pending.order > corrected.order)
            corrected = { ...pending, owner: "worker" };
        }
        if (
          session.filesTotal !== null &&
          session.filesTotal <= this.#expectedFilesTotal!
        ) {
          this.#workerProgress.set(session.threadId, session.filesCompleted);
          const latest = session.latestWorkerProgress;
          if (
            latest !== null &&
            (retainedWorker === null || latest.order > retainedWorker.order)
          )
            retainedWorker = latest;
          if (
            parentIneligible &&
            latest !== null &&
            (corrected === null || latest.order > corrected.order)
          )
            corrected = { ...latest, owner: "worker" };
        } else this.#workerProgress.delete(session.threadId);
      }
      const parentCount = this.#parentIsEligible(this.#parentProgress)
        ? this.#parentProgress.progress.filesCompleted
        : 0;
      // Project the phase from the greatest eligible coverage. A zero-count
      // inventory establishes scope but cannot mask restored worker progress.
      const workerCoverage = Math.min(
        this.#expectedFilesTotal!,
        this.#workerProgress.values().reduce((sum, count) => sum + count, 0),
      );
      if (
        retainedWorker !== null &&
        workerCoverage > parentCount &&
        (corrected === null ||
          (corrected.owner !== "worker" &&
            workerCoverage > corrected.progress.filesCompleted))
      )
        corrected = { ...retainedWorker, owner: "worker" };
      this.#highestFilesCompleted = Math.max(parentCount, workerCoverage);
      if (this.#parentSession !== null) {
        this.#parentSession.filesCompleted = parentCount;
        this.#parentSession.filesTotal = this.#expectedFilesTotal!;
      }
    }
    const workerCoverage = Math.min(
      this.#expectedFilesTotal ?? Number.MAX_SAFE_INTEGER,
      this.#workerProgress.values().reduce((sum, count) => sum + count, 0),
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
        const candidate: OrderedProgress & { owner: "live" } = {
          progress,
          order: marker.order,
          live: currentCompletion,
          markerIndex: marker.index,
          owner: "live",
        };
        if (
          marker.accepted ||
          !this.#parentSourceIsEligible(candidate) ||
          // Inventory has its own admission path. A rejected inventory cannot
          // become a phase merely because coverage later falls to zero.
          isInventoryProgress(progress) ||
          progress.filesTotal >
            (this.#expectedFilesTotal ?? Number.MAX_SAFE_INTEGER) ||
          progress.filesCompleted < this.#highestFilesCompleted ||
          (this.#parentProgress !== null &&
            compareProgressOrder(candidate, this.#parentProgress) < 0)
        )
          continue;
        marker.accepted = true;
        this.#acceptedParent = currentCompletion;
        this.#recordParentBoundary(
          progress,
          undefined,
          marker.index,
          true,
          undefined,
          currentCompletion,
        );
        this.#parentProgress = candidate;
        this.#liveParentProgress.add(progressKey(progress));
        this.#highestFilesCompleted = progress.filesCompleted;
        const correctedCoverage =
          corrected?.owner === "worker"
            ? workerCoverage
            : (corrected?.progress.filesCompleted ?? -1);
        if (
          progress.filesCompleted > correctedCoverage ||
          (progress.filesCompleted === correctedCoverage &&
            corrected !== null &&
            compareProgressOrder(candidate, corrected) > 0)
        )
          corrected = candidate;
      }
    }
    for (const [marker, live] of ready) {
      const position = live.position;
      const progress = marker.progress;
      const deferredCoverage =
        !marker.accepted &&
        progress.filesCompleted > this.#highestFilesCompleted;
      if (
        position === null ||
        (!deferredCoverage &&
          !this.#afterParentFrontier(position, marker.index) &&
          !(
            inventoryChanged &&
            marker === this.#parentInventory &&
            position === this.#parentFrontier.position &&
            marker.index === this.#parentFrontier.markerIndex
          ))
      )
        continue;
      const candidate: OrderedProgress & { owner: "live" } = {
        progress,
        order: marker.order,
        position,
        markerIndex: marker.index,
        live,
        owner: "live",
      };
      const selectedCoverage =
        corrected?.owner === "worker"
          ? workerCoverage
          : (corrected?.progress.filesCompleted ?? -1);
      // Do not let a newer, lower-coverage worker candidate mask a valid parent
      // correction before the final display guards can consider it.
      const preferCandidate =
        corrected === null ||
        progress.filesCompleted > selectedCoverage ||
        (progress.filesCompleted === selectedCoverage &&
          compareProgressOrder(candidate, corrected) > 0);
      if (!marker.accepted) {
        if (
          (this.#expectedFilesTotal !== undefined &&
            progress.filesTotal > this.#expectedFilesTotal) ||
          progress.filesTotal >
            (marker.scopeFilesTotal ?? Number.MAX_SAFE_INTEGER) ||
          progress.filesCompleted < this.#highestFilesCompleted ||
          (isInventoryProgress(progress) &&
            !this.#inventoryPrecedesReview(position, marker.index, live))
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
          this.#parentProgress = {
            progress,
            order: marker.order,
            position,
            markerIndex: marker.index,
            live,
          };
        this.#recordParentBoundary(
          progress,
          position,
          marker.index,
          false,
          marker.scopeFilesTotal,
        );
        this.#liveParentProgress.add(progressKey(progress));
        this.#highestFilesCompleted = progress.filesCompleted;
        if (preferCandidate) corrected = candidate;
      } else if (
        this.#parentIsEligible(candidate) &&
        this.#displayedProgress?.owner === "parent" &&
        compareProgressOrder(candidate, this.#displayedProgress) > 0 &&
        preferCandidate
      ) {
        corrected = candidate;
      }
      this.#advanceParentFrontier(position, marker.index);
    }
    if (witnessParent !== this.#acceptedParent)
      inventoryWitness = this.#parentInventoryWitness();
    // Parent facts outlive display admission and queue draining. Preserve the
    // greatest eligible coverage for each original inventory, then source order.
    let eligible = this.#parentIsEligible(this.#parentProgress)
      ? this.#parentProgress
      : null;
    for (const candidate of [
      ...this.#parentFacts.values(),
      ...(inventory === undefined ? [] : [inventory]),
    ]) {
      // Apply eligible preceding inventories before promoting a retained phase.
      // Retained copies and unresolved alternatives are not unapplied work.
      if (
        this.#parentSession?.progress.some((saved) => {
          const admission = this.#parentInventoryAdmission(
            saved,
            unresolvedCommand,
            undefined,
            inventoryWitness,
          );
          return (
            (admission === "current" || admission === "proven") &&
            (saved.position < candidate.position! ||
              (saved.position === candidate.position &&
                saved.markerIndex < candidate.markerIndex!))
          );
        })
      )
        continue;
      if (
        !this.#parentIsEligible(candidate) ||
        candidate.progress.filesCompleted < workerCoverage
      )
        continue;
      if (
        eligible === null ||
        candidate.progress.filesCompleted > eligible.progress.filesCompleted ||
        (candidate.progress.filesCompleted ===
          eligible.progress.filesCompleted &&
          compareProgressOrder(candidate, eligible) > 0)
      )
        eligible = candidate;
    }
    if (eligible !== null) {
      this.#parentProgress = eligible;
      this.#advanceParentFrontier(eligible.position!, eligible.markerIndex!);
      this.#recordParentBoundary(
        eligible.progress,
        eligible.position!,
        eligible.markerIndex!,
        false,
        eligible.source?.scopeFilesTotal ??
          eligible.live?.markers[eligible.markerIndex ?? 0]?.scopeFilesTotal,
        eligible.live,
      );
      this.#highestFilesCompleted = Math.max(
        workerCoverage,
        eligible.progress.filesCompleted,
      );
      if (this.#parentSession !== null) {
        this.#parentSession.filesCompleted = eligible.progress.filesCompleted;
        this.#parentSession.filesTotal =
          this.#expectedFilesTotal ?? eligible.progress.filesTotal;
      }
      const correctedCoverage =
        corrected?.owner === "worker"
          ? workerCoverage
          : (corrected?.progress.filesCompleted ?? -1);
      if (
        corrected === null ||
        eligible.progress.filesCompleted > correctedCoverage ||
        (eligible.progress.filesCompleted === correctedCoverage &&
          compareProgressOrder(eligible, corrected) > 0)
      )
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
    const replacePhase =
      corrected !== null &&
      correctedCoverage >= this.#highestFilesCompleted &&
      (displayed === null ||
        displayedParentIneligible ||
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
      update: progress,
      owner: displaySource?.owner ?? "live",
      order: displaySource?.order ?? 0,
      live: displaySource?.live,
      source: displaySource?.source,
      markerIndex: displaySource?.markerIndex,
      ...(displaySource?.position === undefined
        ? {}
        : {
            position: displaySource.position,
          }),
    };
    if (duplicate) return inventoryWitness;
    this.#options.onProgress?.(progress, {
      reconciled: true,
      ...(displaySource?.owner === "worker" ? { worker: true } : {}),
      // Recovered prefix scope can invalidate coverage even when a later
      // inventory restores the same total. Synchronize the API's count too.
      ...(inventoryReconciled ? { inventory: true } : {}),
    });
    return inventoryWitness;
  }

  #savedParentProgressIsCurrent(saved: SessionProgress): boolean {
    if (!this.#afterParentFrontier(saved.position, saved.markerIndex))
      return false;
    // An outer tool result has its own completion order. Native output does not
    // identify whether its text was copied from a nested command or emitted
    // directly, so text equality and call-start time cannot establish a copy.
    // Treat it as a receipt; a copied truncated preview can consequently hide
    // omitted same-count phases from its earlier command. This is best effort.
    if (saved.kind === "receipt") return true;
    const live = this.#acceptedParent;
    if (live === null) return true;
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

  public recordUsage(usage: unknown, threadId = this.#threadId): void {
    const normalized = tokenUsage(usage);
    if (threadId !== null) {
      const previous = this.#receipts.get(threadId);
      if (
        previous == null ||
        (normalized !== null &&
          normalized.total_tokens >= previous.total_tokens)
      ) {
        this.#receipts.set(threadId, normalized);
      }
    }
  }

  public start(threadId: string): void {
    if (this.#threadId !== null) return;
    this.#threadId = threadId;
    if (
      this.#options.maxCostUsd === undefined &&
      this.#options.onCost === undefined &&
      this.#options.onCostLowerBound === undefined &&
      this.#options.onUsage === undefined &&
      this.#options.onMeasurement === undefined &&
      this.#options.onUsageObservation === undefined &&
      this.#options.onActivity === undefined &&
      this.#options.onProgress === undefined &&
      this.#options.onSessionEvent === undefined &&
      this.#options.onWorkerEvent === undefined
    ) {
      return;
    }
    let polling = false;
    let rerun = false;
    const poll = () => {
      if (polling) {
        rerun = true;
        return;
      }
      polling = true;
      void this.refresh(true)
        .catch((error: unknown) => {
          this.#options.onError?.(error);
        })
        .finally(() => {
          polling = false;
          if (rerun && this.#timer !== null) {
            rerun = false;
            poll();
          }
        });
    };
    this.#timer = setInterval(poll, COST_POLL_INTERVAL_MS);
    this.#timer.unref();
    poll();
  }

  public async refresh(
    polling = false,
    forceAttribution = false,
  ): Promise<ScanCostSnapshot> {
    const update = this.#pending.then(async () => {
      try {
        await this.#refreshUsage(polling, forceAttribution);
      } catch (error) {
        const previous = this.#snapshot.measurement;
        this.#setSnapshot(
          previous.usage,
          previous.cost,
          false,
          previous.threadCount,
          Math.max(1, previous.missingThreadCount),
          previous,
        );
        throw error;
      }
    });
    this.#pending = update.catch(() => {});
    await update;
    return this.#snapshot;
  }

  async #refreshUsage(
    polling: boolean,
    forceAttribution: boolean,
  ): Promise<void> {
    const { readBudgetUsage } = this.#options;
    if (readBudgetUsage === undefined) {
      await this.#readSessions(false, forceAttribution);
      return;
    }
    if (this.#threadId === null) return;
    // Read fresh indexed usage when stopping, even just after a live poll.
    let measured;
    if (!polling || performance.now() - this.#lastBudgetPoll >= 1_000) {
      measured = await readBudgetUsage(this.#threadId);
      this.#lastBudgetPoll = performance.now();
      this.#indexedUsageUnavailable = measured.usage === null;
    }
    if (
      this.#readAttribution ||
      this.#options.onActivity ||
      this.#options.onProgress ||
      this.#options.onWorkerEvent ||
      this.#options.onCostLowerBound ||
      this.#options.onSessionEvent ||
      this.#options.onUsageObservation
    ) {
      try {
        if (
          await this.#readSessions(
            this.#indexedUsageUnavailable,
            forceAttribution,
          )
        )
          return;
      } catch (error) {
        // When the index is absent, attributed logs are the source for this
        // budget. Losing an owned archive must stop work before replay.
        if (this.#indexedUsageUnavailable && this.#attribution !== null)
          throw error;
        this.#options.onObservationError?.(error);
      }
    }
    if (measured === undefined) return;
    this.#updateCost(
      measured.usage,
      measured.complete,
      measured.threadCount ?? (measured.usage === null ? 0 : 1),
      measured.missingThreadCount ??
        (measured.complete || measured.warnings?.length ? 0 : 1),
      measured,
    );
  }

  public async stop(fallbackUsage?: unknown): Promise<ScanCostSnapshot> {
    clearInterval(this.#timer ?? undefined);
    this.#timer = null;
    if (fallbackUsage !== undefined) this.recordUsage(fallbackUsage);
    try {
      await this.refresh(false, true);
    } finally {
      this.#observingWorkers = false;
    }
    if (
      this.#attribution !== null ||
      this.#options.readBudgetUsage ||
      this.#receipts.size > 0 ||
      this.#snapshot.measurement.usage !== null ||
      this.#snapshot.measurement.missingThreadCount > 0
    )
      return this.#snapshot;
    const cost = estimateScanCost(
      this.#options.model,
      fallbackUsage,
      this.#options.pricingContext,
    );
    const usage = tokenUsage(fallbackUsage);
    this.#setSnapshot(usage, cost, usage !== null, usage === null ? 0 : 1, 0);
    this.#reportUsage(usage);
    this.#reportCost(cost, usage);
    return this.#snapshot;
  }

  async #readSessions(
    allowRecoveredUsage: boolean,
    forceAttribution: boolean,
  ): Promise<boolean> {
    if (this.#threadId === null) return false;
    const observeUsage = this.#options.onUsageObservation !== undefined;
    let recordedAttribution = this.#attribution;
    if (this.#readAttribution) {
      const record = await this.#readAttribution(forceAttribution);
      recordedAttribution = record ?? null;
      const dedicated =
        record?.owner.threadId != null &&
        record.executionThreadIds.includes(record.owner.threadId);
      const attribution =
        record == null ||
        (record.legacy && !(this.#options.readBudgetUsage && dedicated))
          ? null
          : record;
      if (
        attribution &&
        (!this.#attribution ||
          attribution.workerCodexHome !== this.#attribution.workerCodexHome ||
          attribution.completedAt !== this.#attribution.completedAt)
      )
        this.#sessions.clear();
      this.#attribution = attribution;
    }
    const repository =
      this.#options.onActivity === undefined
        ? undefined
        : this.#options.repository;
    const collectionErrors: unknown[] = [];
    const progressThread =
      this.#options.onProgress === undefined ? undefined : this.#threadId;
    const observeHealthySessions =
      this.#options.maxCostUsd === undefined &&
      (this.#options.onActivity !== undefined ||
        this.#options.onProgress !== undefined ||
        this.#options.onSessionEvent !== undefined ||
        this.#options.onWorkerEvent !== undefined);
    const unreadable = new Map<SessionUsage, unknown>();
    const unidentifiedArchives = new Map<string, unknown>();
    let blockingReadError: unknown;
    const homes = new Set([this.#options.codexHome]);
    if (this.#options.scanDirectory !== undefined) {
      const home = await recordedScanCodexHome(
        this.#options.scanDirectory,
        recordedAttribution,
      );
      if (home !== undefined) homes.add(home);
    }

    const directories = new Set<string>();
    for (const home of homes) {
      directories: for (const directory of ["sessions", "archived_sessions"]) {
        try {
          const requested = join(home, directory);
          const location = await realpath(requested).catch((error: unknown) => {
            if (!isMissingFile(error)) throw error;
            return requested;
          });
          if (directories.has(location)) continue;
          directories.add(location);
          for await (const path of sessionFiles(location, true)) {
            let session = this.#sessions.get(path);
            if (session === undefined) {
              session = createSessionUsage(observeUsage);
              this.#sessions.set(path, session);
            }
            try {
              await readSessionUsage(
                path,
                session,
                repository,
                this.#attribution,
                progressThread,
                undefined,
                true,
              );
            } catch (error) {
              if (session.threadId !== null) unreadable.set(session, error);
              else if (
                isRecord(error) &&
                typeof error["syscall"] === "string"
              ) {
                blockingReadError ??= error;
                if (!observeHealthySessions || !isBlockedLogRead(error))
                  break directories;
              } else if (
                directory !== "archived_sessions" ||
                !path.endsWith(".zst")
              ) {
                collectionErrors.push(error);
              } else if (this.#readAttribution) {
                unidentifiedArchives.set(path, error);
              }
            }
          }
        } catch (error) {
          // Retain the blocking read if traversal also stops on a later entry.
          if (blockingReadError === undefined) collectionErrors.push(error);
        }
      }
    }

    const workerReceipts = await readWorkerReceipts(
      this.#options.workerReceipts,
      this.#workerReceipts,
    );
    collectionErrors.push(...workerReceipts.errors);
    // Comparisons have protected per-scan receipts but no discovery-worker row.
    const attribution =
      this.#attribution && workerReceipts.comparisons.size > 0
        ? {
            ...this.#attribution,
            executionThreadIds: [
              ...this.#attribution.executionThreadIds,
              ...workerReceipts.comparisons,
            ],
          }
        : this.#attribution;
    const included = attribution
      ? attributedScanThreads(this.#sessions.values(), attribution)
      : new Set([
          this.#threadId,
          ...this.#receipts.keys(),
          ...workerReceipts.usages.keys(),
        ]);
    if (!this.#attribution && this.#options.scanDirectory !== undefined) {
      const scanStartedAt =
        [...this.#sessions.values()].find(
          (session) => session.threadId === this.#threadId,
        )?.startedAt ?? null;
      for (const session of this.#sessions.values()) {
        if (
          session.threadId === null ||
          session.parentThreadId !== null ||
          session.workingDirectory === null ||
          scanStartedAt === null ||
          session.startedAt === null ||
          session.startedAt < scanStartedAt
        ) {
          continue;
        }
        if (
          isScanArtifactDirectory(
            this.#options.scanDirectory,
            session.workingDirectory,
          )
        ) {
          included.add(session.threadId);
        }
      }
    }
    let changed = this.#attribution === null;
    while (changed) {
      const previousSize = included.size;
      for (const session of this.#sessions.values()) {
        if (
          session.threadId !== null &&
          session.parentThreadId !== null &&
          included.has(session.parentThreadId)
        ) {
          included.add(session.threadId);
        }
      }
      changed = included.size !== previousSize;
    }
    for (const [path, error] of unidentifiedArchives) {
      const threadId = compressedSessionThreadId(path);
      // A decoded counterpart can identify an unrelated rollout. A filename
      // alone cannot rule out an undiscovered descendant of a recovered worker.
      if (
        threadId === null ||
        included.has(threadId) ||
        !this.#sessions
          .values()
          .some((session) => session.threadId === threadId)
      ) {
        collectionErrors.push(error);
      }
    }
    for (const [session, error] of unreadable) {
      if (session.threadId !== null && included.has(session.threadId)) {
        if (isBlockedLogRead(error)) blockingReadError ??= error;
        else collectionErrors.push(error);
      }
    }
    if (blockingReadError !== undefined)
      collectionErrors.unshift(blockingReadError);

    const usages = new Map<string, ScanTokenUsage | null>(
      [...included].map((threadId) => [
        threadId,
        attribution && !attribution.executionThreadIds.includes(threadId)
          ? null
          : (this.#receipts.get(threadId) ?? null),
      ]),
    );
    for (const [threadId, receipt] of workerReceipts.usages) {
      if (attribution && !attribution.executionThreadIds.includes(threadId))
        continue;
      const current = usages.get(threadId);
      if (
        receipt !== null &&
        receipt.total_tokens > (current?.total_tokens ?? -1)
      )
        usages.set(threadId, receipt);
    }
    // SDK totals retain measured usage when a rollout is unavailable.
    // Native rollouts also establish descendant coverage.
    const incomplete = new Set(workerReceipts.usages.keys());
    const usageSessions = new Map<string, SessionUsage>();
    let interrupted = false;
    for (const [path, tracked] of this.#sessions) {
      const threadId = tracked.threadId;
      if (threadId === null || !included.has(threadId)) continue;
      let session = tracked;
      const observe =
        !unreadable.has(tracked) &&
        (blockingReadError === undefined || observeHealthySessions);
      if (observe && path.endsWith(".zst") && tracked.compressedSize === null) {
        // The metadata pass associates this archive with the scan. A full read
        // starts at the beginning, including when retrying a partial decode.
        const archive: SessionUsage = createSessionUsage(observeUsage);
        if (this.#options.onSessionEvent !== undefined) archive.events = [];
        try {
          await readSessionUsage(
            path,
            archive,
            repository,
            this.#attribution,
            progressThread,
          );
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
        const replay: SessionUsage = createSessionUsage(false);
        replay.events = [];
        try {
          // Replay raw events only through the tracked snapshot. Keep its progress,
          // usage and decoder so a failed read cannot replace authoritative state.
          await readSessionUsage(
            path,
            replay,
            undefined,
            this.#attribution,
            undefined,
            session.offset,
          );
          if (replay.offset === session.offset) {
            session.events = replay.events;
            if (this.#timer === null)
              await readSessionUsage(
                path,
                session,
                repository,
                this.#attribution,
                progressThread,
                "file-size",
              );
          }
        } catch (error) {
          collectionErrors.push(error);
        }
      }
      interrupted ||= session.interrupted;
      // Choose one copy using both receipts and cumulative lower bounds.
      // Equal totals can still precede later corrections in the full log.
      const previous = usageSessions.get(threadId);
      const total = sessionUsageTotal(session);
      const previousTotal = previous ? sessionUsageTotal(previous) : -1;
      if (
        previous === undefined ||
        total > previousTotal ||
        (total === previousTotal &&
          (session.eventPosition > previous.eventPosition ||
            (session.eventPosition === previous.eventPosition &&
              session.pendingLine.length === 0 &&
              previous.pendingLine.length > 0)))
      ) {
        usageSessions.set(threadId, session);
      }
      if (!observe) continue;
      let worker: number | undefined;
      if (threadId !== this.#threadId) {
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
      if (worker !== undefined) {
        for (const { position, value: activity } of session.activities.splice(
          0,
        )) {
          if (position <= reported.activities) continue;
          this.#options.onActivity?.({
            ...activity,
            id: `${threadId}:${activity.id}`,
            worker,
          });
        }
        reported.activities = Math.max(
          reported.activities,
          session.eventPosition,
        );
      }
      if (session === reported.source || session.position > reported.progress) {
        if (session !== reported.source) {
          // An archive can continue an existing rollout. Keep admitted marker
          // state and process only the suffix unique to this copy.
          const prior = reported.source;
          session.progress = prior.progress
            .filter((marker) => marker.position <= reported.progress)
            .concat(
              session.progress.filter(
                (marker) => marker.position > reported.progress,
              ),
            );
          session.completions = prior.completions
            .filter((completion) => completion.position <= reported.progress)
            .concat(
              session.completions.filter(
                (completion) => completion.position > reported.progress,
              ),
            );
          session.latestWorkerProgress = prior.latestWorkerProgress;
          session.pendingWorkerProgress = prior.pendingWorkerProgress;
          session.filesCompleted = prior.filesCompleted;
          session.filesTotal = prior.filesTotal;
          reported.source = session;
        }
        reported.progress = session.position;
        let unresolvedCommand: UnresolvedParentCommand | undefined;
        let inventoryWitness: ProgressOrder | undefined;
        if (threadId === this.#threadId) {
          this.#parentSession = session;
          for (const saved of session.progress)
            if (saved.order !== undefined && saved.kind !== "duplicate")
              this.#rememberParentFact(savedProgress(saved));
          this.#matchParentCompletions();
          inventoryWitness = this.#reconcileParentProgress();
          unresolvedCommand = this.#unresolvedParentCommand();
        }
        const reviewWasUnpositioned =
          this.#parentInventoryBoundary?.reviewed !== true;
        this.#reportSessionProgress(
          session,
          threadId === this.#threadId,
          unresolvedCommand,
          inventoryWitness,
        );
        // Fresh saved facts are observed at their source-loop position, so initial
        // inventory notifications keep their order. Recover after the batch too:
        // a later accepted parent may have hidden an eligible earlier receipt.
        if (threadId === this.#threadId) {
          // A newly admitted review locates inventories parked earlier in this
          // batch. Reconsider them before the final refresh returns.
          if (
            reviewWasUnpositioned &&
            this.#parentInventoryBoundary?.reviewed === true
          )
            this.#reportSessionProgress(
              session,
              true,
              unresolvedCommand,
              inventoryWitness,
            );
          this.#reconcileParentProgress();
        }
      }
      this.#reportedSessionPositions.set(eventStream, reported);
    }
    // A native copy with at least the protected receipt's total confirms its coverage.
    for (const [id, session] of usageSessions) {
      if (
        session.usage !== null &&
        session.usage.total_tokens >=
          (workerReceipts.usages.get(id)?.total_tokens ?? 0)
      )
        incomplete.delete(id);
    }
    const unconfirmedWorkerReceipt =
      incomplete.size > 0 || workerReceipts.unknownAttempts > 0;
    for (const [threadId, session] of usageSessions) {
      if (
        session.counterUsage &&
        session.counterUsage.total_tokens >
          (usages.get(threadId)?.total_tokens ?? -1)
      ) {
        usages.set(threadId, session.counterUsage);
      }
      const receipt = usages.get(threadId);
      // A discovered thread without a receipt has unknown usage, not zero.
      // Retain it so a parent-only subtotal cannot appear to be complete.
      if (receipt === undefined) usages.set(threadId, null);
      if (
        session.usage !== null &&
        (session.usage.total_tokens > (receipt?.total_tokens ?? -1) ||
          (session.usage.total_tokens === receipt?.total_tokens &&
            (receipt === session.counterUsage ||
              receipt.cache_write_input_tokens_reported === false ||
              // A full rollout may correct cache reads without changing the
              // SDK's explicitly reported writes or the billed token totals.
              (receipt === this.#receipts.get(threadId) &&
                session.usage.input_tokens === receipt.input_tokens &&
                session.usage.cached_input_tokens >
                  receipt.cached_input_tokens &&
                session.usage.cache_write_input_tokens_reported !== false &&
                session.usage.cache_write_input_tokens ===
                  receipt.cache_write_input_tokens))))
      ) {
        usages.set(threadId, session.usage);
      }
      if (!usages.has(threadId)) usages.set(threadId, null);
      let selected = usages.get(threadId);
      const counter = session.counterUsage;
      if (selected && counter)
        selected = addTokenUsage(
          selected,
          tokenUsageRemainder(counter, selected),
        );
      if (selected && session.usage) {
        const remainder = tokenUsageRemainder(selected, session.usage);
        if (remainder.total_tokens > 0) {
          usages.set(threadId, addTokenUsage(session.usage, remainder));
          if (
            session.responseTurns.size > 0 &&
            remainder.total_tokens > session.confirmedLegacyPrefix
          )
            incomplete.add(threadId);
        }
      }
      if (
        session.regressedTurns.size > 0 ||
        session.incompleteResponseEpoch ||
        missingResponseTokens(session)
      )
        incomplete.add(threadId);
      if (session.pendingLine.length > 0 && !this.#receipts.get(threadId))
        incomplete.add(threadId);
    }
    let usage: ScanTokenUsage | null = null;
    let missingThreadCount = workerReceipts.unknownAttempts;
    let threadCount = 0;
    for (const [threadId, value] of usages) {
      if (value === null) {
        missingThreadCount += 1;
        continue;
      }
      threadCount += 1;
      if (incomplete.has(threadId)) missingThreadCount += 1;
      usage = addTokenUsage(usage, value);
    }
    if (collectionErrors.length > 0)
      missingThreadCount = Math.max(1, missingThreadCount);
    const complete = missingThreadCount === 0 && usage !== null && !interrupted;
    if (observeUsage) this.#reportUsageObservation(usages, complete);
    if (
      this.#options.readBudgetUsage &&
      this.#options.onCostLowerBound &&
      collectionErrors.length === 0
    ) {
      // Indexed usage owns the published total. Enforce a separately observed
      // native floor only for registered threads and their attributable events.
      const modelTotals = new Map<string, ScanTokenUsage>();
      for (const [id, session] of usageSessions) {
        if (
          this.#attribution === null &&
          id !== this.#threadId &&
          !this.#receipts.has(id) &&
          !workerReceipts.usages.has(id)
        )
          continue;
        const value = usages.get(id);
        const counterModels =
          value && reconcileModelUsage(value, session.counterModelUsage);
        const receiptModels =
          value && reconcileModelUsage(value, session.modelUsage);
        const counterCost = this.#priceObservedModels(
          counterModels ?? undefined,
        );
        const receiptCost = this.#priceObservedModels(
          receiptModels ?? undefined,
        );
        const selected =
          counterCost !== null &&
          counterCost.estimatedUsd > (receiptCost?.estimatedUsd ?? -1)
            ? counterModels
            : receiptModels;
        for (const [model, tokens] of selected ?? []) {
          if (model !== null)
            modelTotals.set(
              model,
              addTokenUsage(modelTotals.get(model) ?? null, tokens),
            );
        }
      }
      const lowerBound = this.#priceObservedModels(modelTotals);
      if (lowerBound !== null) this.#notifyCostLowerBound(lowerBound);
    }
    const recoveredUsage =
      allowRecoveredUsage && this.#attribution !== null && usage !== null;
    if (this.#options.readBudgetUsage === undefined || recoveredUsage) {
      const modelUsage = new Map<string | null, ScanTokenUsage>();
      const liveModelUsage = new Map<string | null, ScanTokenUsage>();
      let observedModel = false;
      for (const [threadId, value] of usages) {
        if (value === null) continue;
        const session = usageSessions.get(threadId);
        for (const [model, tokens] of reconcileModelUsage(
          value,
          session?.modelUsage,
        ) ?? []) {
          if (model !== null) observedModel = true;
          modelUsage.set(
            model,
            addTokenUsage(modelUsage.get(model) ?? null, tokens),
          );
        }
        const remainder = session?.usage
          ? subtractTokenUsage(value, session.usage)
          : value;
        if (remainder !== null && remainder.total_tokens > 0) {
          const model =
            (this.#attribution && threadId !== this.#threadId) ||
            (session?.modelUsage.size ?? 0) > 0
              ? null
              : (session?.model ??
                (threadId === this.#threadId ? this.#options.model : null));
          modelUsage.set(
            model,
            addTokenUsage(modelUsage.get(model) ?? null, remainder),
          );
        }
        const live =
          (session?.counterUsage?.total_tokens ?? -1) >
          (session?.usage?.total_tokens ?? -1);
        const liveModels = reconcileModelUsage(
          value,
          live ? session?.counterModelUsage : session?.modelUsage,
        );
        let liveTokens: ScanTokenUsage | null = null;
        for (const [model, tokens] of liveModels ?? []) {
          liveModelUsage.set(
            model,
            addTokenUsage(liveModelUsage.get(model) ?? null, tokens),
          );
          liveTokens = addTokenUsage(liveTokens, tokens);
        }
        // Native cumulative totals can exceed the history with a known model.
        // Keep that history priced and represent only the unassigned remainder.
        const liveRemainder = liveTokens
          ? subtractTokenUsage(value, liveTokens)
          : value;
        if (liveRemainder !== null && liveRemainder.total_tokens > 0)
          liveModelUsage.set(
            null,
            addTokenUsage(liveModelUsage.get(null) ?? null, liveRemainder),
          );
      }
      const reconciled =
        usage !== null && (observedModel || this.#attribution !== null)
          ? {
              ...usage,
              modelUsage: [...modelUsage].map(([model, tokens]) => ({
                model,
                ...tokens,
              })),
            }
          : usage;
      const measured =
        reconciled && !complete
          ? { ...reconciled, coverage: "partial" }
          : reconciled;
      this.#updateCost(
        measured,
        complete,
        threadCount,
        missingThreadCount,
        {
          ...(interrupted && { warnings: ["turn_interrupted"] }),
          coverageScope:
            collectionErrors.length === 0
              ? [
                  ...[...included].map((id) => `thread:${id}`),
                  ...[...workerReceipts.attemptIds].map(
                    (id) => `worker-attempt:${id}`,
                  ),
                ].sort()
              : undefined,
        },
        // A blocking read leaves a native-only subtotal unconfirmed until the retry.
        blockingReadError === undefined ||
          this.#receipts.size > 0 ||
          workerReceipts.usages.size > 0,
        {
          ...usage,
          modelUsage: [...liveModelUsage].map(([model, tokens]) => ({
            model,
            ...tokens,
          })),
        },
        !unconfirmedWorkerReceipt &&
          collectionErrors.length === 0 &&
          (this.#attribution !== null || threadCount === usages.size),
      );
    }
    // Preserve measured usage and every diagnostic when several logs fail together.
    if (collectionErrors.length === 1) throw collectionErrors[0];
    if (collectionErrors.length > 1)
      throw new AggregateError(
        collectionErrors,
        collectionErrors.map(errorMessage).join("\n"),
      );
    return recoveredUsage;
  }

  #updateCost(
    usage: ScanTokenUsage | null,
    complete: boolean,
    threadCount: number,
    missingThreadCount: number,
    details?: Pick<ScanUsageMeasurement, "coverageScope" | "warnings">,
    reportCost = true,
    liveUsage?: unknown,
    retainPartial = false,
  ): void {
    const cost = estimateScanCost(
      this.#options.model,
      usage,
      this.#options.pricingContext,
    );
    this.#setSnapshot(
      usage,
      cost,
      complete,
      threadCount,
      missingThreadCount,
      details,
      retainPartial,
    );
    if (complete || retainPartial) this.#reportUsage(usage);
    if (reportCost) this.#reportCost(cost, usage, liveUsage, complete);
  }

  #setSnapshot(
    usage: ScanTokenUsage | null,
    cost: ScanCost | null,
    complete: boolean,
    threadCount: number,
    missingThreadCount: number,
    details?: Pick<ScanUsageMeasurement, "coverageScope" | "warnings">,
    retainPartial = false,
  ): void {
    const data = {
      usage,
      cost,
      coverage:
        usage === null ? "unavailable" : complete ? "complete" : "partial",
      threadCount,
      missingThreadCount,
      ...(details?.coverageScope === undefined
        ? {}
        : { coverageScope: details.coverageScope }),
      ...(details?.warnings === undefined
        ? {}
        : { warnings: details.warnings }),
    } as const;
    const measurement = { ...data, observedAt: new Date().toISOString() };
    this.#snapshot = {
      usage: complete || retainPartial ? usage : null,
      cost: complete || retainPartial ? cost : null,
      measurement,
    };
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
    if (
      !complete &&
      this.#lastUsage !== null &&
      [...usages.values()].includes(null)
    ) {
      // Keep the last complete total's time while a worker is unmeasured.
      tokensUpdatedAt = this.#lastObservation?.tokensUpdatedAt ?? null;
    } else {
      for (const [id, usage] of usages) {
        if ((usage?.total_tokens ?? 0) > 0 && !timed.has(id)) {
          // A newer SDK fallback can supersede its thread's timestamped rollout receipt.
          tokensUpdatedAt = null;
          break;
        }
      }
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
    command?: UnresolvedParentCommand,
    corroboration?: { live: StreamedProgressItem; after: ProgressOrder },
    inventoryWitness?: ProgressOrder,
  ): "current" | "proven" | "retained" | undefined {
    if (!isInventoryProgress(saved.update)) return undefined;
    const newer =
      saved.position > this.#inventoryFrontier.position ||
      (saved.position === this.#inventoryFrontier.position &&
        saved.markerIndex > this.#inventoryFrontier.markerIndex);
    if (saved.kind === "duplicate" || !newer) return "retained";
    if (
      !this.#inventoryPrecedesReview(
        saved.position,
        saved.markerIndex,
        saved.projection,
        saved,
      )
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
      this.#precedesParentBoundary(saved.position, saved.markerIndex) &&
      (this.#parentInventoryBoundary?.reviewed === true ||
        !this.#parentIsEligible(this.#parentProgress) ||
        this.#parentProgress.progress.filesCompleted === 0 ||
        (inventoryWitness !== undefined &&
          (compareSourceOrder(source, inventoryWitness) ?? 0) < 0)) &&
      relation >= 0
    )
      return "proven";
    if (
      (this.#parentIsEligible(this.#parentProgress) &&
        this.#parentProgress.progress.filesCompleted > 0) ||
      !this.#savedParentProgressIsCurrent(saved) ||
      (command !== undefined &&
        command.live === this.#acceptedParent &&
        command.live.position === null &&
        this.#parentProgress !== null &&
        saved.position < command.after &&
        this.#afterParentFrontier(saved.position, saved.markerIndex))
    )
      return "retained";
    return "current";
  }

  #reportSessionProgress(
    session: SessionUsage,
    parent: boolean,
    command?: UnresolvedParentCommand,
    inventoryWitness?: ProgressOrder,
  ): void {
    if (this.#options.onProgress === undefined || session.threadId === null) {
      return;
    }
    const live = this.#acceptedParent;
    const current = this.#parentProgress;
    const unresolvedCommandState =
      parent &&
      command?.live === live &&
      live?.position === null &&
      current !== null;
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
            command,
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
        unresolvedCommandState &&
        saved.position < (command?.after ?? Infinity) &&
        this.#afterParentFrontier(saved.position, saved.markerIndex) &&
        !provenInventory &&
        progress.filesCompleted <= this.#highestFilesCompleted
      ) {
        // Keep lossy-output ambiguity across marker-free anchors; a current
        // state or greater coverage must supply the missing progress evidence.
        continue;
      }
      if (
        parent &&
        !provenInventory &&
        !greaterCoverage &&
        !this.#savedParentProgressIsCurrent(saved)
      )
        continue;
      if (saved.kind === "duplicate") {
        if (parent)
          this.#advanceParentFrontier(saved.position, saved.markerIndex);
        continue;
      }
      const expectedFilesTotal = this.#expectedFilesTotal;
      const parentInventory = inventoryMarker;
      const order = (saved.order ??= ++this.#progressOrder);
      if (
        (!parent &&
          session.filesTotal !== null &&
          progress.filesTotal !== session.filesTotal) ||
        (!parentInventory && progress.filesCompleted < session.filesCompleted)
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
      session.filesTotal = progress.filesTotal;
      session.filesCompleted = progress.filesCompleted;
      if (!parent) session.latestWorkerProgress = { progress, order };
      if (parentInventory && this.#highestFilesCompleted > 0) {
        // An inventory behind admitted review changes scope without replaying
        // its earlier phase. At zero coverage it follows normal source-ordered
        // phase admission below, including when the inventory total changes.
        if (
          !this.#parentIsEligible(this.#parentProgress) ||
          this.#parentProgress.progress.filesCompleted === 0
        ) {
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
        this.#advanceParentFrontier(saved.position, saved.markerIndex);
        this.#inventoryFrontier = savedProgress(saved);
        this.#projectParentInventory();
        continue;
      }
      // Parent markers already describe global coverage, including its workers.
      // Only worker-local counts belong in the delegated shard sum.
      if (!parent)
        this.#workerProgress.set(session.threadId, progress.filesCompleted);
      const filesCompleted = parent
        ? progress.filesCompleted
        : Math.min(
            expectedFilesTotal ?? Number.MAX_SAFE_INTEGER,
            this.#workerProgress
              .values()
              .reduce((total, reviewed) => total + reviewed, 0),
          );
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
      if (parent)
        this.#recordParentBoundary(
          progress,
          saved.position,
          saved.markerIndex,
          false,
          saved.scopeFilesTotal,
        );
      // Known parent positions outrank observation order: polling can park a
      // newer completion before an earlier live completion is displayed.
      const displayed = this.#displayedProgress;
      const provenance = {
        order,
        position: saved.position,
        markerIndex: saved.markerIndex,
        source: saved,
      };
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
      if (parent && newerProgress === null)
        this.#parentProgress = { progress, ...provenance };
      const key = progressKey(update);
      if (parent) {
        // An original multipart response can expose progress absent from its
        // concatenated native projection. Its admitted source position still
        // prevents an older live completion from replaying over that progress.
        this.#advanceParentFrontier(saved.position, saved.markerIndex);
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
      this.#options.onProgress(
        update,
        parent ? { reconciled: true } : undefined,
      );
    }
  }

  #priceObservedModels(
    models?: ReadonlyMap<string | null, ScanTokenUsage>,
  ): ScanCost | null {
    let total: ScanTokenUsage | null = null;
    const modelUsage = [];
    for (const [model, tokens] of models ?? []) {
      total = addTokenUsage(total, tokens);
      modelUsage.push({ model, ...tokens });
    }
    if (total === null) return null;
    return estimateScanCostLowerBound(
      this.#options.model,
      { ...total, modelUsage },
      this.#options.pricingContext,
    );
  }

  #notifyCostLowerBound(lowerBound: ScanCost): void {
    const signature = JSON.stringify(lowerBound);
    if (signature === this.#lastCostLowerBound) return;
    this.#lastCostLowerBound = signature;
    this.#options.onCostLowerBound?.(lowerBound);
  }

  #reportCost(
    cost: ScanCost | null,
    usage: unknown,
    liveUsage?: unknown,
    complete = true,
  ): void {
    if (cost === null || !complete) {
      if (
        this.#options.onCostLowerBound === undefined &&
        this.#options.onCost === undefined
      )
        return;
      const receiptCost = cost
        ? { ...cost, coverage: "partial" as const }
        : estimateScanCostLowerBound(
            this.#options.model,
            usage,
            this.#options.pricingContext,
          );
      const liveCost = estimateScanCostLowerBound(
        this.#options.model,
        liveUsage,
        this.#options.pricingContext,
      );
      const lowerBound =
        liveCost && liveCost.estimatedUsd > (receiptCost?.estimatedUsd ?? -1)
          ? liveCost
          : receiptCost;
      if (lowerBound === null) return;
      this.#notifyCostLowerBound(lowerBound);
      const costSignature = JSON.stringify([lowerBound, false]);
      if (costSignature !== this.#lastCost) {
        this.#lastCost = costSignature;
        this.#options.onCost?.(lowerBound, false);
      }
      return;
    }
    const signature = JSON.stringify([cost, complete]);
    if (signature === this.#lastCost) return;
    this.#lastCost = signature;
    if (!this.#options.readBudgetUsage) this.#lastCostLowerBound = null;
    this.#options.onCost?.(cost, complete);
  }

  #reportUsage(usage: ScanTokenUsage | null): void {
    if (usage === null) return;
    const signature = JSON.stringify(usage);
    if (signature === this.#lastUsage) return;
    this.#lastUsage = signature;
    this.#options.onUsage?.(usage);
  }
}

async function readWorkerReceipts(
  store: ScanCostTrackerOptions["workerReceipts"],
  retained: Map<string, WorkerReceipt>,
): Promise<{
  usages: Map<string, ScanTokenUsage | null>;
  unknownAttempts: number;
  comparisons: Set<string>;
  attemptIds: Set<string>;
  errors: unknown[];
}> {
  const usages = new Map<string, ScanTokenUsage | null>();
  const attempts = new Set<string>();
  const result = {
    usages,
    unknownAttempts: 0,
    comparisons: new Set<string>(),
    attemptIds: attempts,
    errors: [] as unknown[],
  };
  if (store === undefined) return result;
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
      let receipt: unknown;
      try {
        receipt = JSON.parse(
          await readFile(join(directory, entry.name), "utf8"),
        );
      } catch (error) {
        if (!isMissingFile(error)) result.errors.push(error);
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
      attempts.add(receipt["attemptId"]);
      retained.set(receipt["attemptId"], {
        threadId:
          typeof receipt["threadId"] === "string" ? receipt["threadId"] : null,
        usage: tokenUsage(receipt["usage"]),
        comparison: receipt["kind"] === "compare",
      });
    }
  } catch (error) {
    if (!isMissingFile(error)) result.errors.push(error);
  }
  // As with native sessions, a later read failure cannot erase observed usage.
  // Keep attempts separate so a worker's initial unknown identity can resolve.
  for (const [attemptId, { threadId, usage, comparison }] of retained) {
    attempts.add(attemptId);
    if (threadId === null) {
      result.unknownAttempts += 1;
      continue;
    }
    if (comparison) result.comparisons.add(threadId);
    const existing = usages.get(threadId) ?? null;
    // Native SDK completions include earlier turns of a resumed thread.
    usages.set(
      threadId,
      usage !== null &&
        (existing === null ||
          usage.total_tokens > existing.total_tokens ||
          (usage.total_tokens === existing.total_tokens &&
            existing.cache_write_input_tokens_reported === false &&
            usage.cache_write_input_tokens_reported !== false))
        ? usage
        : existing,
    );
  }
  return result;
}

async function readSessionUsage(
  path: string,
  session: SessionUsage,
  repository?: string,
  attribution: ScanExecutionAttribution | null = null,
  progressThread?: string,
  throughOffset?: number | "file-size",
  metadataOnly = false,
): Promise<void> {
  if (session.unreadable) return;
  if (path.endsWith(".zst")) {
    let size: number;
    try {
      size = (await stat(path)).size;
    } catch (error) {
      if (isMissingFile(error)) return;
      throw error;
    }
    if (session.compressedSize === size) return;
    if (metadataOnly) {
      if (session.threadId === null) {
        for await (const line of sessionLines(path)) {
          readSessionEvent(
            line,
            session,
            repository,
            attribution,
            progressThread,
          );
          if (session.threadId !== null) break;
        }
      }
      session.compressedSize = null;
      return;
    }
    Object.assign(
      session,
      createSessionUsage(session.accountRateLimits !== null),
    );
    const decoder = await createZstdDecompress();
    const stream = pipeline(createReadStream(path), decoder, () => {});
    try {
      // Keep decoded data from earlier frames when a later checksum fails
      // in the same input chunk. The stream iterator drops buffered reads.
      for await (const [chunk] of on(stream, "data", { close: ["end"] })) {
        const bytes =
          typeof throughOffset === "number"
            ? chunk.subarray(0, Math.max(0, throughOffset - session.offset))
            : chunk;
        readSessionChunk(
          bytes,
          session,
          repository,
          attribution,
          progressThread,
        );
        session.offset += bytes.length;
        if (
          typeof throughOffset === "number" &&
          session.offset >= throughOffset
        )
          break;
      }
      session.compressedSize = size;
    } catch (error) {
      session.unreadable = true;
      session.pendingLine = [];
      throw error;
    } finally {
      stream.destroy();
    }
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
        readSessionChunk(
          buffer.subarray(0, bytesRead),
          session,
          repository,
          attribution,
          progressThread,
        );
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

function readSessionChunk(
  contents: Buffer,
  session: SessionUsage,
  repository?: string,
  attribution: ScanExecutionAttribution | null = null,
  progressThread?: string,
): void {
  let lineStart = 0;
  while (lineStart < contents.length) {
    const newline = contents.indexOf(0x0a, lineStart);
    const lineEnd = newline === -1 ? contents.length : newline;
    const fragment = contents.subarray(lineStart, lineEnd);

    if (newline === -1) {
      if (fragment.length > 0) {
        session.pendingLine.push(Buffer.from(fragment));
      }
      return;
    }

    if (session.pendingLine.length === 0) {
      readSessionEvent(
        fragment.toString("utf8"),
        session,
        repository,
        attribution,
        progressThread,
      );
    } else {
      if (fragment.length > 0) session.pendingLine.push(Buffer.from(fragment));
      readSessionEvent(
        Buffer.concat(session.pendingLine).toString("utf8"),
        session,
        repository,
        attribution,
        progressThread,
      );
      session.pendingLine = [];
    }
    lineStart = newline + 1;
  }
}

function modelForTurn(
  session: SessionUsage,
  turnId: string | null,
  model: unknown,
): string | null {
  if (typeof model === "string") return model;
  const recorded = session.turnUsage.get(turnId)?.model;
  // A known turn can have no model. Only use the running context for older logs.
  return recorded === undefined ? session.model : recorded;
}

// A receipt may be the only record of the old thread counter. Keep its
// high-water mark separate from measured usage and subsequent receipts.
function markCounterBoundary(session: SessionUsage) {
  session.counterBoundary = {
    turn: session.currentTurnId,
    usage: session.usage,
    receipt: session.receiptTotal ?? session.counterBoundary?.receipt ?? 0,
  };
  delete session.receiptTotal;
}

function updateSessionTurn(
  session: SessionUsage,
  turnId: unknown,
  model?: unknown,
): void {
  if (typeof turnId === "string" && turnId !== session.currentTurnId) {
    markCounterBoundary(session);
    session.currentTurnId = turnId;
  }
  session.model = modelForTurn(session, session.currentTurnId, model);
  // Reserve the turn's place even if its first usage arrives after later counters.
  usageForTurn(session, session.currentTurnId).model = session.model;
}

function usageForTurn(session: SessionUsage, id: string | null): TurnUsage {
  let turn = session.turnUsage.get(id);
  if (!turn) {
    turn = { counters: new Map(), receipts: new Map() };
    session.turnUsage.set(id, turn);
  }
  return turn;
}

function addModelUsage(
  parts: ModelUsage,
  model: string | null,
  usage: ScanTokenUsage,
) {
  parts.set(model, addTokenUsage(parts.get(model) ?? null, usage));
}

// Settle exact receipts against cumulative deltas in turn order. A later
// counter may be the first to include usage from an earlier turn.
function reconcileTurnUsage(session: SessionUsage): ScanTokenUsage {
  session.modelUsage.clear();
  let total: ScanTokenUsage | null = null;
  let unmatched: ScanTokenUsage | null = null;
  let priorReceipt = 0;
  let restored: ScanTokenUsage | null = null;
  for (const [id, turn] of session.turnUsage) {
    // A late receipt can prove that the next turn had already restarted its counter.
    const first = turn.firstCounter;
    if (first && first.total < priorReceipt) {
      unmatched = null;
      if (!turn.receipts.size) session.regressedTurns.add(id);
      // A partial snapshot from the preceding turn was subtracted before
      // the delayed receipt proved this counter had started over.
      if (first.baseline) {
        addModelUsage(
          turn.beforeReset ?? turn.counters,
          first.model,
          first.baseline,
        );
        first.baseline = null;
      }
      if (
        total &&
        total.total_tokens > (session.priorCounterEpochs?.total_tokens ?? 0)
      )
        restored = session.priorCounterEpochs = total;
    }
    priorReceipt = turn.receiptCounter ?? 0;
    if (turn.receipts.size && turn.beforeReset) unmatched = null;
    for (const [model, receipt] of turn.receipts) {
      addModelUsage(session.modelUsage, model, receipt);
      total = addTokenUsage(total, receipt);
      unmatched = addTokenUsage(unmatched, receipt);
    }
    for (const parts of [turn.beforeReset, turn.counters]) {
      if (!parts) continue;
      for (const [model, delta] of parts) {
        if (restored) restored = addTokenUsage(restored, delta);
        if (!turn.receipts.size) {
          const extra = unmatched
            ? tokenUsageRemainder(delta, unmatched)
            : delta;
          if (extra.total_tokens) {
            addModelUsage(session.modelUsage, model, extra);
            total = addTokenUsage(total, extra);
          }
        }
        if (unmatched) {
          unmatched = tokenUsageRemainder(unmatched, delta);
          if (!unmatched.total_tokens) unmatched = null;
        }
      }
      if (!turn.receipts.size && parts === turn.beforeReset) unmatched = null;
    }
  }
  if (
    restored &&
    restored.total_tokens > (session.counterUsage?.total_tokens ?? 0)
  )
    session.counterUsage = restored;
  return total!;
}

function readSessionEvent(
  line: string,
  session: SessionUsage,
  repository?: string,
  attribution: ScanExecutionAttribution | null = null,
  progressThread?: string,
): void {
  if (line.length === 0) return;
  const event = parseJson(() => line);
  if (!isRecord(event) || !isRecord(event["payload"])) return;
  const payload = event["payload"];
  session.eventPosition += 1;
  if (event["type"] === "session_meta") {
    if (session.threadId !== null) {
      session.replaying = payload["id"] !== session.threadId;
      session.firstReplayCounter = session.replaying;
      if (!session.replaying) {
        markCounterBoundary(session);
        session.events?.push(sessionObservation(session, event));
      }
      return;
    }
    if (typeof payload["id"] === "string") {
      session.threadId = payload["id"];
    }
    if (typeof payload["cwd"] === "string") {
      session.workingDirectory = payload["cwd"];
    }
    if (typeof payload["model"] === "string") session.model = payload["model"];
    session.startedAt = sessionStartedAt(payload["timestamp"]);
    session.parentThreadId = sessionParentThreadId(payload);
    session.events?.push(sessionObservation(session, event));
    return;
  }
  if (
    event["type"] === "event_msg" &&
    payload["type"] === "task_started" &&
    sessionOwnsTurn(session, payload, event["timestamp"])
  ) {
    session.ownedTurnStarted = true;
    session.replaying = false;
  }
  if (session.replaying) {
    if (event["type"] !== "event_msg") return;
    if (payload["type"] === "token_count" && isRecord(payload["info"])) {
      const usage = tokenUsage(payload["info"]["total_token_usage"]);
      // Older cumulative snapshots can replay after a newer parent total.
      // Compare only within one replay, since another fork can start lower.
      if (
        usage !== null &&
        (session.firstReplayCounter ||
          shouldReplaceUsage(session.inheritedUsage, usage))
      ) {
        session.inheritedUsage = usage;
        session.firstReplayCounter = false;
        session.responseBaseline = usage.total_tokens;
      }
    }
    return;
  }
  if (event["type"] === "compacted") {
    markCounterBoundary(session);
    // Later counter epochs cannot account for missing earlier scan receipts.
    if (missingResponseTokens(session)) session.incompleteResponseEpoch = true;
    session.confirmedLegacyPrefix = 0;
    session.responseTokens = 0;
    session.expectedResponseTokens = 0;
    session.responseRanges = [];
    session.responseBaseline = 0;
    session.responseEpochUsageObserved = false;
  }
  if (event["type"] === "turn_context")
    updateSessionTurn(session, payload["turn_id"], payload["model"]);
  else if (payload["type"] === "task_started")
    updateSessionTurn(session, payload["turn_id"]);
  const position = ++session.position;
  const responseUsageObserved = session.responseTurns.size > 0;
  if (event["type"] === "token_usage_record") {
    const responseId = payload["response_id"];
    const usage = tokenUsage(payload["usage"]);
    if (
      typeof responseId !== "string" ||
      usage === null ||
      (typeof payload["thread_id"] === "string" &&
        payload["thread_id"] !== session.threadId) ||
      session.responseIds.has(responseId)
    )
      return;
    session.responseIds.add(responseId);
    const cumulative = tokenUsage(payload["thread_token_usage"]);
    // Keep native resumed totals above an observed legacy counter floor.
    if (
      attribution === null &&
      session.previousUsage !== null &&
      cumulative !== null &&
      cumulative.total_tokens >= usage.total_tokens &&
      cumulative.total_tokens > (session.counterUsage?.total_tokens ?? -1)
    )
      session.counterUsage = cumulative;
    const at = sessionStartedAt(event["timestamp"]);
    if (
      attribution &&
      (at === null ||
        (attribution.completedAt && at > Date.parse(attribution.completedAt)))
    )
      return;
    if (attribution && at !== null && at < Date.parse(attribution.startedAt)) {
      if (cumulative) session.responseBaseline = cumulative.total_tokens;
      return;
    }
    if (cumulative) {
      session.responseRanges.push({
        start: cumulative.total_tokens - usage.total_tokens,
        end: cumulative.total_tokens,
        at,
      });
      session.expectedResponseTokens = null;
    }
    session.responseTokens += usage.total_tokens;
    const turnId =
      typeof payload["turn_id"] === "string"
        ? payload["turn_id"]
        : session.currentTurnId;
    if (
      attribution &&
      !isAttributedScanEvent(
        attribution,
        session.threadId!,
        turnId,
        event["timestamp"],
      )
    )
      return;
    // A first native receipt can corroborate the preceding untagged turn.
    // Shrink the covered prefix if delayed native receipts start inside it.
    if (
      turnId !== null &&
      attribution === null &&
      cumulative &&
      payload["thread_id"] === session.threadId
    ) {
      const prior = subtractTokenUsage(cumulative, usage);
      if (
        !responseUsageObserved &&
        prior &&
        !session.turnUsage
          .values()
          .some((turn) => turn.counters.size || turn.beforeReset?.size) &&
        isDeepStrictEqual(prior, session.usage)
      )
        session.confirmedLegacyPrefix = prior.total_tokens;
      else
        session.confirmedLegacyPrefix = Math.min(
          session.confirmedLegacyPrefix,
          prior?.total_tokens ?? 0,
        );
    }
    session.responseEpochUsageObserved = true;
    if (
      cumulative &&
      (turnId === session.currentTurnId || session.currentTurnId === null)
    )
      session.receiptTotal = Math.max(
        session.receiptTotal ?? 0,
        cumulative.total_tokens,
      );
    else if (cumulative && session.counterBoundary?.turn === turnId) {
      const boundary = session.counterBoundary;
      boundary.receipt = Math.max(boundary.receipt, cumulative.total_tokens);
      const prior = usageForTurn(session, turnId);
      if (!prior.counters.size && !prior.beforeReset)
        boundary.usage = addTokenUsage(boundary.usage, usage);
    }
    session.responseTurns.add(turnId);
    session.regressedTurns.delete(turnId);
    if (!responseUsageObserved && turnId === null) session.turnUsage.clear();
    const turn = usageForTurn(session, turnId);
    if (cumulative)
      turn.receiptCounter = Math.max(
        turn.receiptCounter ?? 0,
        cumulative.total_tokens,
      );
    const model = modelForTurn(session, turnId, payload["model"]);
    const reconcile =
      !responseUsageObserved ||
      (turn.receipts.size === 0 &&
        (turn.counters.size || turn.beforeReset?.size)) ||
      turnId !== session.currentTurnId;
    addModelUsage(turn.receipts, model, usage);
    let measured: ScanTokenUsage;
    if (
      attribution === null &&
      turnId === null &&
      model === null &&
      session.inheritedUsage === null &&
      session.turnUsage.size === 1 &&
      turn.receipts.size === 1
    ) {
      // Legacy receipts have no turn or model attribution. A newer receipt's
      // model cannot price a gap in the thread total, so reconcile those below.
      const responses = turn.receipts.get(model)!;
      measured =
        cumulative !== null &&
        payload["thread_id"] === session.threadId &&
        shouldReplaceUsage(responses, cumulative)
          ? cumulative
          : responses;
      if (shouldReplaceUsage(session.untaggedReceipt ?? null, measured))
        session.untaggedReceipt = measured;
      if (session.usage && !shouldReplaceUsage(session.usage, measured))
        measured = session.usage;
      if (session.counterUsage?.total_tokens === measured.total_tokens)
        session.counterUsage = measured;
      session.modelUsage.set(model, measured);
    } else if (reconcile) measured = reconcileTurnUsage(session);
    else {
      measured = addTokenUsage(session.usage, usage);
      addModelUsage(session.modelUsage, model, usage);
    }
    observeUsageEvent(session, event["timestamp"], measured);
    session.usage = measured;
    session.events?.push(sessionObservation(session, event));
    return;
  }
  const attributable =
    attribution === null ||
    isAttributedScanEvent(
      attribution,
      session.threadId!,
      session.currentTurnId,
      event["timestamp"],
    );
  if (attributable) session.events?.push(sessionObservation(session, event));
  if (
    !attributable &&
    !(event["type"] === "event_msg" && payload["type"] === "token_count")
  )
    return;
  if (event["type"] === "response_item") {
    readResponseProgress(session, payload);
    if (repository === undefined) return;
    if (
      payload["type"] === "reasoning" &&
      typeof payload["id"] === "string" &&
      Array.isArray(payload["summary"]) &&
      payload["summary"].length > 1 &&
      session.reasoning?.raw !== true
    ) {
      for (const [index, summary] of payload["summary"].entries()) {
        const id = payload["call_id"] ?? `${payload["id"]}:${index}`;
        if (typeof id !== "string") return;
        const activity = sessionProse(id, "reasoning", [summary]);
        if (
          activity === null ||
          session.prose.has(`${activity.kind}:${activity.description}`)
        ) {
          continue;
        }
        session.reasoning = createSessionReasoning(
          activity.id,
          activity.description,
        );
        recordReasoningActivity(session, activity);
      }
      return;
    }
    const activity = scanActivityFromSessionEvent(event, repository);
    if (activity !== null) {
      if (activity.kind === "reasoning") {
        const reasoning = (session.reasoning ??= createSessionReasoning(
          activity.id,
          activity.description,
        ));
        recordReasoningActivity(session, {
          ...activity,
          id: reasoning.id,
          description:
            reasoning.raw && reasoning.activity !== null
              ? reasoning.activity.description
              : activity.description,
        });
        return;
      }
      session.reasoning = null;
      if (
        activity.kind === "message" &&
        session.prose.has(`${activity.kind}:${activity.description}`)
      ) {
        return;
      }
      if (activity.kind === "message") {
        session.prose.add(`${activity.kind}:${activity.description}`);
      }
      if (activity.status === "running") {
        session.calls.set(activity.id, activity);
      }
      session.activities.push(sessionObservation(session, activity));
      return;
    }
    if (
      (payload["type"] === "function_call_output" ||
        payload["type"] === "custom_tool_call_output") &&
      typeof payload["call_id"] === "string"
    ) {
      const call = session.calls.get(payload["call_id"]);
      if (call !== undefined) {
        session.activities.push(
          sessionObservation(session, {
            ...call,
            status: payload["status"] === "failed" ? "failed" : "completed",
          }),
        );
        session.calls.delete(call.id);
      }
    }
    return;
  }
  if (event["type"] !== "event_msg") return;
  // A worker can inherit aborts even without a second session_meta record.
  if (
    payload["type"] === "turn_aborted" &&
    (session.parentThreadId === null || session.ownedTurnStarted)
  )
    session.interrupted = true;
  if (
    session.threadId === progressThread &&
    payload["type"] === "item_completed"
  ) {
    const item = nativeProgressItem(payload["item"]);
    const signature = item?.signature;
    const value = payload["item"];
    const duplicateCompletion =
      signature?.kind === "message" &&
      repeatedMessageCompletion(session, signature.outputDigest, "native");
    let completion: SessionCompletion | undefined;
    if (
      isRecord(value) &&
      (value["type"] === "CommandExecution" ||
        value["type"] === "AgentMessage") &&
      !duplicateCompletion
    ) {
      completion = {
        position,
        item: signature ?? null,
        kind: signature?.kind,
      };
      session.completions.push(completion);
    }
    if (item !== null) {
      const duplicate =
        item.signature.kind === "message" &&
        repeatedMessageProjection(
          session,
          item.signature.outputDigest,
          "native",
          item.updates,
        );
      appendSessionProgress(
        session,
        item.updates,
        duplicate ? "duplicate" : "completion",
        completion,
      );
    }
    return;
  }
  if (payload["type"] === "agent_message") {
    if (typeof payload["message"] === "string") {
      const signature = progressSignature("message", payload["message"]);
      const updates = scanProgressUpdatesFromText(payload["message"]);
      const duplicate = repeatedMessageProjection(
        session,
        signature.outputDigest,
        "event",
        updates,
      );
      // Legacy rollouts persist the finalized message instead of the native
      // item. It provides the same compact output signature for live matching.
      if (
        session.threadId === progressThread &&
        !repeatedMessageCompletion(session, signature.outputDigest, "event")
      )
        session.completions.push({
          position,
          item: signature,
        });
      if (!duplicate) appendSessionProgress(session, updates, "message");
    }
    if (repository === undefined) return;
    session.reasoning = null;
    const activity = scanActivityFromSessionEvent(event, repository);
    if (
      activity !== null &&
      !session.prose.has(`${activity.kind}:${activity.description}`)
    ) {
      session.prose.add(`${activity.kind}:${activity.description}`);
      session.activities.push(sessionObservation(session, activity));
    }
    return;
  }
  if (event["type"] !== "event_msg" || payload["type"] !== "token_count") {
    if (repository !== undefined) readSessionReasoning(session, payload);
    return;
  }
  if (attributable && payload["rate_limits"] != null)
    observeUsageEvent(
      session,
      event["timestamp"],
      null,
      payload["rate_limits"],
    );
  if (!isRecord(payload["info"])) return;
  const usage = tokenUsage(payload["info"]["total_token_usage"]);
  if (usage === null) return;
  const previousTotal =
    (session.inheritedUsage?.total_tokens ?? 0) +
    (session.previousUsage?.total_tokens ?? 0);
  let priorLegacy = attribution
    ? session.counterUsage
    : session.previousUsage
      ? addTokenUsage(session.priorCounterEpochs, session.previousUsage)
      : session.priorCounterEpochs;
  const turnId = session.currentTurnId;
  if (
    usage.total_tokens <
    Math.max(previousTotal, session.counterBoundary?.receipt ?? 0)
  ) {
    if (attributable && !session.responseTurns.has(turnId))
      session.regressedTurns.add(turnId);
    // A smaller snapshot in the same identified turn may be stale. Across
    // reconnects and in legacy logs without turn IDs, keep the new epoch.
    if (
      attributable &&
      !session.counterBoundary &&
      (turnId !== null || responseUsageObserved)
    )
      return;
    session.inheritedUsage = null;
    session.previousUsage = null;
    // Receipts before the boundary belong to the closed epoch. Receipts
    // recorded since the boundary may already be included in the reset counter.
    const boundary =
      session.counterBoundary && !session.responseTurns.has(turnId)
        ? session.usage
        : session.counterBoundary?.usage;
    if (boundary && boundary.total_tokens > (priorLegacy?.total_tokens ?? 0)) {
      priorLegacy = boundary;
      if (attribution) session.counterUsage = boundary;
    }
    session.priorCounterEpochs = priorLegacy;
    const turn = usageForTurn(session, turnId);
    if (!turn.beforeReset) {
      turn.beforeReset = turn.counters;
      turn.counters = new Map();
    }
  }
  const ownUsage =
    session.inheritedUsage === null
      ? usage
      : subtractTokenUsage(usage, session.inheritedUsage);
  if (ownUsage !== null) {
    delete session.counterBoundary;
    if (
      session.previousUsage &&
      losesCacheWriteDetail(session.previousUsage, ownUsage)
    )
      return;
    const baseline = session.previousUsage;
    const delta =
      baseline === null ? ownUsage : subtractTokenUsage(ownUsage, baseline);
    session.previousUsage = ownUsage;
    const at = sessionStartedAt(event["timestamp"]);
    if (attribution && at !== null && at < Date.parse(attribution.startedAt))
      session.responseBaseline = usage.total_tokens;
    if (!attributable) return;
    if (turnId !== null)
      usageForTurn(session, turnId).firstCounter ??= {
        total: usage.total_tokens,
        baseline: delta === null ? ownUsage : baseline,
        model: session.model,
      };
    if (delta !== null) {
      const model = !baseline && responseUsageObserved ? null : session.model;
      addModelUsage(session.counterModelUsage, model, delta);
      if (turnId !== null)
        addModelUsage(
          usageForTurn(session, turnId).counters,
          session.model,
          delta,
        );
      if (!responseUsageObserved) {
        addModelUsage(session.modelUsage, session.model, delta);
      } else if (turnId !== null && !session.responseTurns.has(turnId)) {
        const overlap = priorLegacy
          ? tokenUsageRemainder(session.usage!, priorLegacy)
          : session.usage!;
        const provisional = tokenUsageRemainder(delta, overlap);
        const measured = addTokenUsage(session.usage, provisional);
        observeUsageEvent(session, event["timestamp"], measured);
        session.usage = measured;
        addModelUsage(session.modelUsage, session.model, provisional);
      }
    }
    const counterTotal = session.priorCounterEpochs
      ? addTokenUsage(session.priorCounterEpochs, ownUsage)
      : ownUsage;
    session.counterUsage =
      attribution && delta !== null
        ? addTokenUsage(session.counterUsage, delta)
        : responseUsageObserved &&
            session.counterUsage !== null &&
            session.counterUsage.total_tokens >= counterTotal.total_tokens
          ? session.counterUsage
          : counterTotal;
    // A matching legacy snapshot can fill in missing writes, but cannot
    // override an explicit native zero or add tokens to the same total.
    const receipt = session.untaggedReceipt;
    if (
      receipt &&
      turnId === null &&
      session.turnUsage.size === 1 &&
      session.usage?.total_tokens === receipt.total_tokens &&
      counterTotal.total_tokens === receipt.total_tokens
    ) {
      if (losesCacheWriteDetail(counterTotal, receipt)) {
        observeUsageEvent(session, event["timestamp"], counterTotal);
        session.usage = counterTotal;
        session.modelUsage.set(null, counterTotal);
      }
      session.counterUsage = session.usage;
    }
    if (!responseUsageObserved) {
      observeUsageEvent(session, event["timestamp"], session.counterUsage);
      session.usage = session.counterUsage;
    }
  }
}

function shouldReplaceUsage(
  previous: ScanTokenUsage | null,
  next: ScanTokenUsage,
): boolean {
  if (previous === null) return true;
  if (next.total_tokens !== previous.total_tokens)
    return next.total_tokens > previous.total_tokens;
  // Either source can omit cache writes for the same usage.
  return !losesCacheWriteDetail(previous, next);
}

function losesCacheWriteDetail(
  previous: ScanTokenUsage,
  next: ScanTokenUsage,
): boolean {
  return (
    next.cache_write_input_tokens_reported === false &&
    (previous.cache_write_input_tokens > next.cache_write_input_tokens ||
      (previous.cache_write_input_tokens === next.cache_write_input_tokens &&
        previous.cache_write_input_tokens_reported !== false)) &&
    previous.input_tokens === next.input_tokens &&
    previous.cached_input_tokens === next.cached_input_tokens &&
    previous.output_tokens === next.output_tokens &&
    previous.reasoning_output_tokens === next.reasoning_output_tokens
  );
}

function observeUsageEvent(
  session: SessionUsage,
  timestamp: unknown,
  measured: ScanTokenUsage | null,
  rateLimits?: unknown,
): void {
  if (session.accountRateLimits === null) return;
  const time = sessionStartedAt(timestamp);
  if (time === null) {
    if (measured !== null && !isDeepStrictEqual(measured, session.usage))
      session.tokensUpdatedAt = null;
    return;
  }
  const observedAt = new Date(time).toISOString();
  if (measured !== null && observedAt > (session.tokensUpdatedAt ?? ""))
    session.tokensUpdatedAt = observedAt;
  if (rateLimits == null) return;
  const parsed = rateLimitSnapshot.safeParse(rateLimits);
  if (parsed.success && (parsed.data.primary || parsed.data.secondary)) {
    retainLatestRateLimit(session.accountRateLimits, {
      limitId: parsed.data.limit_id || "codex",
      observedAt,
      primary: parsed.data.primary ?? null,
      secondary: parsed.data.secondary ?? null,
    });
  }
}

function retainLatestRateLimit(
  limits: Map<string, ScanAccountRateLimit>,
  limit: ScanAccountRateLimit,
): void {
  if (limit.observedAt >= (limits.get(limit.limitId)?.observedAt ?? ""))
    limits.set(limit.limitId, limit);
}

function readSessionReasoning(
  session: SessionUsage,
  payload: Readonly<Record<string, unknown>>,
): void {
  const update = sessionReasoningUpdate(payload);
  if (update === null) return;
  const { raw, delta, text } = update;
  if (
    !delta &&
    !raw &&
    session.reasoning?.raw !== true &&
    session.reasoning?.activity?.status === "completed" &&
    session.reasoning.text !== text
  ) {
    session.reasoning = null;
  }
  const reasoning = (session.reasoning ??= createSessionReasoning(
    `reasoning-${++session.reasoningCount}`,
  ));
  if (reasoning.raw && !raw) return;
  if (raw && !reasoning.raw) {
    reasoning.text = "";
    reasoning.raw = true;
  }
  reasoning.text = delta ? `${reasoning.text}${text}` : text;

  const activity = proseActivity(
    reasoning.id,
    "reasoning",
    delta ? "running" : "completed",
    reasoning.text,
  );
  if (activity !== null) recordReasoningActivity(session, activity);
}

function recordReasoningActivity(
  session: SessionUsage,
  activity: ScanActivity,
): void {
  const reasoning = session.reasoning!;
  if (
    reasoning.activity?.description === activity.description &&
    reasoning.activity.status === activity.status
  ) {
    return;
  }
  reasoning.activity = activity;
  session.prose.add(`${activity.kind}:${activity.description}`);
  session.activities.push(sessionObservation(session, activity));
}

const PERSISTED_OUTPUT_GAP =
  "\n... command output truncated for persistence ...\n";

// Native Codex 0.162.1 persists command output with a 64 KiB UTF-8 budget.
// This signature mirrors that representation; emitted diagnostics stay intact.
const PERSISTED_COMMAND_OUTPUT_BYTES = 64 * 1024;
const PERSISTED_OUTPUT_GAP_BYTES = Buffer.byteLength(PERSISTED_OUTPUT_GAP);
const PERSISTED_COMMAND_PREFIX_BYTES = Math.floor(
  (PERSISTED_COMMAND_OUTPUT_BYTES - PERSISTED_OUTPUT_GAP_BYTES) / 2,
);
const PERSISTED_COMMAND_SUFFIX_BYTES =
  PERSISTED_COMMAND_OUTPUT_BYTES -
  PERSISTED_OUTPUT_GAP_BYTES -
  PERSISTED_COMMAND_PREFIX_BYTES;

function digest(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

function persistedOutputDigest(text: string, fullDigest: string): string {
  if (Buffer.byteLength(text) <= PERSISTED_COMMAND_OUTPUT_BYTES)
    return fullDigest;
  const bytes = Buffer.from(text);
  let prefixEnd = PERSISTED_COMMAND_PREFIX_BYTES;
  let suffixStart = bytes.length - PERSISTED_COMMAND_SUFFIX_BYTES;
  while ((bytes[prefixEnd]! & 0xc0) === 0x80) prefixEnd--;
  while ((bytes[suffixStart]! & 0xc0) === 0x80) suffixStart++;
  return createHash("sha256")
    .update(bytes.subarray(0, prefixEnd))
    .update(PERSISTED_OUTPUT_GAP)
    .update(bytes.subarray(suffixStart))
    .digest("hex");
}

function isInventoryProgress(progress: ScanProgress): boolean {
  return progress.phase === "discovery" && progress.filesCompleted === 0;
}

function progressSignature(
  kind: ProgressItem["kind"],
  text: string,
  command?: readonly string[],
): ProgressItem {
  const outputDigest = digest(text);
  return {
    kind,
    outputDigest,
    persistedOutputDigest:
      kind === "command"
        ? persistedOutputDigest(text, outputDigest)
        : outputDigest,
    ...(command === undefined
      ? {}
      : { commandDigest: digest(JSON.stringify(command)) }),
  };
}

// Pair native and legacy completions even when neither contains progress.
function repeatedMessageCompletion(
  session: SessionUsage,
  key: string,
  projection: "native" | "event",
): boolean {
  // Positive balances count unmatched native copies, negative ones legacy.
  const { unpaired } = session.messages;
  const previous = unpaired.get(key) ?? 0;
  const balance = previous + (projection === "native" ? 1 : -1);
  if (balance === 0) unpaired.delete(key);
  else unpaired.set(key, balance);
  return Math.abs(balance) < Math.abs(previous);
}

function repeatedMessageProjection(
  session: SessionUsage,
  textDigest: string,
  projection: "native" | "event" | "response",
  updates: readonly ScanProgress[],
): boolean {
  if (updates.length === 0) return false;
  // Multipart responses can recover progress absent from a native copy.
  const key = `${textDigest}:${digest(JSON.stringify(updates))}`;
  // Copies arrive in order within each projection. Each cursor passes an
  // occurrence at most once, even when intervening copies were dropped.
  const { progress, progressIds, next } = session.messages;
  let id = progressIds.get(key);
  if (id === undefined) {
    id = progressIds.size;
    progressIds.set(key, id);
  }
  const index = progress.indexOf(id, next[projection]);
  next[projection] = index < 0 ? progress.push(id) : index + 1;
  return index >= 0;
}

function progressKey(progress: ScanProgress): string {
  return `${progress.phase}:${progress.filesCompleted}:${progress.filesTotal}`;
}

function streamedProgressItem(
  event: Readonly<Record<string, unknown>>,
): ProgressItem | null {
  const item = event["item"];
  if (!isRecord(item)) return null;
  if (item["type"] === "agent_message" && typeof item["text"] === "string")
    return progressSignature("message", item["text"]);
  if (
    item["type"] !== "command_execution" ||
    typeof item["aggregated_output"] !== "string" ||
    typeof item["command"] !== "string"
  )
    return null;
  const command = splitCommand(item["command"]);
  return command === null
    ? null
    : progressSignature("command", item["aggregated_output"], command);
}

function nativeProgressItem(value: unknown) {
  if (!isRecord(value)) return null;
  let kind: ProgressItem["kind"];
  let text: string;
  let command: string[] | undefined;
  if (value["type"] === "AgentMessage" && Array.isArray(value["content"])) {
    kind = "message";
    text = value["content"]
      .filter(
        (part): part is { text: string } =>
          isRecord(part) &&
          part["type"] === "Text" &&
          typeof part["text"] === "string",
      )
      .map((part) => part.text)
      .join("");
  } else if (
    value["type"] === "CommandExecution" &&
    typeof value["aggregated_output"] === "string" &&
    Array.isArray(value["command"]) &&
    value["command"].every((arg): arg is string => typeof arg === "string")
  ) {
    kind = "command";
    text = value["aggregated_output"];
    command = value["command"];
  } else return null;
  let progressText = text;
  if (kind === "command") {
    const bytes = Buffer.from(text);
    // Native UTF-8 boundary adjustment can shorten each fragment by up to
    // three bytes. An earlier literal sentinel is ordinary command output.
    const gap = bytes.indexOf(
      PERSISTED_OUTPUT_GAP,
      PERSISTED_COMMAND_PREFIX_BYTES - 3,
    );
    const suffixBytes = bytes.length - gap - PERSISTED_OUTPUT_GAP_BYTES;
    if (
      gap !== -1 &&
      gap <= PERSISTED_COMMAND_PREFIX_BYTES &&
      suffixBytes >= PERSISTED_COMMAND_SUFFIX_BYTES - 3 &&
      suffixBytes <= PERSISTED_COMMAND_SUFFIX_BYTES
    ) {
      // Complete original prefix lines have known fence state. The gap inserts
      // its own newline, so the partial prefix line and tail remain unproven.
      // Literal text at these exact boundaries is indistinguishable on disk.
      const prefix = bytes.subarray(0, gap).toString("utf8");
      progressText = prefix.slice(0, prefix.lastIndexOf("\n") + 1);
    }
  }
  return {
    signature: progressSignature(kind, text, command),
    updates: scanProgressUpdatesFromText(progressText),
  };
}

function progressItemKey(item: ProgressItem, persisted = false): string {
  return `${item.kind}:${item.commandDigest ?? ""}:${persisted ? item.persistedOutputDigest : item.outputDigest}`;
}

function progressItemKeys(item: ProgressItem): string[] {
  const keys = [progressItemKey(item)];
  if (item.outputDigest !== item.persistedOutputDigest)
    keys.push(progressItemKey(item, true));
  return keys;
}

// Min-heap keeps compatible live occurrences ordered without rescanning the
// unmatched prefix or sorting every completion batch.
function insertIndex(heap: number[], index: number): void {
  let child = heap.length;
  heap.push(index);
  while (child > 0) {
    const parent = (child - 1) >>> 1;
    if (heap[parent]! <= index) break;
    heap[child] = heap[parent]!;
    child = parent;
  }
  heap[child] = index;
}

function takeFirstIndex(heap: number[]): number {
  const first = heap[0]!;
  const last = heap.pop()!;
  if (heap.length === 0) return first;
  let parent = 0;
  while (parent * 2 + 1 < heap.length) {
    let child = parent * 2 + 1;
    if (child + 1 < heap.length && heap[child + 1]! < heap[child]!) child++;
    if (last <= heap[child]!) break;
    heap[parent] = heap[child]!;
    parent = child;
  }
  heap[parent] = last;
  return first;
}

function appendSessionProgress(
  session: SessionUsage,
  updates: readonly ScanProgress[],
  kind: SessionProgress["kind"],
  completion?: SessionCompletion,
): void {
  for (const [markerIndex, update] of updates.entries()) {
    const saved = { update, position: session.position, markerIndex, kind };
    session.progress.push(saved);
    if (completion?.kind === "command") completion.lastCommandProgress = saved;
  }
}

function readResponseProgress(
  session: SessionUsage,
  payload: Readonly<Record<string, unknown>>,
): void {
  if (payload["type"] === "message" && payload["role"] === "assistant") {
    const content = payload["content"];
    if (!Array.isArray(content)) return;
    const message = content
      .filter(isRecord)
      .map((part) => (typeof part["text"] === "string" ? part["text"] : ""))
      .join("");
    const updates = scanProgressUpdatesFromText(sessionContentText(content));
    if (
      !repeatedMessageProjection(session, digest(message), "response", updates)
    )
      appendSessionProgress(session, updates, "message");
    return;
  }
  if (
    payload["type"] !== "function_call_output" &&
    payload["type"] !== "custom_tool_call_output" &&
    payload["type"] !== "local_shell_call_output"
  )
    return;
  if (payload["status"] === "failed") return;
  const value = payload["output"];
  const output =
    typeof value === "string"
      ? value
      : sessionContentText(value, ["output_text", "input_text"]);
  // Code-mode notifications and the final output can share a call ID.
  // Each appended output record remains a distinct completion receipt.
  appendSessionProgress(
    session,
    scanProgressUpdatesFromText(output),
    "receipt",
  );
}

export function addTokenUsage(
  previous: ScanTokenUsage | null,
  next: ScanTokenUsage,
): ScanTokenUsage {
  if (previous === null) return next;
  return {
    input_tokens: previous.input_tokens + next.input_tokens,
    cached_input_tokens:
      previous.cached_input_tokens + next.cached_input_tokens,
    cache_write_input_tokens:
      previous.cache_write_input_tokens + next.cache_write_input_tokens,
    ...(previous.cache_write_input_tokens_reported === false ||
    next.cache_write_input_tokens_reported === false
      ? { cache_write_input_tokens_reported: false }
      : {}),
    output_tokens: previous.output_tokens + next.output_tokens,
    reasoning_output_tokens:
      previous.reasoning_output_tokens + next.reasoning_output_tokens,
    total_tokens: previous.total_tokens + next.total_tokens,
  };
}

function reconcileModelUsage(
  usage: ScanTokenUsage,
  models: ReadonlyMap<string | null, ScanTokenUsage> | undefined,
): ReadonlyMap<string | null, ScanTokenUsage> | undefined {
  if (models?.size !== 1) return models;
  const [model, observed] = models.entries().next().value!;
  if (
    model === null ||
    observed.input_tokens !== usage.input_tokens ||
    observed.output_tokens !== usage.output_tokens
  )
    return models;
  // A final receipt can classify existing input as cache reads or writes.
  // When all tokens have one observed model, the classification belongs to it.
  return new Map([[model, usage]]);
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

function missingResponseTokens(session: SessionUsage): boolean {
  if (!session.responseEpochUsageObserved) return false;
  if (session.expectedResponseTokens === null) {
    // Native timestamps place delayed receipts in the counter window that
    // produced them. Older rollouts retain file order.
    const ranges = [...session.responseRanges];
    if (ranges.every((r) => r.at !== null))
      ranges.sort((a, b) => a.at! - b.at!);
    let prior = -session.responseBaseline;
    let end = session.responseBaseline;
    let window: typeof ranges = [];
    for (const range of ranges) {
      if (
        (range.end < end &&
          range.at !== null &&
          range.at !== window.at(-1)?.at) ||
        (range.end !== end &&
          range.start < end &&
          window.some(
            (previous) =>
              range.start < previous.end && range.end > previous.start,
          ))
      ) {
        prior += end;
        end = 0;
        window = [];
      }
      window.push(range);
      end = Math.max(end, range.end);
    }
    session.expectedResponseTokens = prior + end;
  }
  if (session.responseTokens >= session.expectedResponseTokens) return false;
  let accounted = session.responseTokens + session.confirmedLegacyPrefix;
  // Reconciled usage includes only the independent legacy remainder.
  accounted += session.usage?.total_tokens ?? 0;
  for (const turn of session.turnUsage.values())
    for (const receipt of turn.receipts.values())
      accounted -= receipt.total_tokens;
  return accounted < session.expectedResponseTokens;
}

function sessionUsageTotal(session: SessionUsage): number {
  if (session.usage === null) return session.counterUsage?.total_tokens ?? -1;
  if (session.counterUsage === null) return session.usage.total_tokens;
  return (
    session.usage.total_tokens +
    tokenUsageRemainder(session.counterUsage, session.usage).total_tokens
  );
}

function tokenUsageRemainder(
  usage: ScanTokenUsage,
  inherited: ScanTokenUsage,
): ScanTokenUsage {
  const input = Math.max(0, usage.input_tokens - inherited.input_tokens);
  const cached = Math.min(
    input,
    Math.max(0, usage.cached_input_tokens - inherited.cached_input_tokens),
  );
  const writes = Math.min(
    input - cached,
    Math.max(
      0,
      usage.cache_write_input_tokens - inherited.cache_write_input_tokens,
    ),
  );
  const output = Math.max(0, usage.output_tokens - inherited.output_tokens);
  return {
    input_tokens: input,
    cached_input_tokens: cached,
    cache_write_input_tokens: writes,
    output_tokens: output,
    reasoning_output_tokens: Math.min(
      output,
      Math.max(
        0,
        usage.reasoning_output_tokens - inherited.reasoning_output_tokens,
      ),
    ),
    total_tokens: input + output,
    ...(usage.cache_write_input_tokens_reported === false ||
    inherited.cache_write_input_tokens_reported === false
      ? { cache_write_input_tokens_reported: false }
      : {}),
  };
}
