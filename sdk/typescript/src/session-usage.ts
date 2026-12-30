import { splitCommand } from "./command-words.js";
import { parseSessionLine } from "./session-lines.js";
import { createHash, type Hash } from "node:crypto";
import { StringDecoder } from "node:string_decoder";
import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import { asRecord, isRecord } from "./record.js";
import {
  addTokenUsage,
  subtractTokenUsage,
  tokenUsage,
  type ScanTokenUsage,
} from "./cost-model.js";
import {
  isSessionToolCall,
  proseActivity,
  scanActivityFromSessionEvent,
  sessionContentText,
  sessionProse,
  sessionReasoningUpdate,
  type ScanActivity,
} from "./scan-activity.js";
import {
  sessionOwnsTurn,
  sessionParentThreadId,
  sessionStartedAt,
  sessionWorkingDirectory,
} from "./scan-sessions.js";
import {
  scanProgressUpdatesFromText,
  type ScanProgress,
} from "./worker-progress.js";
import type {
  SessionProgress,
  ProgressItem,
  SessionCompletion,
  OrderedProgress,
} from "./progress-order.js";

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

const rateLimitWindow = z
  .object({
    used_percent: z.number(),
    window_minutes: z.int().nullish(),
    resets_at: z.int().nullish(),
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

class SessionReasoning {
  raw = false;
  activity: ScanActivity | null = null;

  readonly id: string;
  text: string;
  constructor(id: string, text = "") {
    this.id = id;
    this.text = text;
  }
}

type SessionObservation<T> = { position: number; value: T };

type SessionActivity = SessionObservation<ScanActivity> & {
  // A call and its completion share the decision made for the originating row.
  source?: { event?: Record<string, unknown>; paths?: string[] };
};

export interface SessionObservers {
  parent?: string;
  progress: boolean;
  repository?: string;
  aliases?: string;
}

export function createMessageProjections() {
  return {
    unpaired: new Map<string, number>(),
    progressIds: new Map<string, number>(),
    progress: new Array<number>(),
    next: { native: 0, event: 0, response: 0 },
  };
}

export class SessionUsage {
  offset = 0;
  ownerHash?: Hash;
  ownerBytes = 0;
  headerDigest?: string;
  decoder = new StringDecoder("utf8");
  pendingLine: string[] = [];
  unreadable = false;
  compressedRead = false;
  threadId: string | null = null;
  parentThreadId: string | null = null;
  workingDirectory: string | null = null;
  startedAt: number | null = null;
  inheritedUsage: ScanTokenUsage | null = null;
  replaying = false;
  ownedTurnStarted = false;
  interrupted = false;
  firstReplayCounter = false;
  usage: ScanTokenUsage | null = null;
  nativeUsage: ScanTokenUsage | null = null;
  tokensUpdatedAt: string | null = null;
  accountRateLimits: Map<string, ScanAccountRateLimit> | null;
  responseUsage: ScanTokenUsage | null | undefined;
  responseIds = new Set<string>();
  eventPosition = 0;
  events?: SessionObservation<Record<string, unknown>>[];
  calls = new Map<string, SessionActivity>();
  activities: SessionActivity[] = [];
  progress: SessionProgress[] = [];
  position = 0;
  completions: SessionCompletion[] = [];
  latestProgress: OrderedProgress | null = null;
  pendingWorkerProgress = new Map<number, OrderedProgress>();
  messages = createMessageProjections();
  prose = new Set<string>();
  reasoning: SessionReasoning | null = null;
  reasoningCount = 0;

  constructor(observeUsage: boolean, observeEvents = false) {
    this.accountRateLimits = observeUsage ? new Map() : null;
    if (observeEvents) this.events = [];
  }

  recordActivity(value: ScanActivity, source?: SessionActivity["source"]) {
    if (value.kind === "message" || value.kind === "reasoning") {
      const key = `${value.kind}:${value.description}`;
      if (value.kind === "message" && this.prose.has(key)) return;
      this.prose.add(key);
    }
    const observation = { position: this.eventPosition, value, source };
    this.activities.push(observation);
    return observation;
  }
}

export function readSessionEvent(
  line: string,
  session: SessionUsage,
  observers?: SessionObservers,
): void {
  const event = parseSessionLine(line);
  if (!event) return;
  const payload = asRecord(event["payload"]);
  const header = event["type"] === "session_meta";
  if (session.threadId === null) {
    // Match log discovery. A later header may be copied from another thread.
    if (!header || typeof payload?.["id"] !== "string") {
      session.unreadable = true;
      return;
    }
    session.threadId = payload["id"];
    session.headerDigest = digest(line);
    session.workingDirectory = sessionWorkingDirectory(payload["cwd"]);
    session.startedAt = sessionStartedAt(payload["timestamp"]);
    session.parentThreadId = sessionParentThreadId(payload);
  }
  if (header) {
    session.replaying = payload?.["id"] !== session.threadId;
    session.firstReplayCounter = session.replaying;
  }
  if (!payload) return;
  const eventPosition = ++session.eventPosition;
  if (header) {
    if (!session.replaying)
      session.events?.push({ position: eventPosition, value: event });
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
  const cumulative =
    event["type"] === "event_msg" && payload["type"] === "token_count"
      ? tokenUsage(asRecord(payload["info"])?.["total_token_usage"])
      : null;
  if (session.replaying) {
    // A replay can contain stale snapshots. A new fork can start lower.
    if (
      cumulative &&
      (session.firstReplayCounter ||
        shouldReplaceUsage(session.inheritedUsage, cumulative))
    ) {
      session.inheritedUsage = cumulative;
      session.firstReplayCounter = false;
    }
    return;
  }
  session.events?.push({ position: eventPosition, value: event });
  const position = ++session.position;
  if (event["type"] === "token_usage_record") {
    const responseId = payload["response_id"];
    if (
      payload["thread_id"] !== session.threadId ||
      typeof responseId !== "string" ||
      session.responseIds.has(responseId)
    ) {
      return;
    }
    const usage = tokenUsage(payload["usage"]);
    if (usage === null) return;
    session.responseIds.add(responseId);
    session.responseUsage = addTokenUsage(session.responseUsage, usage);
    // Native thread totals include compaction and any earlier turns. They are
    // scoped to thread_id, unlike inherited legacy token_count snapshots.
    const total = tokenUsage(payload["thread_token_usage"]);
    const responses = session.responseUsage;
    if (responses === null) {
      session.nativeUsage = session.usage = null;
      return;
    }
    const recorded =
      total !== null && shouldReplaceUsage(responses, total)
        ? total
        : responses;
    if (shouldReplaceUsage(session.nativeUsage, recorded))
      session.nativeUsage = recorded;
    if (shouldReplaceUsage(session.usage, recorded)) {
      observeUsageEvent(session, event["timestamp"], recorded);
      session.usage = recorded;
    }
    return;
  }
  // The SDK already streams primary activity. Session logs still own usage and progress.
  const primary = session.threadId === observers?.parent;
  const repository = primary ? undefined : observers?.repository;
  if (event["type"] === "response_item") {
    if (observers?.progress) readResponseProgress(session, payload);
    if (primary) return;
    const aliases = observers?.aliases;
    const activityRepository =
      repository ??
      (aliases && isSessionToolCall(payload["type"]) ? aliases : undefined);
    if (activityRepository === undefined) return;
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
        session.reasoning = new SessionReasoning(
          activity.id,
          activity.description,
        );
        recordReasoningActivity(session, activity);
      }
      return;
    }
    // Delay host filesystem access until the tracker has established session ownership.
    let ambiguous = false;
    const activity = scanActivityFromSessionEvent(
      event,
      activityRepository,
      aliases
        ? () => {
            ambiguous = true;
            return false;
          }
        : undefined,
    );
    if (repository === undefined && !ambiguous) return;
    if (activity !== null) {
      if (activity.kind === "reasoning") {
        const reasoning = (session.reasoning ??= new SessionReasoning(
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
      const observation = session.recordActivity(
        activity,
        ambiguous ? { event } : undefined,
      );
      if (
        repository !== undefined &&
        activity.status === "running" &&
        observation
      )
        session.calls.set(activity.id, observation);
      return;
    }
    if (
      isToolOutput(payload["type"]) &&
      typeof payload["call_id"] === "string"
    ) {
      const call = session.calls.get(payload["call_id"]);
      if (call !== undefined) {
        session.recordActivity(
          {
            ...call.value,
            status: payload["status"] === "failed" ? "failed" : "completed",
          },
          call.source,
        );
        session.calls.delete(call.value.id);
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
  if (primary && observers?.progress && payload["type"] === "item_completed") {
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
    if (observers?.progress && typeof payload["message"] === "string") {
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
        primary &&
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
    if (activity) session.recordActivity(activity);
    return;
  }
  if (payload["type"] !== "token_count") {
    if (repository !== undefined) readSessionReasoning(session, payload);
    return;
  }
  const ownUsage =
    session.inheritedUsage && cumulative
      ? subtractTokenUsage(cumulative, session.inheritedUsage)
      : cumulative;
  // A later legacy snapshot can correct earlier writes only if the native
  // record for those counters omitted them.
  const measured =
    session.responseUsage !== null &&
    ownUsage !== null &&
    shouldReplaceUsage(session.usage, ownUsage) &&
    shouldReplaceUsage(session.nativeUsage, ownUsage, true);
  observeUsageEvent(
    session,
    event["timestamp"],
    measured ? ownUsage : null,
    payload["rate_limits"],
  );
  if (measured) session.usage = ownUsage;
}

export function shouldReplaceUsage(
  previous: ScanTokenUsage | null,
  next: ScanTokenUsage,
  preferPreviousOnTie = false,
): boolean {
  if (previous === null) return true;
  if (next.total_tokens !== previous.total_tokens)
    return next.total_tokens > previous.total_tokens;
  // Either source can omit cache writes for the same usage.
  return preferPreviousOnTie
    ? losesCacheWriteDetail(next, previous)
    : !losesCacheWriteDetail(previous, next);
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

export function retainLatestRateLimit(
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
  const reasoning = (session.reasoning ??= new SessionReasoning(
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
  session.recordActivity(activity);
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

export function isInventoryProgress(progress: ScanProgress): boolean {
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

export function streamedProgressItem(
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
    text = sessionContentText(value["content"], ["Text"], "");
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

export function progressItemKey(item: ProgressItem, persisted = false): string {
  return `${item.kind}:${item.commandDigest ?? ""}:${persisted ? item.persistedOutputDigest : item.outputDigest}`;
}

export function progressItemKeys(item: ProgressItem): string[] {
  const keys = [progressItemKey(item)];
  if (item.outputDigest !== item.persistedOutputDigest)
    keys.push(progressItemKey(item, true));
  return keys;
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

function isToolOutput(type: unknown): boolean {
  return (
    type === "function_call_output" ||
    type === "custom_tool_call_output" ||
    type === "local_shell_call_output"
  );
}

function readResponseProgress(
  session: SessionUsage,
  payload: Readonly<Record<string, unknown>>,
): void {
  if (payload["type"] === "message" && payload["role"] === "assistant") {
    const content = payload["content"];
    if (!Array.isArray(content)) return;
    const updates = scanProgressUpdatesFromText(sessionContentText(content));
    if (updates.length === 0) return;
    const message = content
      .filter(isRecord)
      .map((part) => (typeof part["text"] === "string" ? part["text"] : ""))
      .join("");
    if (
      !repeatedMessageProjection(session, digest(message), "response", updates)
    )
      appendSessionProgress(session, updates, "message");
    return;
  }
  if (!isToolOutput(payload["type"]) || payload["status"] === "failed") return;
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
