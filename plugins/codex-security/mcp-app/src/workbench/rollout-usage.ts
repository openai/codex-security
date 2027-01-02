import { scanUuid } from "../workbench-arguments";
import { isRecord } from "../record";
import { LegacyCounters, usageCounts } from "./rollout-snapshots";
import {
  addTokens,
  emptyTokens,
  tokenFields,
  isoformat,
  timestamp,
  parseUsageJson,
  type RolloutUsage,
  type Tokens,
} from "./usage-values";

type Payload = Record<string, unknown>;

function sessionParentThreadId(payload: Payload): string | undefined {
  const source = payload.source;
  const agent = isRecord(source) ? source.subagent : undefined;
  const spawn = isRecord(agent) ? agent.thread_spawn : undefined;
  for (const id of [
    isRecord(spawn) ? spawn.parent_thread_id : undefined,
    payload.parent_thread_id,
    payload.forked_from_id,
  ])
    if (typeof id === "string" && id) return id;
}

// UUIDv7 child turns must follow the thread in the shared monotonic sequence.
function uuid7(value: string) {
  const id = scanUuid(value);
  if (id && id[14] === "7" && /[89ab]/.test(id[19])) return id;
}
function ownsTurn(thread: string, turn: unknown) {
  if (typeof turn !== "string" || !turn) return false;
  const order = uuid7(thread);
  return order === undefined || (uuid7(turn) ?? "") >= order;
}

function truthy(value: unknown) {
  if (Array.isArray(value)) return value.length > 0;
  if (isRecord(value)) return Object.keys(value).length > 0;
  return Boolean(value);
}

export function sessionMetadata(event: unknown, threadId: string) {
  if (!isRecord(event) || event.type !== "session_meta") return;
  const { payload } = event;
  if (
    isRecord(payload) &&
    (truthy(payload.id) ? payload.id : payload.session_id) === threadId
  )
    return payload;
}

function limitWindow(value: unknown) {
  if (value == null) return null;
  if (
    !isRecord(value) ||
    typeof value.used_percent !== "number" ||
    !Number.isFinite(value.used_percent)
  )
    return;
  const minutes = value.window_minutes ?? null;
  const resets = value.resets_at ?? null;
  if (
    (minutes !== null && !Number.isSafeInteger(minutes)) ||
    (resets !== null && !Number.isSafeInteger(resets))
  )
    return;
  return {
    usedPercent: value.used_percent,
    windowMinutes: minutes as number | null,
    resetsAt: resets as number | null,
  };
}

function recordLimit(result: RolloutUsage, value: unknown, time: bigint) {
  if (!isRecord(value)) return;
  const limitId = truthy(value.limit_id) ? value.limit_id : "codex";
  if (typeof limitId !== "string") return;
  const primary = limitWindow(value.primary);
  const secondary = limitWindow(value.secondary);
  if (
    primary === undefined ||
    secondary === undefined ||
    (!primary && !secondary)
  )
    return;
  const prior = result.rateLimits.get(limitId);
  if (prior && timestamp(prior.observedAt)! > time) return;
  result.rateLimits.set(limitId, {
    limitId,
    observedAt: isoformat(time),
    primary,
    secondary,
  });
}

type Options = {
  threadId: string;
  parentThreadId?: string;
  startedAt: bigint;
  completedAt?: bigint;
  completedTurnId?: string;
  isScanOwner: boolean;
  resumeOwner: boolean;
};

export async function readRolloutUsage(
  lines: AsyncIterable<Buffer>,
  options: Options,
): Promise<RolloutUsage> {
  const {
    threadId,
    parentThreadId,
    startedAt,
    completedAt,
    completedTurnId,
    isScanOwner,
    resumeOwner,
  } = options;
  const warnings = new Set<string>();
  const result: RolloutUsage = {
    tokens: emptyTokens(),
    warnings,
    rateLimits: new Map(),
  };
  const legacy = new LegacyCounters(result);
  const responseIds = new Set<string>();
  const started = new Set<string>();
  const open = new Set<string>();
  const closed = new Set<string>();
  const measured = new Map<string, Tokens | undefined>();
  const failed = new Set<string>();
  let boundary = false;
  let directControl = false;
  let current: unknown;
  let completionMeasured = false;
  let receipts: Tokens | undefined;
  // Late receipts count toward the scan, but only this turn's responses
  // can match a prefix of its cumulative counter.
  let turnReceipts = emptyTokens();
  let observed = emptyTokens();

  // The requested completion turn can finish after the recorded end time.
  const pastEnd = (time: bigint, turn: unknown) =>
    completedAt !== undefined &&
    time > completedAt &&
    (completedTurnId === undefined || turn !== completedTurnId);
  function measure(turn: unknown, time: bigint) {
    if (typeof turn === "string") measured.set(turn, undefined);
    if (time < startedAt) return;
    if (completedTurnId !== undefined && turn === completedTurnId)
      completionMeasured = true;
    if (result.tokensUpdatedAt === undefined || time > result.tokensUpdatedAt)
      result.tokensUpdatedAt = time;
  }

  function receipt(payload: Payload, when: unknown) {
    if (typeof payload.thread_id !== "string") {
      warnings.add("token_record_invalid");
      return;
    }
    if (payload.thread_id !== threadId) return;
    const time = timestamp(when);
    const usage = usageCounts(payload.usage);
    const id = payload.response_id;
    if (time === undefined || !usage || typeof id !== "string" || !id) {
      warnings.add("token_record_invalid");
      return;
    }
    const turn = payload.turn_id ?? undefined;
    if (pastEnd(time, turn)) return;
    if (responseIds.has(id)) {
      if (typeof turn === "string" && turn === current)
        legacy.replayReceipt(usage);
      return;
    }
    responseIds.add(id);
    // A late receipt matching a completed legacy turn was already billed.
    // It must not replace the current turn's unrelated counter.
    if (typeof turn === "string" && turn !== current) {
      const prior = measured.get(turn);
      if (prior && tokenFields.every((key) => prior[key] === usage[key])) {
        measure(turn, time);
        return;
      }
    }
    const responses = (receipts ??= emptyTokens());
    if (current == null) {
      current = turn;
      if (typeof turn === "string") open.add(turn);
    }
    const cumulative = usageCounts(payload.thread_token_usage);
    const sameTurn = typeof turn === "string" && turn === current;
    legacy.receipt(
      usage,
      sameTurn ? turnReceipts : undefined,
      cumulative,
      time < startedAt && isRecord(payload.usage) ? payload.usage : undefined,
    );
    addTokens(observed, usage);
    const turnUsage = usageCounts(payload.turn_token_usage);
    measure(turn, time);
    if (time < startedAt) {
      if (turnUsage) observed = turnUsage;
      return;
    }
    if (turnUsage && tokenFields.some((key) => turnUsage[key] > observed[key]))
      warnings.add("token_record_incomplete");
    addTokens(responses, usage);
    if (sameTurn) addTokens(turnReceipts, usage);
    if (
      resumeOwner &&
      sameTurn &&
      started.has(turn) &&
      (open.size > (open.has(turn) ? 1 : 0) || failed.size)
    ) {
      // A matching thread total accounts for work left open or failed on resume.
      if (
        cumulative &&
        tokenFields.every(
          (key) => cumulative[key] === result.tokens[key] + responses[key],
        )
      ) {
        for (const id of open) if (id !== turn) open.delete(id);
        for (const id of failed) if (id !== turn) closed.delete(id);
      }
    }
  }

  let lineNumber = 0;
  for await (const line of lines) {
    const first = ++lineNumber === 1;
    if (line.at(-1) !== 10) {
      warnings.add("rollout_record_incomplete");
      continue;
    }
    let event: unknown;
    try {
      event = parseUsageJson(line);
    } catch {
      if (first) throw new Error("The rollout session metadata is unreadable.");
      if (boundary) warnings.add("rollout_record_invalid");
      continue;
    }
    if (first) {
      const payload = sessionMetadata(event, threadId);
      const parent = payload && sessionParentThreadId(payload);
      if (
        !payload ||
        (parentThreadId !== undefined && parent !== parentThreadId)
      ) {
        warnings.add("thread_identity_mismatch");
        return result;
      }
      result.parentThreadId = parent;
      boundary = !parent && !truthy(payload.forked_from_id);
      directControl =
        boundary &&
        isScanOwner &&
        payload.originator === "codex_security_deep_scan";
      continue;
    }
    if (!isRecord(event)) {
      if (boundary) warnings.add("rollout_record_invalid");
      continue;
    }
    const { payload, type } = event;
    if (!isRecord(payload)) continue;
    const message = type === "event_msg" ? payload.type : undefined;
    const turn = payload.turn_id ?? undefined;
    if (!boundary) {
      if (message === "task_started" && ownsTurn(threadId, turn)) {
        const time = timestamp(event.timestamp);
        if (time === undefined) {
          warnings.add("thread_ownership_unavailable");
          return result;
        }
        if (time < startedAt || pastEnd(time, turn)) {
          warnings.add("thread_outside_scan_window");
          return result;
        }
        boundary = true;
      } else {
        if (type === "session_meta") legacy.beginReplay();
        else if (message === "token_count") legacy.observe(payload, "replay");
        continue;
      }
    }
    if (message === "task_started") {
      const time = timestamp(event.timestamp);
      if (time === undefined || !pastEnd(time, turn)) directControl = false;
      if (
        completedTurnId !== undefined &&
        current === completedTurnId &&
        turn !== current
      )
        break;
      const delta = legacy.finishTurn(receipts, turnReceipts);
      if (delta && typeof current === "string") measured.set(current, delta);
      receipts = undefined;
      turnReceipts = emptyTokens();
      if (turn !== current) observed = emptyTokens();
      current = turn;
      if (typeof turn !== "string" || !turn || time === undefined)
        warnings.add("turn_record_invalid");
      else if (!pastEnd(time, turn)) {
        started.add(turn);
        open.add(turn);
      }
    } else if (message === "task_complete" || message === "turn_aborted") {
      const time = timestamp(event.timestamp);
      const terminal = truthy(turn) ? turn : current;
      if (typeof terminal !== "string" || !terminal || time === undefined)
        warnings.add("turn_record_invalid");
      else if (!pastEnd(time, terminal)) {
        open.delete(terminal);
        if (time >= startedAt) {
          if (started.has(terminal)) {
            closed.add(terminal);
            if (message === "task_complete" && truthy(payload.error))
              failed.add(terminal);
          }
          if (message === "turn_aborted") warnings.add("turn_interrupted");
        }
      }
      if (
        message === "task_complete" &&
        completedTurnId !== undefined &&
        turn === completedTurnId
      )
        break;
    } else if (type === "compacted") {
      legacy.compacted();
      const time = timestamp(event.timestamp);
      if (
        time !== undefined &&
        time >= startedAt &&
        !pastEnd(time, current) &&
        !("compaction_response_id" in payload) &&
        !receipts
      )
        warnings.add("compaction_usage_unavailable");
    } else if (type === "token_usage_record") {
      receipt(payload, event.timestamp);
    } else if (message === "token_count") {
      const time = timestamp(event.timestamp);
      if (time === undefined) {
        if (payload.info !== null) warnings.add("token_record_invalid");
        continue;
      }
      const window = pastEnd(time, current)
        ? "after"
        : time < startedAt
          ? "before"
          : "during";
      if (window === "during") recordLimit(result, payload.rate_limits, time);
      if (
        payload.info !== null &&
        legacy.observe(payload, window, receipts !== undefined)
      )
        measure(current, time);
    }
  }
  legacy.finishTurn(receipts, turnReceipts);
  if (!boundary) warnings.add("thread_ownership_unavailable");
  else if (result.tokensUpdatedAt === undefined && !directControl) {
    warnings.add("token_usage_unavailable");
    warnings.add("token_record_missing");
  }
  if (completedTurnId !== undefined) {
    open.delete(completedTurnId);
    if (!completionMeasured) warnings.add("completion_turn_unavailable");
  }
  if (open.size) warnings.add("turn_in_progress");
  for (const turn of closed)
    if (!measured.has(turn)) warnings.add("token_record_missing");
  return result;
}
