import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { workerUsageReceipts } from "./cost.js";
import { CodexSecurityError } from "./errors.js";
import { asRecord, isRecord } from "./record.js";
import {
  completeSession,
  inRolloutWindow,
  ownSessionEvents,
  selectSessionCopies,
  type SessionLog,
  type RolloutWindow,
} from "./scan-logs.js";
import { compareTimestamps } from "./timestamps.js";
import { isSafeNonNegativeInteger } from "./value.js";

// A plain-text SDK request carries no media or text annotations.
// Both native text parts and legacy user messages store these in lists.
function plainUserText(
  record: Record<string, unknown>,
  field: "text" | "message",
) {
  const text = record[field];
  if (
    typeof text !== "string" ||
    Object.values(record).some((v) => Array.isArray(v) && v.length)
  )
    return null;
  return text;
}

function userText(content: unknown, type: string): string | null {
  if (!Array.isArray(content) || content.length !== 1) return null;
  const part = asRecord(content[0]);
  return part?.["type"] === type ? plainUserText(part, "text") : null;
}

const workerTag = /\n\nWorker attempt ID: [0-9a-f-]{36}$/u;

function hasWorkerTag(message: Record<string, unknown>) {
  const text = message["message"];
  if (typeof text === "string" && workerTag.test(text)) return true;
  const parts = message["content"];
  return (
    Array.isArray(parts) &&
    parts.some((part: unknown) => {
      const text = asRecord(part)?.["text"];
      return typeof text === "string" && workerTag.test(text);
    })
  );
}

function workerInputProof(text: string | null, worker?: WorkerTurns) {
  if (!text || !worker?.inputs.size) return;
  const proof = worker.inputs.get(
    createHash("sha256").update(text).digest("hex"),
  );
  return proof && text.endsWith(`\n\nWorker attempt ID: ${proof.attemptId}`)
    ? proof
    : undefined;
}

interface TurnMatch {
  count: number;
  windows: Map<string | undefined, RolloutWindow | undefined>;
  inputs: Map<string, string | null>;
}

function newTurnMatch(): TurnMatch {
  return { count: 0, windows: new Map(), inputs: new Map() };
}

interface WorkerInputReceipt extends RolloutWindow {
  attemptId: string;
}

interface WorkerTurns {
  ids: Set<string>;
  inputs: Map<string, WorkerInputReceipt>;
  requiresProof: boolean;
}

interface CaptureWindow extends RolloutWindow {
  cutoffUnfinishedTurns?: boolean;
}

// A root thread can be reused. Only its exact submitted input opens a retained
// turn. Workers without receipted turns need a fresh session and one in-window turn.
async function* retainedTurnEvents(
  session: SessionLog,
  window: CaptureWindow,
  prompt: string | undefined,
  match: TurnMatch,
  worker?: WorkerTurns,
) {
  type Turn = {
    id: string | undefined;
    phase: "waiting" | "setup" | "active" | "receipt";
    window: RolloutWindow;
  };
  let turn: Turn | undefined;
  let sawStart = false;
  const begin = (selected: Turn, phase: Turn["phase"]) => {
    selected.phase = phase;
    match.count++;
    match.windows.set(selected.id, selected.window);
  };
  const finish = (timestamp: unknown) => {
    if (turn && turn.phase !== "waiting") {
      // An undated boundary cannot tell us when a child was spawned.
      if (
        typeof timestamp !== "string" ||
        !Number.isFinite(Date.parse(timestamp))
      )
        match.windows.set(turn.id, undefined);
      else if (compareTimestamps(timestamp, turn.window.completedAt) < 0)
        turn.window.completedAt = timestamp;
    }
    turn = undefined;
  };
  for await (const event of ownSessionEvents(session, true)) {
    const payload = event["payload"];
    if (!isRecord(payload)) continue;
    const type = event["type"];
    const timestamp = event["timestamp"];
    const task = type === "event_msg" ? payload["type"] : undefined;
    if (task === "task_started") {
      finish(timestamp);
      sawStart = true;
      if (!inRolloutWindow(timestamp, window)) continue;
      const id =
        (typeof payload["turn_id"] === "string" && payload["turn_id"]) ||
        undefined;
      turn = {
        id,
        phase: "waiting",
        window: { startedAt: timestamp, completedAt: window.completedAt },
      };
      if (prompt === undefined && (!worker || (id && worker.ids.has(id))))
        begin(turn, "setup");
    }
    if (
      type === "session_meta" ||
      task === "thread_rolled_back" ||
      (turn?.id !== undefined &&
        "turn_id" in payload &&
        payload["turn_id"] !== turn.id) ||
      ("thread_id" in payload && payload["thread_id"] !== session.threadId) ||
      (turn &&
        (turn.phase === "receipt" || window.cutoffUnfinishedTurns) &&
        !inRolloutWindow(timestamp, turn.window))
    )
      finish(timestamp);
    const metadata =
      type === "response_item" ? asRecord(event["metadata"]) : undefined;
    // Compaction and inherited inputs can embed conversation from earlier turns.
    if (
      type === "compacted" ||
      metadata?.["compaction_output"] === true ||
      metadata?.["inherited_user_message"] === true
    ) {
      if (worker && turn?.phase === "waiting") finish(timestamp);
      continue;
    }
    // Host replay metadata can retain original images and other senders' input.
    if (type === "response_item") {
      const sequence = metadata?.["history_sequence"];
      if (isSafeNonNegativeInteger(sequence))
        event["metadata"] = { history_sequence: sequence };
      else delete event["metadata"];
    }
    const item =
      task === "item_started" || task === "item_completed"
        ? asRecord(payload["item"])
        : undefined;
    let input: string | null | undefined;
    if (item?.["type"] === "UserMessage")
      input = userText(item["content"], "text");
    else if (task === "user_message") input = plainUserText(payload, "message");
    else if (type === "response_item" && payload["role"] === "user") {
      input = userText(payload["content"], "input_text");
      // Codex injects the selected skill after the submitted UserMessage.
      const source = asRecord(
        payload["internal_chat_message_metadata_passthrough"],
      );
      const kinds = source?.["content_item_kinds"];
      if (
        input !== null &&
        turn?.id &&
        source?.["turn_id"] === turn.id &&
        Array.isArray(kinds) &&
        kinds.length === 1 &&
        kinds[0] === "skills.selected_skill_instructions"
      )
        continue;
    }

    if (input !== undefined) {
      // Several user-role setup records can precede the native submitted
      // item. Further input after that item (or a reply) is a steer.
      if (turn?.phase === "active" || turn?.phase === "receipt")
        finish(timestamp);
      if (input === prompt) {
        if (
          turn?.phase === "waiting" &&
          inRolloutWindow(timestamp, turn.window)
        ) {
          turn.window.startedAt = timestamp;
          begin(turn, "setup");
        } else if (!sawStart && inRolloutWindow(timestamp, window)) {
          // Direct Deep Scan injects one known user item without starting a model turn.
          match.count++;
          match.windows.set(undefined, undefined);
          yield event;
        }
        if (turn?.phase === "setup") yield event;
      } else if (prompt !== undefined) {
        if (turn?.phase === "setup") finish(timestamp);
      } else if (!worker && hasWorkerTag(item ?? payload)) {
        // A missing receipt must not permit fallback to a tagged request.
        match.windows.clear();
        return;
      }
      const proof =
        task === "item_completed" && workerInputProof(input, worker);
      if (proof) {
        // Reject a replay anywhere in this thread, even outside the receipt window.
        if (match.inputs.has(proof.attemptId)) {
          match.windows.clear();
          return;
        }
        match.inputs.set(proof.attemptId, null);
        if (
          turn?.phase === "waiting" &&
          turn.id &&
          payload["thread_id"] === session.threadId &&
          payload["turn_id"] === turn.id &&
          inRolloutWindow(turn.window.startedAt, proof) &&
          inRolloutWindow(timestamp, proof) &&
          inRolloutWindow(timestamp, turn.window)
        ) {
          match.inputs.set(proof.attemptId, turn.id);
          turn.window.startedAt = timestamp;
          if (compareTimestamps(proof.completedAt, window.completedAt) < 0)
            turn.window.completedAt = proof.completedAt;
          begin(turn, "receipt");
        }
      }
      if (task === "item_completed" || task === "user_message") {
        if (turn?.phase === "waiting") finish(timestamp);
        else if (turn?.phase === "setup") turn.phase = "active";
      }
      // Never export the submitted worker prompt.
      continue;
    }
    if (!turn) continue;
    const output =
      (type === "response_item" &&
        payload["role"] !== "developer" &&
        payload["role"] !== "system") ||
      task === "agent_message" ||
      task === "agent_reasoning" ||
      item?.["type"] === "AgentMessage";
    if (output && turn.phase === "waiting") {
      finish(timestamp);
      continue;
    }
    if (output && turn.phase === "setup") turn.phase = "active";
    if (turn.phase !== "waiting") yield event;
    if (task === "task_complete" || task === "turn_aborted") finish(timestamp);
  }
}

export interface ScanRolloutSession {
  attribution?: "recorded" | "inferred";
  threadId: string;
  parentThreadId: string | null;
  events(): AsyncIterable<Record<string, unknown>>;
}

async function readWorkerTurns(
  store: { directory: string; scanId: string } | undefined,
  window: RolloutWindow,
  registered: Set<string>,
) {
  const workerTurns = new Map<string, WorkerTurns>();
  if (!store) return workerTurns;
  try {
    for await (const [attemptId, receipt] of workerUsageReceipts(store)) {
      const threadId = receipt["threadId"];
      const kind = receipt["kind"];
      if (
        (kind !== "compare" && kind !== "discovery") ||
        typeof threadId !== "string" ||
        !inRolloutWindow(receipt["startedAt"], window)
      )
        continue;
      // A comparison receipt identifies a standalone session. Discovery retries
      // also need proof of the individual turns in a reused thread.
      registered.add(threadId);
      if (kind === "compare") continue;
      const previous = workerTurns.get(threadId);
      const worker = previous ?? {
        ids: new Set<string>(),
        inputs: new Map<string, WorkerInputReceipt>(),
        requiresProof: false,
      };
      worker.requiresProof ||=
        previous !== undefined ||
        receipt["resumed"] === true ||
        "inputSha256" in receipt;
      const nativeId = receipt["turnId"];
      if (typeof nativeId === "string" && nativeId) worker.ids.add(nativeId);
      else if (
        typeof receipt["inputSha256"] === "string" &&
        typeof receipt["observedAt"] === "string" &&
        ["failed", "succeeded", "canceled"].includes(String(receipt["outcome"]))
      ) {
        worker.inputs.set(receipt["inputSha256"], {
          attemptId,
          startedAt: receipt["startedAt"],
          completedAt: receipt["observedAt"],
        });
      }
      workerTurns.set(threadId, worker);
    }
  } catch {
    // Receipt storage is optional. Native session lineage still identifies workers.
  }
  return workerTurns;
}

/** Select only execution threads and their in-scan descendants for private export. */
export async function scanRolloutSessions(
  options: CaptureWindow & {
    codexHome: string | readonly string[];
    rootThreadId: string;
    rootPrompt?: string;
    executionThreadIds?: readonly string[];
    workerReceipts?: { directory: string; scanId: string };
  },
) {
  const registered = new Set([
    options.rootThreadId,
    ...(options.executionThreadIds ?? []),
  ]);
  const workerTurns = await readWorkerTurns(
    options.workerReceipts,
    options,
    registered,
  );
  const sessions = await selectSessionCopies(
    {
      scanId: options.rootThreadId,
      executionThreadIds: [...registered],
      codexHome: options.codexHome,
      allowMissingRoot: true,
    },
    options,
  );
  type Capture = {
    match: TurnMatch;
    events(match: TurnMatch): AsyncIterable<Record<string, unknown>>;
  };
  const byId = new Map(sessions.map((copies) => [copies[0].threadId, copies]));
  const captures = new Map<string, Promise<Capture | null>>();
  function capture(id: string) {
    const inspection = captures.get(id) ?? inspect(id);
    captures.set(id, inspection);
    return inspection;
  }
  async function inspect(id: string): Promise<Capture | null> {
    const copies = byId.get(id);
    if (!copies) return null;
    const session = await completeSession(copies);
    const { timestamp, parentThreadId } = session;
    const prompt = id === options.rootThreadId ? options.rootPrompt : undefined;
    const worker = prompt === undefined ? workerTurns.get(id) : undefined;
    // A retry receipt prevents the single-turn fallback even if only one
    // task survives in the rollout and no receipt has a native turn ID.
    const proofs =
      worker && (worker.requiresProof || worker.ids.size) ? worker : undefined;
    if (
      prompt === undefined &&
      !proofs &&
      !inRolloutWindow(session.timestamp, options)
    )
      return null;
    if (!registered.has(id)) {
      const parent = parentThreadId && (await capture(parentThreadId));
      // Spawn metadata names a parent thread, not its turn. Creation at the
      // very same clock tick as either boundary cannot prove ownership.
      if (
        !timestamp ||
        !parent ||
        !parent.match.windows
          .values()
          .some(
            (window) =>
              window !== undefined &&
              compareTimestamps(timestamp, window.startedAt) > 0 &&
              compareTimestamps(timestamp, window.completedAt) < 0,
          )
      )
        return null;
    }
    const window =
      timestamp && compareTimestamps(timestamp, options.startedAt) > 0
        ? { ...options, startedAt: timestamp }
        : options;
    const events = (match: TurnMatch) =>
      retainedTurnEvents(session, window, prompt, match, proofs);
    const match = newTurnMatch();
    // Establish uniqueness without keeping whole rollouts in memory.
    for await (const _ of events(match)) {
      /* drain */
    }
    // Only worker receipts can identify several distinct turns in one thread.
    return match.windows.size > 0 &&
      match.count === (proofs ? match.windows.size : 1)
      ? { match, events }
      : null;
  }
  const available = sessions.map<ScanRolloutSession>(
    ([{ threadId, parentThreadId }]) => ({
      attribution: registered.has(threadId) ? "recorded" : "inferred",
      threadId,
      parentThreadId:
        parentThreadId &&
        (registered.has(parentThreadId) || byId.has(parentThreadId))
          ? parentThreadId
          : null,
      async *events() {
        const selected = await capture(threadId);
        if (!selected) return;
        const match = newTurnMatch();
        yield* selected.events(match);
        if (!isDeepStrictEqual(match, selected.match))
          throw new CodexSecurityError(
            "The selected rollout turn changed before export.",
          );
      },
    }),
  );
  return { rootThreadIds: [...registered], sessions: available };
}
