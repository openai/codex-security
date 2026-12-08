import { sha256Text } from "./contract-values.js";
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
import { sessionStartedAt } from "./scan-sessions.js";
import { compareTimestamps } from "./timestamps.js";
import { isNonEmptyString, isSafeNonNegativeInteger } from "./value.js";

const workerTag = /\n\nWorker attempt ID: [0-9a-f-]{36}$/u;

function userInput(
  message: Record<string, unknown>,
  kind?: "text" | "input_text",
) {
  const parts = kind ? message["content"] : [message];
  const field = kind ? "text" : "message";
  if (!Array.isArray(parts)) return { text: null, tagged: false };
  // The submitted SDK prompt is one plain part without attachments or annotations.
  const part = parts.length === 1 ? asRecord(parts[0]) : undefined;
  const text = part?.[field];
  const plain =
    part &&
    typeof text === "string" &&
    (!kind || part["type"] === kind) &&
    !Object.values(part).some((v) => Array.isArray(v) && v.length);
  // Even an annotated part can signal a worker with a missing receipt.
  const tagged = parts.some((value: unknown) => {
    const text = asRecord(value)?.[field];
    return typeof text === "string" && workerTag.test(text);
  });
  return { text: plain ? text : null, tagged };
}

function workerInputProof(text: string | null, worker?: WorkerTurns) {
  if (!text || !worker?.inputs.size) return;
  const proof = worker.inputs.get(sha256Text(text));
  return proof && text.endsWith(`\n\nWorker attempt ID: ${proof.attemptId}`)
    ? proof
    : undefined;
}

interface Turn extends RolloutWindow {
  id: string | undefined;
  phase: "waiting" | "setup" | "active";
  // Several turns can share a thread only when each has its own binding.
  bound: boolean;
  attemptId?: string;
}

function ownsChild(
  turns: Turn[],
  createdAt: string | null,
  startedAt: string,
  parentId: unknown,
) {
  if (parentId !== undefined)
    return turns.some(
      (t) => t.id === parentId && inRolloutWindow(startedAt, t),
    );
  // A spawn known by timing alone is ambiguous at either boundary.
  return turns.some(
    (t) =>
      inRolloutWindow(createdAt, t) &&
      compareTimestamps(createdAt, t.startedAt) > 0,
  );
}

interface WorkerInputReceipt extends RolloutWindow {
  attemptId: string;
}

interface WorkerTurns {
  ids: Set<string>;
  inputs: Map<string, WorkerInputReceipt>;
}

interface CaptureWindow extends RolloutWindow {
  cutoffUnfinishedTurns?: boolean;
}

// The coordinator is bound by its submitted prompt. Workers can be bound
// by receipts or by native parent-turn IDs, including repeated follow-ups.
async function* retainedTurnEvents(
  session: SessionLog,
  window: CaptureWindow,
  selected: Turn[],
  prompt?: string,
  worker?: WorkerTurns,
  parent?: Turn[],
) {
  let turn: Turn | undefined;
  let sawStart = false;
  let tasks = 0;
  const seenInputs = new Set<string>();
  const begin = (candidate: Turn) => {
    candidate.phase = "setup";
    selected.push(candidate);
  };
  const finish = (timestamp: unknown) => {
    if (!turn) return;
    // An undated boundary supplies no window for inferring child ownership.
    if (typeof timestamp !== "string" || sessionStartedAt(timestamp) === null)
      turn.completedAt = turn.startedAt;
    else if (compareTimestamps(timestamp, turn.completedAt) < 0)
      turn.completedAt = timestamp;
    turn = undefined;
  };
  for await (const event of ownSessionEvents(session, { verify: true })) {
    const payload = event["payload"];
    if (!isRecord(payload)) continue;
    const type = event["type"];
    const timestamp = event["timestamp"];
    const task = type === "event_msg" ? payload["type"] : undefined;
    if (task === "task_started") {
      finish(timestamp);
      sawStart = true;
      if (!inRolloutWindow(timestamp, window)) continue;
      tasks++;
      const id = isNonEmptyString(payload["turn_id"])
        ? payload["turn_id"]
        : undefined;
      const parentId = asRecord(payload["turn_attribution"])?.[
        "parent_turn_id"
      ];
      if (parent && !ownsChild(parent, session.timestamp, timestamp, parentId))
        continue;
      turn = {
        id,
        startedAt: timestamp,
        completedAt: window.completedAt,
        phase: "waiting",
        bound: !!(id && (worker || (parent && parentId))),
      };
      if (prompt === undefined && (!worker || (id && worker.ids.has(id))))
        begin(turn);
    }
    if (
      type === "session_meta" ||
      task === "thread_rolled_back" ||
      (turn?.id !== undefined &&
        "turn_id" in payload &&
        payload["turn_id"] !== turn.id) ||
      ("thread_id" in payload && payload["thread_id"] !== session.threadId) ||
      (turn &&
        (turn.attemptId || window.cutoffUnfinishedTurns) &&
        !inRolloutWindow(timestamp, turn))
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
    let input: ReturnType<typeof userInput> | undefined;
    if (item?.["type"] === "UserMessage") input = userInput(item, "text");
    else if (task === "user_message") input = userInput(payload);
    else if (type === "response_item" && payload["role"] === "user") {
      input = userInput(payload, "input_text");
      // Codex injects the selected skill after the submitted UserMessage.
      const source = asRecord(
        payload["internal_chat_message_metadata_passthrough"],
      );
      const kinds = source?.["content_item_kinds"];
      if (
        input.text !== null &&
        turn?.id &&
        source?.["turn_id"] === turn.id &&
        isDeepStrictEqual(kinds, ["skills.selected_skill_instructions"])
      )
        continue;
    }

    if (input !== undefined) {
      // Several user-role setup records can precede the native submitted
      // item. Further input after that item (or a reply) is a steer.
      if (turn?.phase === "active") finish(timestamp);
      if (input.text === prompt) {
        if (turn?.phase === "waiting" && inRolloutWindow(timestamp, turn)) {
          turn.startedAt = timestamp;
          begin(turn);
        } else if (!sawStart && inRolloutWindow(timestamp, window)) {
          // Direct Deep Scan injects one known user item without starting a model turn.
          selected.push({
            id: undefined,
            phase: "active",
            startedAt: timestamp,
            completedAt: timestamp,
            bound: false,
          });
          yield event;
        }
        if (turn?.phase === "setup") yield event;
      } else if (prompt !== undefined) {
        if (turn?.phase === "setup") finish(timestamp);
      } else if (!worker && input.tagged) {
        // A missing receipt must not permit fallback to a tagged request.
        selected.length = 0;
        return;
      }
      const proof =
        task === "item_completed" && workerInputProof(input.text, worker);
      if (proof) {
        // Reject a replay anywhere in this thread, even outside the receipt window.
        if (seenInputs.has(proof.attemptId)) {
          selected.length = 0;
          return;
        }
        seenInputs.add(proof.attemptId);
        if (
          turn?.phase === "waiting" &&
          turn.id &&
          payload["thread_id"] === session.threadId &&
          payload["turn_id"] === turn.id &&
          inRolloutWindow(turn.startedAt, proof) &&
          inRolloutWindow(timestamp, proof) &&
          inRolloutWindow(timestamp, turn)
        ) {
          turn.attemptId = proof.attemptId;
          turn.startedAt = timestamp;
          if (compareTimestamps(proof.completedAt, window.completedAt) < 0)
            turn.completedAt = proof.completedAt;
          begin(turn);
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
  // Count even rejected tasks before allowing a timing-only worker match.
  const candidates = prompt === undefined ? tasks : selected.length;
  if (candidates > 1 && selected.some((t) => !t.bound)) selected.length = 0;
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
) {
  const workerTurns = new Map<string, WorkerTurns | undefined>();
  if (!store) return workerTurns;
  try {
    for await (const [attemptId, receipt] of workerUsageReceipts(store)) {
      const threadId = receipt["threadId"];
      const kind = receipt["kind"];
      if (
        (kind !== "compare" && kind !== "discovery") ||
        !isNonEmptyString(threadId) ||
        !inRolloutWindow(receipt["startedAt"], window)
      )
        continue;
      if (kind === "compare") {
        if (!workerTurns.has(threadId)) workerTurns.set(threadId, undefined);
        continue;
      }
      const nativeId = receipt["turnId"];
      // A standalone legacy worker has only a thread binding. Once a second
      // attempt or an input digest exists, require proof for each turn.
      if (
        !workerTurns.has(threadId) &&
        !nativeId &&
        !receipt["resumed"] &&
        !("inputSha256" in receipt)
      ) {
        workerTurns.set(threadId, undefined);
        continue;
      }
      const worker = workerTurns.get(threadId) ?? {
        ids: new Set<string>(),
        inputs: new Map<string, WorkerInputReceipt>(),
      };
      if (isNonEmptyString(nativeId)) worker.ids.add(nativeId);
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
  const workers = await readWorkerTurns(options.workerReceipts, options);
  const registered = new Set([
    options.rootThreadId,
    ...(options.executionThreadIds ?? []),
    ...workers.keys(),
  ]);
  const rootThreadIds = [...registered];
  const byId = await selectSessionCopies(
    {
      scanId: options.rootThreadId,
      executionThreadIds: rootThreadIds,
      codexHome: options.codexHome,
      allowMissingRoot: true,
    },
    options,
  );
  type Capture = {
    turns: Turn[];
    events(selected: Turn[]): ReturnType<typeof retainedTurnEvents>;
  };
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
    const worker = prompt === undefined ? workers.get(id) : undefined;
    if (prompt === undefined && !worker && !inRolloutWindow(timestamp, options))
      return null;
    let parent: Turn[] | undefined;
    if (!registered.has(id)) {
      parent = parentThreadId
        ? (await capture(parentThreadId))?.turns
        : undefined;
      if (!parent) return null;
    }
    const window =
      timestamp && compareTimestamps(timestamp, options.startedAt) > 0
        ? { ...options, startedAt: timestamp }
        : options;
    const events = (selected: Turn[]) =>
      retainedTurnEvents(session, window, selected, prompt, worker, parent);
    const turns: Turn[] = [];
    // Establish uniqueness without keeping whole rollouts in memory.
    for await (const _ of events(turns)) {
      /* drain */
    }
    if (!turns.length || new Set(turns.map((t) => t.id)).size !== turns.length)
      return null;
    return { turns, events };
  }
  const available = [...byId.values()].map<ScanRolloutSession>(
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
        const turns: Turn[] = [];
        yield* selected.events(turns);
        if (!isDeepStrictEqual(turns, selected.turns))
          throw new CodexSecurityError(
            "The selected rollout turn changed before export.",
          );
      },
    }),
  );
  return { rootThreadIds, sessions: available };
}
