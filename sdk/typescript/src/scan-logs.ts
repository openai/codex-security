import { createHash } from "node:crypto";
import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import {
  firstNativeSessionLine,
  parseSessionLine,
  sessionLines,
} from "./session-lines.js";
import { asRecord, isRecord } from "./record.js";
import { isSafeNonNegativeInteger } from "./value.js";
import { sessionFiles, workerUsageReceipts } from "./cost.js";
import { CodexSecurityError } from "./errors.js";
import type { JsonObject } from "./config.js";
import {
  isScanArtifactDirectory,
  sessionOwnsTurn,
  sessionParentThreadId,
  sessionStartedAt,
} from "./scan-sessions.js";
import { compareTimestamps } from "./timestamps.js";
import { shortArchivePrefix } from "./scan-archive-path.js";

interface ScanLogOptions {
  scanId: string;
  threadId?: string;
  threadIds?: readonly string[];
  executionThreadIds?: readonly string[];
  codexHome: string | readonly string[];
  scanDirectory?: string;
  startedAt?: string;
  completedAt?: string | null;
  logCompletedAt?: string | null;
  allowMissingRoot?: boolean;
}

export type ScanLogSource = JsonObject & {
  scanId: string;
  continuationThreadId?: string;
  threadIds?: string[];
  executionThreadIds?: string[];
  mode?: string;
  scanDir?: string;
  logCompletedAt?: string | null;
  lifecycle?: { startedAt: string; finishedAt?: string | null };
  progress?: { status?: string; updatedAt?: string };
};

export function isTerminalScanProgress(
  value: unknown,
): value is Record<string, unknown> {
  return (
    isRecord(value) &&
    (value["status"] === "complete" ||
      value["status"] === "failed" ||
      value["status"] === "canceled")
  );
}

export function savedScanLogBoundaries(scan: ScanLogSource) {
  const status = scan.progress?.status;
  const terminal = isTerminalScanProgress(scan.progress);
  return {
    // Legacy completion still bounds inferred workers, but cannot identify the
    // final scan turn when sealed artifacts were completed before a resume.
    completedAt:
      status === "running"
        ? null
        : terminal
          ? (scan.lifecycle?.finishedAt ?? scan.progress?.updatedAt ?? "")
          : "",
    logCompletedAt: terminal ? (scan.logCompletedAt ?? null) : null,
  };
}

export function readSavedScanLogs(
  scan: ScanLogSource,
  codexHome: string | readonly string[],
  options: { allowMissingRoot?: boolean } = {},
) {
  const threadId = scan.continuationThreadId;
  if (!threadId && !options.allowMissingRoot) {
    throw new CodexSecurityError(
      `No session is associated with scan ${scan.scanId}.`,
    );
  }
  return readScanLogs({
    scanId: scan.scanId,
    threadId: threadId ?? scan.threadIds?.[0],
    threadIds: scan.threadIds,
    executionThreadIds: scan.executionThreadIds ?? [],
    codexHome,
    allowMissingRoot: options.allowMissingRoot,
    scanDirectory: scan.mode === "deep" ? scan.scanDir : undefined,
    startedAt: scan.lifecycle?.startedAt,
    ...savedScanLogBoundaries(scan),
  });
}

type SessionLog = NonNullable<Awaited<ReturnType<typeof findScanSession>>>;

type HeaderDamage = { error?: unknown };

async function* scanSessions(
  directory: string,
  damage: HeaderDamage,
  indexing = false,
) {
  for await (const path of sessionFiles(directory)) {
    const first = await firstSessionEvent(path, damage).catch((error) => {
      if (!indexing) throw error;
      return undefined;
    });
    if (first?.["type"] !== "session_meta" || !isRecord(first["payload"]))
      continue;
    const metadata = first["payload"];
    const threadId = metadata["id"];
    if (typeof threadId !== "string") continue;
    yield {
      threadId,
      parentThreadId: sessionParentThreadId(metadata, !indexing),
      startedAt: sessionStartedAt(metadata["timestamp"]),
      timestamp:
        typeof metadata["timestamp"] === "string"
          ? metadata["timestamp"]
          : null,
      workingDirectory:
        typeof metadata["cwd"] === "string" ? metadata["cwd"] : null,
      path,
    };
  }
}

export async function findScanSession(codexHome: string, threadId: string) {
  const damage: HeaderDamage = {};
  for await (const session of scanSessions(
    join(codexHome, "sessions"),
    damage,
  )) {
    if (session.threadId === threadId) return session;
  }
  if (damage.error) throw damage.error;
  return null;
}

interface RolloutWindow {
  cutoffUnfinishedTurns?: boolean;
  startedAt: string;
  completedAt: string;
}

function inRolloutWindow(
  timestamp: unknown,
  window: RolloutWindow,
): timestamp is string {
  return (
    typeof timestamp === "string" &&
    compareTimestamps(timestamp, window.startedAt) >= 0 &&
    compareTimestamps(timestamp, window.completedAt) < 0
  );
}

function startsAfterCompletion(
  timestamp: unknown,
  completedAt: unknown,
): boolean {
  return (
    typeof timestamp === "string" &&
    typeof completedAt === "string" &&
    compareTimestamps(timestamp, completedAt) >= 0
  );
}

async function selectSessionCopies(
  options: ScanLogOptions,
  window?: RolloutWindow,
) {
  const logs = new Map<string, [SessionLog, ...SessionLog[]]>();
  const homes = new Set(
    typeof options.codexHome === "string"
      ? [options.codexHome]
      : options.codexHome,
  );
  const damage: HeaderDamage = {};
  for (const directory of ["sessions", "archived_sessions"]) {
    for (const home of homes) {
      for await (const session of scanSessions(
        join(home, directory),
        damage,
        window !== undefined,
      )) {
        const copies = logs.get(session.threadId);
        if (copies === undefined) logs.set(session.threadId, [session]);
        else copies.push(session);
      }
    }
  }

  const root = options.threadId ? logs.get(options.threadId)?.[0] : undefined;
  if (root === undefined && !options.allowMissingRoot) {
    if (damage.error) throw damage.error;
    throw new CodexSecurityError(
      `No saved session logs are available for scan ${options.scanId}.`,
    );
  }

  const included = new Set([
    ...(options.threadId ? [options.threadId] : []),
    ...(options.threadIds ?? []),
    ...(options.executionThreadIds ?? []),
  ]);
  // A Desktop owner can contain other work. Include its log without treating
  // the whole conversation tree as part of this scan.
  const traversed = new Set(options.executionThreadIds ?? included);
  const children = Map.groupBy(
    logs.values().map(([session]) => session),
    (session) => session.parentThreadId,
  );
  // Comparisons have no spawn edge. The saved scan window also works for a
  // shared Desktop owner, whose unrelated child threads must stay excluded.
  const startedAt =
    options.startedAt === undefined
      ? root && traversed.has(root.threadId)
        ? root.startedAt
        : null
      : sessionStartedAt(options.startedAt);
  if (options.scanDirectory && startedAt !== null) {
    const directories = [options.scanDirectory];
    const name = basename(options.scanDirectory);
    const parent = dirname(options.scanDirectory);
    const originals = new Set<string>();
    for (const marker of name.matchAll(/\.previous-/g)) {
      if (marker.index)
        originals.add(join(parent, name.slice(0, marker.index)));
    }
    if (name.startsWith(".previous-")) {
      // A short archive has no readable source name. Only already-bound
      // sessions can supply a sibling whose complete filename matches its hash.
      const boundCwds = [
        root?.workingDirectory,
        ...Array.from(traversed, (id) => logs.get(id)?.[0].workingDirectory),
      ];
      for (const cwd of boundCwds) {
        if (!cwd) continue;
        const path = relative(parent, cwd);
        const sibling = path.split(sep, 1)[0];
        if (
          sibling &&
          sibling !== ".." &&
          !isAbsolute(path) &&
          name.startsWith(shortArchivePrefix(sibling))
        ) {
          originals.add(join(parent, sibling));
        }
      }
    }
    for (const original of originals) {
      // A Desktop owner can work outside the scan directory. Its registered
      // workers provide the same binding after archiving the output.
      if (
        (root?.workingDirectory != null &&
          relative(original, root.workingDirectory) === "") ||
        Array.from(traversed).some((threadId) => {
          const cwd = logs.get(threadId)?.[0].workingDirectory;
          return cwd != null && isScanArtifactDirectory(original, cwd);
        })
      )
        directories.push(original);
    }
    for (const session of children.get(null) ?? []) {
      if (
        session !== root &&
        belongsToScan(session, directories, startedAt, options)
      ) {
        included.add(session.threadId);
        traversed.add(session.threadId);
      }
    }
  }
  for (const parentId of traversed) {
    for (const session of children.get(parentId) ?? []) {
      if (window && !inRolloutWindow(session.timestamp, window)) continue;
      if (startsAfterCompletion(session.timestamp, options.logCompletedAt))
        continue;
      included.add(session.threadId);
      traversed.add(session.threadId);
    }
  }
  // A damaged header might belong to a missing owner or registered worker.
  if (!window && damage.error && (!included.size || !included.isSubsetOf(logs)))
    throw damage.error;
  return [...included].flatMap((id) => {
    const copies = logs.get(id);
    return copies ? [copies] : [];
  });
}

async function completeSession(copies: [SessionLog, ...SessionLog[]]) {
  let session = copies[0];
  for (const copy of copies.slice(1)) {
    if (await extendsSessionLog(session.path, copy.path)) session = copy;
  }
  return session;
}

async function* ownSessionEvents(session: SessionLog, verify = false) {
  let replaying = false;
  let first = true;
  for await (const event of sessionEvents(session.path, undefined, verify)) {
    const payload = event["payload"];
    const meta = event["type"] === "session_meta" && isRecord(payload);
    if (verify && first && (!meta || payload["id"] !== session.threadId)) {
      throw new CodexSecurityError(
        "The selected rollout changed before export.",
      );
    }
    first = false;
    if (meta) replaying = payload["id"] !== session.threadId;
    if (replaying) {
      if (
        event["type"] !== "event_msg" ||
        !isRecord(payload) ||
        payload["type"] !== "task_started" ||
        !sessionOwnsTurn(session, payload)
      )
        continue;
      replaying = false;
    }
    yield event;
  }
  if (verify && first)
    throw new CodexSecurityError("The selected rollout is unavailable.");
}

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

// A root thread can be reused. Only its exact submitted input opens a retained
// turn. Workers without receipted turns need a fresh session and one in-window turn.
async function* retainedTurnEvents(
  session: SessionLog,
  window: RolloutWindow,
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
      (turn?.phase === "receipt" && !inRolloutWindow(timestamp, turn.window)) ||
      (window.cutoffUnfinishedTurns &&
        startsAfterCompletion(timestamp, window.completedAt))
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
    else if (type === "response_item" && payload["role"] === "user")
      input = userText(payload["content"], "input_text");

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

/** Select only execution threads and their in-scan descendants for private export. */
export async function scanRolloutSessions(
  options: RolloutWindow & {
    codexHome: string | readonly string[];
    rootThreadId: string;
    rootPrompt?: string;
    executionThreadIds?: readonly string[];
    workerReceipts?: { directory: string; scanId: string };
  },
): Promise<ScanRolloutSession[]> {
  const registered = new Set([
    options.rootThreadId,
    ...(options.executionThreadIds ?? []),
  ]);
  const workerTurns = new Map<string, WorkerTurns>();
  if (options.workerReceipts) {
    try {
      for await (const [attemptId, receipt] of workerUsageReceipts(
        options.workerReceipts,
      )) {
        const threadId = receipt["threadId"];
        const kind = receipt["kind"];
        if (
          (kind !== "compare" && kind !== "discovery") ||
          typeof threadId !== "string" ||
          !inRolloutWindow(receipt["startedAt"], options)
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
          /^[a-f0-9]{64}$/u.test(receipt["inputSha256"]) &&
          typeof receipt["observedAt"] === "string" &&
          ["failed", "succeeded", "canceled"].includes(
            String(receipt["outcome"]),
          )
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
  }
  const sessions = await selectSessionCopies(
    {
      scanId: options.rootThreadId,
      executionThreadIds: [...registered],
      codexHome: options.codexHome,
      allowMissingRoot: true,
    },
    options,
  );
  const byId = new Map(sessions.map((copies) => [copies[0].threadId, copies]));
  type Capture = {
    match: TurnMatch;
    events(match: TurnMatch): AsyncIterable<Record<string, unknown>>;
  };
  const captures = new Map<string, Promise<Capture | null>>();
  function capture(id: string): Promise<Capture | null> {
    const cached = captures.get(id);
    if (cached) return cached;
    const result = (async () => {
      const copies = byId.get(id);
      if (!copies) return null;
      const session = await completeSession(copies);
      const prompt =
        id === options.rootThreadId ? options.rootPrompt : undefined;
      const worker = prompt === undefined ? workerTurns.get(id) : undefined;
      // A retry receipt prevents the single-turn fallback even if only one
      // task survives in the rollout and no receipt has a native turn ID.
      const proofs =
        worker && (worker.requiresProof || worker.ids.size)
          ? worker
          : undefined;
      if (
        prompt === undefined &&
        !proofs &&
        !inRolloutWindow(session.timestamp, options)
      )
        return null;
      if (!registered.has(id)) {
        const parent = session.parentThreadId
          ? await capture(session.parentThreadId)
          : null;
        const { timestamp } = session;
        // Spawn metadata names a parent thread, not its turn. Creation at the
        // very same clock tick as either boundary cannot prove ownership.
        if (
          !timestamp ||
          !parent?.match.windows
            .values()
            .some(
              (window) =>
                window !== undefined &&
                compareTimestamps(timestamp, window.startedAt) > 0 &&
                inRolloutWindow(timestamp, window),
            )
        )
          return null;
      }
      const window =
        session.timestamp &&
        compareTimestamps(session.timestamp, options.startedAt) > 0
          ? { ...options, startedAt: session.timestamp }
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
    })();
    captures.set(id, result);
    return result;
  }
  return sessions.map(([session]) => ({
    attribution: registered.has(session.threadId) ? "recorded" : "inferred",
    threadId: session.threadId,
    parentThreadId:
      session.parentThreadId &&
      (registered.has(session.parentThreadId) ||
        byId.has(session.parentThreadId))
        ? session.parentThreadId
        : null,
    async *events() {
      const selected = await capture(session.threadId);
      if (!selected) return;
      const match = newTurnMatch();
      yield* selected.events(match);
      if (!isDeepStrictEqual(match, selected.match))
        throw new CodexSecurityError(
          "The selected rollout turn changed before export.",
        );
    },
  }));
}

export async function readScanLogs(options: ScanLogOptions) {
  const sessions: SessionLog[] = [];
  const events: Record<string, unknown>[] = [];
  for (const copies of await selectSessionCopies(options)) {
    const session = await completeSession(copies);
    sessions.push(session);
    for await (const event of ownSessionEvents(session)) {
      const payload = event["payload"];
      if (
        event["type"] === "event_msg" &&
        isRecord(payload) &&
        payload["type"] === "task_started" &&
        startsAfterCompletion(event["timestamp"], options.logCompletedAt)
      )
        break;
      events.push({ threadId: session.threadId, event });
    }
  }
  return {
    scanId: options.scanId,
    threadId: options.threadId ?? null,
    sessions: sessions.map(({ threadId, parentThreadId, path }) => ({
      threadId,
      parentThreadId,
      path,
    })),
    events,
  };
}

function belongsToScan(
  session: SessionLog,
  directories: string[],
  startedAt: number,
  options: ScanLogOptions,
): boolean {
  const cwd = session.workingDirectory;
  if (
    cwd === null ||
    session.startedAt === null ||
    session.startedAt < startedAt
  ) {
    return false;
  }
  const beforeCompletion =
    typeof options.logCompletedAt === "string" && session.timestamp !== null
      ? compareTimestamps(session.timestamp, options.logCompletedAt) < 0
      : options.completedAt == null ||
        session.startedAt < Date.parse(options.completedAt);
  return (
    beforeCompletion &&
    directories.some((root) => isScanArtifactDirectory(root, cwd))
  );
}

// Prefer a longer copy only when it preserves every event in the earlier copy.
// Identical or divergent copies keep the existing home/archive precedence.
async function extendsSessionLog(
  previousPath: string,
  path: string,
): Promise<boolean> {
  const events = sessionEvents(path);
  try {
    for await (const previous of sessionEvents(previousPath)) {
      const next = await events.next();
      if (next.done || !isDeepStrictEqual(previous, next.value)) return false;
    }
    return !(await events.next()).done;
  } finally {
    await events.return(undefined);
  }
}

async function firstSessionEvent(path: string, damage: HeaderDamage) {
  const event = parseSessionLine(await firstNativeSessionLine(path));
  if (event) return event;
  // Also handles metadata split across frames and malformed prefix lines.
  for await (const event of sessionEvents(path, damage)) return event;
}

async function* sessionEvents(
  path: string,
  damage?: HeaderDamage,
  strict = false,
) {
  try {
    for await (const line of sessionLines(path)) {
      const event = parseSessionLine(line);
      if (event) yield event;
      else if (strict && line.trim())
        throw new CodexSecurityError("The rollout contains an invalid event.");
    }
  } catch (error) {
    const code = asRecord(error)?.["code"];
    if (code === "ENOENT") return;
    // Only header lookup can defer an fzstd decoder error (numeric code).
    if (!damage || !path.endsWith(".zst") || typeof code !== "number")
      throw error;
    damage.error ??= error;
  }
}
