import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import {
  firstNativeSessionLine,
  type HeaderDamage,
  parseSessionLine,
  sessionLines,
} from "./session-lines.js";
import { asRecord, isRecord } from "./record.js";
import { sessionFiles } from "./cost.js";
import { CodexSecurityError } from "./errors.js";
import type { JsonObject } from "./config.js";
import {
  attributedScanThreads,
  isAttributedScanEvent,
  isScanArtifactDirectory,
  sessionOwnsTurn,
  sessionParentThreadId,
  sessionStartedAt,
  type ScanExecutionAttribution,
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
  executionAttribution?: ScanExecutionAttribution | null;
}

export type ScanLogSource = JsonObject & {
  scanId: string;
  continuationThreadId?: string;
  threadIds?: string[];
  executionThreadIds?: string[];
  executionAttribution?: ScanExecutionAttribution | null;
  mode?: string;
  scanDir?: string;
  logCompletedAt?: string | null;
  lifecycle?: { startedAt: string; finishedAt?: string | null };
  progress?: { status?: string; updatedAt?: string };
};

export function savedScanLogBoundaries(scan: ScanLogSource) {
  const status = scan.progress?.status;
  const terminal =
    status === "complete" || status === "failed" || status === "canceled";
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
    executionAttribution: scan.executionAttribution,
    codexHome,
    allowMissingRoot: options.allowMissingRoot,
    scanDirectory: scan.mode === "deep" ? scan.scanDir : undefined,
    startedAt: scan.lifecycle?.startedAt,
    ...savedScanLogBoundaries(scan),
  });
}

type SessionLog = NonNullable<Awaited<ReturnType<typeof findScanSession>>>;

async function* scanSessions(directory: string, damage: HeaderDamage) {
  for await (const path of sessionFiles(directory)) {
    const first = await firstSessionEvent(path, damage);
    if (first?.["type"] !== "session_meta" || !isRecord(first["payload"]))
      continue;
    const metadata = first["payload"];
    const threadId = metadata["id"];
    if (typeof threadId !== "string") continue;
    yield {
      threadId,
      parentThreadId: sessionParentThreadId(metadata),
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

export async function readScanLogs(options: ScanLogOptions) {
  const logs = new Map<string, [SessionLog, ...SessionLog[]]>();
  const homes = new Set(
    typeof options.codexHome === "string"
      ? [options.codexHome]
      : options.codexHome,
  );
  const workerHome = options.executionAttribution?.codexHome;
  if (workerHome) homes.add(workerHome);
  const damage: HeaderDamage = {};
  for (const directory of ["sessions", "archived_sessions"]) {
    for (const home of homes) {
      for await (const session of scanSessions(join(home, directory), damage)) {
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

  const startsAfterCompletion = (timestamp: unknown) =>
    typeof options.logCompletedAt === "string" &&
    typeof timestamp === "string" &&
    compareTimestamps(timestamp, options.logCompletedAt) >= 0;

  const attribution = options.executionAttribution?.legacy
    ? null
    : options.executionAttribution;
  const children = Map.groupBy(
    logs.values().map(([session]) => session),
    (session) => session.parentThreadId,
  );
  const included = attribution
    ? attributedScanThreads(children, attribution)
    : new Set([
        ...(options.threadId ? [options.threadId] : []),
        ...(options.threadIds ?? []),
        ...(options.executionThreadIds ?? []),
      ]);
  // A Desktop owner can contain other work. Include its log without treating
  // the whole conversation tree as part of this scan.
  const traversed = new Set(
    attribution?.executionThreadIds ?? options.executionThreadIds ?? included,
  );
  // Comparisons have no spawn edge. The saved scan window also works for a
  // shared Desktop owner, whose unrelated child threads must stay excluded.
  const scanStart = attribution?.startedAt ?? options.startedAt;
  const completedAt = attribution
    ? attribution.completedAt
    : options.completedAt;
  const startedAt =
    scanStart === undefined && root && traversed.has(root.threadId)
      ? root.timestamp
      : scanStart;
  if (
    options.scanDirectory &&
    typeof startedAt === "string" &&
    sessionStartedAt(startedAt) !== null
  ) {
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
        belongsToScan(session, directories, startedAt, {
          ...options,
          completedAt,
        })
      ) {
        included.add(session.threadId);
        traversed.add(session.threadId);
      }
    }
  }
  for (const parentId of traversed) {
    for (const session of children.get(parentId) ?? []) {
      if (startsAfterCompletion(session.timestamp)) continue;
      included.add(session.threadId);
      traversed.add(session.threadId);
    }
  }
  // A damaged header might belong to a missing owner or registered worker.
  if (damage.error && (!included.size || !included.isSubsetOf(logs)))
    throw damage.error;
  const eventsForComparison = attribution
    ? selectedEvents
    : (session: SessionLog) => sessionEvents(session.path);
  const sessions: SessionLog[] = [];
  for (const threadId of included) {
    const copies = logs.get(threadId);
    if (copies === undefined) continue;
    let session = copies[0];
    for (const copy of copies.slice(1)) {
      if (
        await extendsSessionLog(
          eventsForComparison(session),
          eventsForComparison(copy),
        )
      )
        session = copy;
    }
    sessions.push(session);
  }
  const events: Record<string, unknown>[] = [];
  // Explicit attribution already filters turns. Otherwise retain both boundary turns.
  const logStart =
    !attribution &&
    (options.completedAt === null ||
      sessionStartedAt(options.logCompletedAt) !== null)
      ? options.startedAt
      : undefined;
  for (const session of sessions) {
    let pendingTurn:
      { index: number; start: number; beforeScan: boolean } | undefined;
    let inTurn = false;
    for await (const event of selectedEvents(session)) {
      const message =
        event["type"] === "event_msg" ? asRecord(event["payload"]) : undefined;
      const taskStarted = message?.["type"] === "task_started";
      const timestamp = event["timestamp"];
      if (taskStarted) {
        // Another start ends an interrupted turn. Keep the preamble.
        if (pendingTurn?.beforeScan) events.length = pendingTurn.index;
        pendingTurn = {
          index: pendingTurn?.index ?? events.length,
          start: events.length,
          beforeScan: false,
        };
      }
      // Bound orphaned messages by their own time.
      inTurn ||= taskStarted;
      if (
        !attribution &&
        !inTurn &&
        (message || event["type"] === "response_item") &&
        typeof timestamp === "string" &&
        (startsAfterCompletion(timestamp) ||
          (logStart !== undefined &&
            compareTimestamps(timestamp, logStart) < 0))
      )
        continue;
      if (
        message?.["type"] === "task_complete" ||
        message?.["type"] === "turn_aborted"
      )
        inTurn = false;
      if (
        pendingTurn &&
        logStart !== undefined &&
        typeof timestamp === "string"
      ) {
        // A later event can place a turn even when its start has no timestamp.
        const order = compareTimestamps(timestamp, logStart);
        if (order >= 0) pendingTurn = undefined;
        else if (order < 0) {
          if (
            message?.["type"] === "task_complete" ||
            message?.["type"] === "turn_aborted"
          ) {
            events.length = pendingTurn.index;
            pendingTurn = undefined;
            continue;
          }
          // Earlier undated turns ended before the scan. The current turn
          // may still cross the boundary, so keep it from its start.
          const { index, start, beforeScan } = pendingTurn;
          if (!beforeScan && index < start) events.splice(index, start - index);
          pendingTurn.beforeScan = true;
        }
      }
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

  // Recorded completion can precede the scan turn's final response. Keep that
  // turn's remaining events, then stop before a post-completion turn starts.
  async function* selectedEvents(session: SessionLog) {
    let replaying = false;
    let finishingOwnerTurn = false;
    const completedAt = attribution?.completedAt;
    let turnId: string | null = null;
    for await (const event of sessionEvents(session.path)) {
      const payload = event["payload"];
      const turnMarker =
        event["type"] === "turn_context" ||
        (isRecord(payload) && payload["type"] === "task_started");
      if (
        turnMarker &&
        isRecord(payload) &&
        typeof payload["turn_id"] === "string"
      )
        turnId = payload["turn_id"];
      if (event["type"] === "session_meta" && isRecord(payload)) {
        replaying = payload["id"] !== session.threadId;
        finishingOwnerTurn = false;
      }
      const taskStarted =
        event["type"] === "event_msg" &&
        isRecord(payload) &&
        payload["type"] === "task_started";
      if (replaying) {
        if (!taskStarted || !sessionOwnsTurn(session, payload)) continue;
        replaying = false;
      }
      if (taskStarted && startsAfterCompletion(event["timestamp"])) break;
      const time = event["timestamp"];
      const completionOrder =
        typeof time === "string" && typeof completedAt === "string"
          ? compareTimestamps(time, completedAt)
          : Number.NaN;
      if (turnMarker) {
        finishingOwnerTurn =
          (finishingOwnerTurn || completionOrder <= 0) &&
          attribution?.owner.threadId === session.threadId &&
          typeof attribution.owner.turnId === "string" &&
          isRecord(payload) &&
          payload["turn_id"] === attribution.owner.turnId;
      }
      // Publication can precede the completion tool response and final message.
      // Extend the log only for the already-active, explicitly bound owner turn.
      const ownerTail =
        finishingOwnerTurn &&
        completionOrder > 0 &&
        isRecord(payload) &&
        (payload["turn_id"] === undefined || payload["turn_id"] === turnId);
      if (
        !attribution ||
        event["type"] === "session_meta" ||
        ownerTail ||
        isAttributedScanEvent(
          attribution,
          session.threadId,
          event["type"] === "token_usage_record" &&
            isRecord(payload) &&
            typeof payload["turn_id"] === "string"
            ? payload["turn_id"]
            : turnId,
          event["timestamp"],
        )
      ) {
        yield event;
      }
      if (
        event["type"] === "event_msg" &&
        isRecord(payload) &&
        (payload["type"] === "task_complete" ||
          payload["type"] === "turn_aborted")
      )
        finishingOwnerTurn = false;
    }
  }
}

function belongsToScan(
  session: SessionLog,
  directories: string[],
  startedAt: string,
  options: ScanLogOptions,
): boolean {
  const { workingDirectory: cwd, timestamp } = session;
  if (
    cwd === null ||
    timestamp === null ||
    session.startedAt === null ||
    compareTimestamps(timestamp, startedAt) < 0
  ) {
    return false;
  }
  const beforeCompletion =
    typeof options.logCompletedAt === "string"
      ? compareTimestamps(timestamp, options.logCompletedAt) < 0
      : options.completedAt == null ||
        compareTimestamps(timestamp, options.completedAt) < 0;
  return (
    beforeCompletion &&
    directories.some((root) => isScanArtifactDirectory(root, cwd))
  );
}

// Prefer a longer copy only when it preserves every event in the earlier copy.
// Identical or divergent copies keep the existing home/archive precedence.
async function extendsSessionLog(
  previousEvents: AsyncGenerator<Record<string, unknown>>,
  events: AsyncGenerator<Record<string, unknown>>,
): Promise<boolean> {
  try {
    for await (const previous of previousEvents) {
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

async function* sessionEvents(path: string, damage?: HeaderDamage) {
  try {
    for await (const line of sessionLines(path, damage)) {
      const event = parseSessionLine(line);
      if (event) yield event;
    }
  } catch (error) {
    if (asRecord(error)?.["code"] !== "ENOENT") throw error;
  }
}
