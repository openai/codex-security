import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { DuplicateJsonKey } from "./json-keys.js";
import {
  firstNativeSessionLine,
  type HeaderDamage,
  parseSessionLine,
  sessionLines,
} from "./session-lines.js";
import { asRecord, isRecord } from "./record.js";
import { observedEventKey, readActivityPaths } from "./observed-activities.js";
import { isSessionToolCall } from "./scan-activity.js";
import { sessionFiles } from "./cost.js";
import { CodexSecurityError } from "./errors.js";
import { z } from "zod";
import {
  isScanArtifactDirectory,
  sessionOwnsTurn,
  sessionParentThreadId,
  sessionStartedAt,
  sessionWorkingDirectory,
} from "./scan-sessions.js";
import { compareTimestamps } from "./timestamps.js";
import { shortArchivePrefix } from "./scan-archive-path.js";

interface ScanLogOptions {
  scanId: string;
  threadId?: string;
  threadIds?: readonly string[];
  executionThreadIds?: readonly string[];
  rolloutSessions?: ScanSession[];
  codexHome: string | readonly string[];
  scanDirectory?: string;
  startedAt?: string;
  completedAt?: string | null;
  logCompletedAt?: string | null;
  allowMissingRoot?: boolean;
}

const scanSession = z.object({
  threadId: z.string(),
  parentThreadId: z.string().nullable(),
});
export type ScanSession = z.infer<typeof scanSession>;

export const scanLogSource = z.looseObject({
  scanId: z.string(),
  continuationThreadId: z.string().nullish(),
  threadIds: z.array(z.string()).optional(),
  executionThreadIds: z.array(z.string()).optional(),
  rolloutSessions: z.array(scanSession).optional(),
  mode: z.string().optional(),
  scanDir: z.string().optional(),
  logCompletedAt: z.string().nullish(),
  quotaPausedAt: z.string().optional(),
  lifecycle: z
    .looseObject({
      startedAt: z.string().optional(),
      finishedAt: z.string().nullish(),
    })
    .optional(),
  progress: z
    .looseObject({
      status: z.string().optional(),
      updatedAt: z.string().optional(),
    })
    .optional(),
});
export type ScanLogSource = z.infer<typeof scanLogSource>;

export const savedScanSource = scanLogSource
  .pick({ scanId: true, progress: true })
  .extend({ sealManifestDigest: z.string().nullish() });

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

function savedSessions(scan: ScanLogSource) {
  const links = scan.rolloutSessions;
  if (!scan.quotaPausedAt || !links) return links;
  // Recover only descendants of dedicated workers, even through expired logs.
  const workers = new Set(scan.executionThreadIds);
  const children = Map.groupBy(links, (link) => link.parentThreadId);
  for (const parent of workers)
    for (const child of children.get(parent) ?? []) workers.add(child.threadId);
  return links.filter((link) => workers.has(link.threadId));
}

export function readSavedScanLogs(
  scan: ScanLogSource,
  codexHome: string | readonly string[],
  options: { allowMissingRoot?: boolean; includeSavedSessions?: boolean } = {},
) {
  const threadId = scan.continuationThreadId;
  if (!threadId && !options.allowMissingRoot) {
    throw new CodexSecurityError(
      `No session is associated with scan ${scan.scanId}.`,
    );
  }
  return readScanLogs({
    scanId: scan.scanId,
    // A shared Desktop continuation can contain unrelated turns during a pause.
    ...(!scan.quotaPausedAt && {
      threadId: threadId ?? scan.threadIds?.[0],
      threadIds: scan.threadIds,
    }),
    executionThreadIds: scan.executionThreadIds ?? [],
    codexHome,
    allowMissingRoot: options.allowMissingRoot,
    scanDirectory: scan.mode === "deep" ? scan.scanDir : undefined,
    startedAt: scan.lifecycle?.startedAt,
    ...savedScanLogBoundaries(scan),
    rolloutSessions: options.includeSavedSessions
      ? savedSessions(scan)
      : undefined,
  });
}

type SessionLog = NonNullable<Awaited<ReturnType<typeof findScanSession>>>;

function sessionHeader(
  first: Record<string, unknown> | undefined,
  path: string,
) {
  if (first?.["type"] !== "session_meta" || !isRecord(first["payload"])) return;
  const metadata = first["payload"];
  const threadId = metadata["id"];
  if (typeof threadId !== "string") return;
  const timestamp = metadata["timestamp"];
  return {
    threadId,
    parentThreadId: sessionParentThreadId(metadata),
    startedAt: sessionStartedAt(timestamp),
    timestamp: typeof timestamp === "string" ? timestamp : null,
    workingDirectory: sessionWorkingDirectory(metadata["cwd"]),
    path,
  };
}

async function* scanSessions(directory: string, damage: HeaderDamage) {
  for await (const path of sessionFiles(directory)) {
    const session = sessionHeader(await firstSessionEvent(path, damage), path);
    if (session) yield session;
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

  const startsAfterCompletion = (timestamp: unknown, end: unknown) =>
    typeof end === "string" &&
    typeof timestamp === "string" &&
    compareTimestamps(timestamp, end) >= 0;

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
    options.startedAt === undefined && root && traversed.has(root.threadId)
      ? root.timestamp
      : options.startedAt;
  const windowEnd = options.logCompletedAt ?? options.completedAt;
  const inWindow = ({ timestamp, startedAt: created }: SessionLog) =>
    created !== null &&
    timestamp !== null &&
    typeof startedAt === "string" &&
    compareTimestamps(timestamp, startedAt) >= 0 &&
    (windowEnd == null || compareTimestamps(timestamp, windowEnd) < 0);
  // A worker can outlive its parent's file. Include saved IDs without
  // widening traversal to other tasks in those threads.
  const recovered = new Set<string>();
  for (const link of options.rolloutSessions ?? []) {
    if (included.has(link.threadId)) continue;
    const session = logs.get(link.threadId)?.[0];
    if (session?.parentThreadId === link.parentThreadId && inWindow(session))
      recovered.add(link.threadId);
  }
  // An indexed worker keeps the same cutoff if a native parent log returns.
  const endFor = (id: string) =>
    recovered.has(id) ? windowEnd : options.logCompletedAt;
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
      const cwd = session.workingDirectory;
      if (
        session !== root &&
        cwd !== null &&
        inWindow(session) &&
        directories.some((root) => isScanArtifactDirectory(root, cwd))
      ) {
        included.add(session.threadId);
        traversed.add(session.threadId);
      }
    }
  }
  for (const parentId of traversed) {
    for (const session of children.get(parentId) ?? []) {
      if (startsAfterCompletion(session.timestamp, endFor(parentId))) continue;
      if (recovered.has(parentId) && !included.has(session.threadId))
        recovered.add(session.threadId);
      included.add(session.threadId);
      traversed.add(session.threadId);
    }
  }
  for (const id of recovered) included.add(id);
  // A damaged header might belong to a missing owner or registered worker.
  if (damage.error && (!included.size || !included.isSubsetOf(logs)))
    throw damage.error;
  const sessions: SessionLog[] = [];
  for (const threadId of included) {
    const copies = logs.get(threadId);
    if (copies === undefined) continue;
    let session = copies[0];
    for (const copy of copies.slice(1)) {
      // Keep the identity used to select this thread even if a copy takes over.
      if (await extendsSessionLog(session.path, copy.path))
        session = { ...session, path: copy.path };
    }
    sessions.push(session);
  }
  const { observedPaths, live } = await readActivityPaths(
    homes,
    options.scanId,
    { includeLive: true },
  );
  const events: Record<string, unknown>[] = [];
  // Keep the preamble and both boundary turns, even if a scan starts or
  // finishes mid-turn. Another start ends an interrupted turn.
  for (const session of sessions) {
    const { threadId } = session;
    // A legacy owner may have resumed after sealing. Bound newly recovered
    // workers by the same window that qualified them for this export.
    const end = endFor(threadId);
    const logStart =
      options.completedAt === null || sessionStartedAt(end) !== null
        ? options.startedAt
        : undefined;
    let pendingTurn:
      { index: number; start: number; beforeScan: boolean } | undefined;
    let replaying = false;
    let inTurn = false;
    let first = true;
    for await (const event of sessionEvents(session.path)) {
      // Reopening the path can reach another rollout. Only later headers
      // on this stream can represent copied history from a different owner.
      if (first) {
        if (!isDeepStrictEqual(sessionHeader(event, session.path), session))
          throw new CodexSecurityError(
            "Saved session changed during log export. Retry the export.",
          );
        first = false;
      }
      const payload = asRecord(event["payload"]);
      if (event["type"] === "session_meta")
        replaying = payload?.["id"] !== threadId;
      const message = event["type"] === "event_msg" ? payload : undefined;
      const taskStarted = message?.["type"] === "task_started";
      const timestamp = event["timestamp"];
      if (taskStarted) {
        if (replaying && !sessionOwnsTurn(session, message, timestamp))
          continue;
        if (startsAfterCompletion(timestamp, end)) break;
        replaying = false;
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
        !inTurn &&
        (message || event["type"] === "response_item") &&
        typeof timestamp === "string" &&
        (startsAfterCompletion(timestamp, end) ||
          (logStart !== undefined &&
            compareTimestamps(timestamp, logStart) < 0))
      )
        continue;
      if (
        message?.["type"] === "task_complete" ||
        message?.["type"] === "turn_aborted"
      )
        inTurn = false;
      if (replaying) continue;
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
      let paths: string[] | undefined;
      if (
        observedPaths.size > 0 &&
        event["type"] === "response_item" &&
        isSessionToolCall(payload?.["type"])
      ) {
        const key = observedEventKey(threadId, event);
        if (key) paths = observedPaths.get(key);
      }
      events.push({ threadId, event, ...(paths && { paths }) });
    }
  }

  return {
    scanId: options.scanId,
    threadId: options.threadId ?? null,
    sessions: sessions.map(({ threadId, parentThreadId, path }) => {
      const observed = live.get(threadId);
      return {
        threadId,
        parentThreadId,
        path,
        ...(observed && { observedActivities: [...observed.values()] }),
      };
    }),
    events,
  };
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
  try {
    const event = parseSessionLine(await firstNativeSessionLine(path));
    if (event) return event;
    // Also handles metadata split across frames and malformed prefix lines.
    for await (const event of sessionEvents(path, damage)) return event;
  } catch (error) {
    if (!(error instanceof DuplicateJsonKey)) throw error;
    damage.error ??= error;
  }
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
