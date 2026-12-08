import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import {
  firstNativeSessionLine,
  parseSessionLine,
  sessionLines,
} from "./session-lines.js";
import { asRecord, isRecord } from "./record.js";
import { sessionFiles } from "./cost.js";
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
  const status = asRecord(value)?.["status"];
  return status === "complete" || status === "failed" || status === "canceled";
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

export type SessionLog = NonNullable<
  Awaited<ReturnType<typeof findScanSession>>
>;
type SessionCopies = [SessionLog, ...SessionLog[]];

type HeaderDamage = { error?: unknown };

async function* scanSessions(
  directory: string,
  damage: HeaderDamage,
  indexing = false,
) {
  for await (const path of sessionFiles(directory, indexing)) {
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

export interface RolloutWindow {
  startedAt: string;
  completedAt: string;
}

export function inRolloutWindow(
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

export async function selectSessionCopies(
  options: ScanLogOptions,
  window?: RolloutWindow,
) {
  const logs = new Map<string, SessionCopies>();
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
  const selected = new Map<string, SessionCopies>();
  for (const id of included) {
    const copies = logs.get(id);
    if (copies) selected.set(id, copies);
  }
  return selected;
}

export async function completeSession(copies: SessionCopies) {
  let session = copies[0];
  for (const copy of copies.slice(1)) {
    if (await extendsSessionLog(session.path, copy.path)) session = copy;
  }
  return session;
}

export async function* ownSessionEvents(
  session: SessionLog,
  options: { verify?: boolean; logCompletedAt?: string | null },
) {
  const { verify, logCompletedAt } = options;
  let replaying = false;
  let checkHeader = verify;
  for await (const event of sessionEvents(session.path, options)) {
    const payload = event["payload"];
    const meta = event["type"] === "session_meta" && isRecord(payload);
    if (checkHeader && (!meta || payload["id"] !== session.threadId)) {
      throw new CodexSecurityError(
        "The selected rollout changed before export.",
      );
    }
    checkHeader = false;
    if (meta) replaying = payload["id"] !== session.threadId;
    if (
      event["type"] === "event_msg" &&
      isRecord(payload) &&
      payload["type"] === "task_started"
    ) {
      if (replaying && !sessionOwnsTurn(session, payload)) continue;
      // Keep the finishing turn's late reply, then stop before the next turn.
      if (startsAfterCompletion(event["timestamp"], logCompletedAt)) return;
      replaying = false;
    }
    if (!replaying) yield event;
  }
  if (checkHeader)
    throw new CodexSecurityError("The selected rollout is unavailable.");
}

export async function readScanLogs(options: ScanLogOptions) {
  const sessions = [];
  const events: Record<string, unknown>[] = [];
  for (const copies of (await selectSessionCopies(options)).values()) {
    const session = await completeSession(copies);
    const { threadId, parentThreadId, path } = session;
    sessions.push({ threadId, parentThreadId, path });
    for await (const event of ownSessionEvents(session, options)) {
      events.push({ threadId, event });
    }
  }
  return {
    scanId: options.scanId,
    threadId: options.threadId ?? null,
    sessions,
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
  // A decoder error before the first additional event leaves the current copy preferred.
  const events = sessionEvents(path, { damage: {} });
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
  for await (const event of sessionEvents(path, { damage })) return event;
}

async function* sessionEvents(
  path: string,
  { verify, damage }: { verify?: boolean; damage?: HeaderDamage } = {},
) {
  try {
    for await (const line of sessionLines(path)) {
      const event = parseSessionLine(line);
      if (event) yield event;
      else if (verify && line.trim())
        throw new CodexSecurityError("The rollout contains an invalid event.");
    }
  } catch (error) {
    const code = asRecord(error)?.["code"];
    if (code === "ENOENT") return;
    // Only discovery and copy comparison can defer an fzstd decoder error (numeric code).
    if (!damage || !path.endsWith(".zst") || typeof code !== "number")
      throw error;
    damage.error ??= error;
  }
}
