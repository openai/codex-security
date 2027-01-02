import { basename, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import {
  firstNativeSessionLine,
  type HeaderDamage,
  parseSessionLine,
  sessionFiles,
  sessionLines,
} from "./session-lines.js";
import { asRecord, isRecord } from "./record.js";
import { observedEventKey, readActivityPaths } from "./observed-activities.js";
import { isSessionToolCall } from "./scan-activity.js";
import { CodexSecurityError } from "./errors.js";
import { z } from "zod";
import {
  isScanArtifactDirectory,
  sessionOwnsTurn,
  sessionParentThreadId,
  sessionStartedAt,
  timeOrder,
} from "./scan-sessions.js";
import { compareTimestamps } from "./timestamps.js";
import { archiveSource } from "./scan-archive-path.js";
import { relativeWithin } from "./windows-path.js";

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

function terminalScan(scan: ScanLogSource) {
  const status = scan.progress?.status;
  return status === "complete" || status === "failed" || status === "canceled";
}

export function savedScanLogBoundaries(scan: ScanLogSource) {
  const status = scan.progress?.status;
  const terminal = terminalScan(scan);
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
  if (!scan.continuationThreadId && !options.allowMissingRoot) {
    throw new CodexSecurityError(
      `No session is associated with scan ${scan.scanId}.`,
    );
  }
  return readScanLogs({
    ...savedLogOptions(scan),
    codexHome,
    ...savedScanLogBoundaries(scan),
    allowMissingRoot: options.allowMissingRoot,
    rolloutSessions: options.includeSavedSessions
      ? savedSessions(scan)
      : undefined,
  });
}

function savedLogOptions(scan: ScanLogSource) {
  return {
    scanId: scan.scanId,
    // A shared Desktop continuation can contain unrelated turns during a pause.
    ...(!scan.quotaPausedAt && {
      threadId: scan.continuationThreadId ?? scan.threadIds?.[0],
      threadIds: scan.threadIds,
    }),
    executionThreadIds: scan.executionThreadIds ?? [],
    scanDirectory: scan.mode === "deep" ? scan.scanDir : undefined,
    startedAt: scan.lifecycle?.startedAt,
  };
}

type SessionLog = NonNullable<Awaited<ReturnType<typeof findScanSession>>>;
type SessionRecord = { event: Record<string, unknown>; line: string };
type ExportWindow = {
  start: string;
  end: string;
  parents: ReadonlyMap<string, string | null>;
  signal?: AbortSignal;
};

function sessionIdentity(
  path: string,
  first: Record<string, unknown> | undefined,
) {
  if (first?.["type"] !== "session_meta" || !isRecord(first["payload"])) return;
  const metadata = first["payload"];
  const threadId = metadata["id"];
  if (typeof threadId !== "string") return;
  return {
    threadId,
    parentThreadId: sessionParentThreadId(metadata),
    startedAt: sessionStartedAt(metadata["timestamp"]),
    timestamp:
      typeof metadata["timestamp"] === "string" ? metadata["timestamp"] : null,
    workingDirectory:
      typeof metadata["cwd"] === "string" ? metadata["cwd"] : null,
    path,
  };
}

async function* scanSessions(directory: string, damage: HeaderDamage) {
  for await (const path of sessionFiles(directory)) {
    const identity = sessionIdentity(
      path,
      await firstSessionEvent(path, damage),
    );
    if (identity) yield identity;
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

async function resolveLogs(options: ScanLogOptions, selection?: ExportWindow) {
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
        if (selection && timeOrder(session.timestamp, selection.end) >= 0)
          continue;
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

  const registered = new Set([
    ...(options.threadId ? [options.threadId] : []),
    ...(options.threadIds ?? []),
  ]);
  // A Desktop owner can contain other work. Include its log without treating
  // the whole conversation tree as part of this scan.
  const traversed = new Set(options.executionThreadIds ?? registered);
  const selected = (id: string) => registered.has(id) || traversed.has(id);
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
    if (selected(link.threadId)) continue;
    const copies = logs.get(link.threadId);
    if (!copies) continue;
    // An expired parent leaves just the saved link. Each generation considered
    // for export must independently match both that parent and the scan window.
    const exporting = selection?.parents.has(link.threadId);
    const [session, ...rest] = (exporting ? copies : [copies[0]]).filter(
      (copy) => copy.parentThreadId === link.parentThreadId && inWindow(copy),
    );
    if (!session) continue;
    recovered.add(link.threadId);
    if (exporting) logs.set(link.threadId, [session, ...rest]);
  }
  // An indexed worker keeps the same cutoff if a native parent log returns.
  const endFor = (id: string) =>
    recovered.has(id) ? windowEnd : options.logCompletedAt;
  if (
    options.scanDirectory &&
    typeof startedAt === "string" &&
    sessionStartedAt(startedAt) !== null
  ) {
    const scan = options.scanDirectory;
    const directories = new Set([scan]);
    if (basename(scan).includes(".previous-")) {
      // A Desktop owner may work elsewhere. Its bound workers still identify the old directory.
      const owner = root?.workingDirectory;
      const original = owner && archiveSource(scan, owner);
      if (original && relativeWithin(original, owner) === "")
        directories.add(original);
      for (const thread of traversed) {
        const cwd = logs.get(thread)?.[0].workingDirectory;
        const source = cwd && archiveSource(scan, cwd);
        if (source && isScanArtifactDirectory(source, cwd))
          directories.add(source);
      }
    }
    for (const session of children.get(null) ?? []) {
      const cwd = session.workingDirectory;
      if (
        session !== root &&
        cwd !== null &&
        inWindow(session) &&
        directories.values().some((root) => isScanArtifactDirectory(root, cwd))
      ) {
        traversed.add(session.threadId);
      }
    }
  }
  for (const parentId of traversed) {
    for (const session of children.get(parentId) ?? []) {
      if (timeOrder(session.timestamp, endFor(parentId)) >= 0) continue;
      if (recovered.has(parentId) && !selected(session.threadId))
        recovered.add(session.threadId);
      traversed.add(session.threadId);
    }
  }
  // Resolve ancestry through unselected and expired parents before narrowing.
  const related = registered.union(traversed).union(recovered);
  const included = selection
    ? related.intersection(selection.parents)
    : related;
  // A damaged header might belong to a missing owner or registered worker.
  if (damage.error && (!included.size || !included.isSubsetOf(logs)))
    throw damage.error;
  const sessions: SessionLog[] = [];
  for (const threadId of included) {
    const copies = logs.get(threadId);
    if (copies === undefined) continue;
    const session = await selectCopy(copies, selection);
    if (session) sessions.push(session);
  }
  return { sessions, homes, endFor };
}

export async function readScanLogs(options: ScanLogOptions) {
  const { sessions, homes, endFor } = await resolveLogs(options);
  const { observedPaths, live } = await readActivityPaths(
    homes,
    options.scanId,
    { includeLive: true },
  );
  const events: Record<string, unknown>[] = [];
  for (const session of sessions) {
    const { threadId } = session;
    const end = endFor(threadId);
    const logStart =
      options.completedAt === null || sessionStartedAt(end) !== null
        ? options.startedAt
        : undefined;
    for await (const { event } of scanRecords(session, logStart, end)) {
      const payload = asRecord(event["payload"]);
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

/** Stream one selected rollout at a time. Never fall back to an unbounded
 * history view for a shared conversation. */
export async function* savedRollouts(
  scan: ScanLogSource,
  homes: readonly string[],
  selected: ReadonlySet<string>,
  signal?: AbortSignal,
) {
  const parents = new Map<string, string | null>();
  for (const { threadId, parentThreadId } of scan.rolloutSessions ?? [])
    if (selected.has(threadId)) parents.set(threadId, parentThreadId);
  for (const id of selected)
    if (!parents.has(id))
      throw new CodexSecurityError(
        `Session ${id} is not indexed for scan ${scan.scanId}.`,
      );

  if (!terminalScan(scan)) return;
  const options = savedLogOptions(scan);
  const start = options.startedAt;
  // Republishing a stopped scan can advance progress.updatedAt long after it
  // ended. Only a recorded end can bound raw logs from a resumed conversation.
  const end = [scan.logCompletedAt, scan.lifecycle?.finishedAt].find(
    (time) => sessionStartedAt(time) !== null,
  );
  if (!start || !end || !(compareTimestamps(start, end) < 0)) return;
  const window = { start, end, parents, signal };
  const { sessions } = await resolveLogs(
    {
      ...options,
      codexHome: homes,
      allowMissingRoot: true,
      rolloutSessions: savedSessions(scan),
      logCompletedAt: end,
    },
    window,
  );
  for (const session of sessions) {
    const records = exportRecords(session, window);
    // A log may have disappeared between discovery and opening the file.
    for await (const first of records) {
      async function* lines() {
        yield first.line + "\n";
        for await (const { line } of records) yield line + "\n";
      }
      yield { threadId: session.threadId, lines: lines() };
      break;
    }
  }
}

async function* exportRecords(
  session: SessionLog,
  { start, end, parents, signal }: ExportWindow,
) {
  // A saved parent link can outlive the native metadata that established it.
  const parent = parents.get(session.threadId);
  if (parent && session.parentThreadId && parent !== session.parentThreadId)
    return;
  const worker = !!(session.parentThreadId ?? parent);
  let workerHeader: SessionRecord | undefined;
  const records = scanRecords(session, start, end, { worker, signal });
  for await (const record of records) {
    // Keep the turn and timing evidence but omit entire records containing
    // earlier conversation history or a delegated task's sender history.
    const { event } = record;
    if (
      event["type"] === "compacted" ||
      asRecord(event["metadata"])?.["sender_user_messages"] != null
    )
      continue;
    // An unverified worker should return no file, even if its header is intact.
    if (worker && event["type"] === "session_meta") {
      workerHeader = record;
      continue;
    }
    if (workerHeader) {
      yield workerHeader;
      workerHeader = undefined;
    }
    yield record;
  }
}

// Revert retains the old rollout and creates another with the same thread ID.
// Neither directory order nor the current native pointer identifies a past scan.
async function selectCopy(
  copies: [SessionLog, ...SessionLog[]],
  window?: ExportWindow,
) {
  const [first] = copies;
  if (copies.length === 1) return first;
  if (
    window &&
    copies.some(
      (copy) =>
        copy.parentThreadId !== first.parentThreadId ||
        copy.workingDirectory !== first.workingDirectory,
    )
  )
    return;

  let selected: SessionLog | undefined;
  for (const copy of copies) {
    if (window && !(await overlapsScan(copy, window))) continue;
    if (!selected) {
      selected = copy;
      continue;
    }
    const order = await compareCopies(selected, copy, window);
    // The history reader retains home/archive precedence on divergence.
    if (window && order === "divergent") return;
    if (order === "longer") selected = { ...selected, path: copy.path };
  }
  return selected;
}

async function overlapsScan(session: SessionLog, window: ExportWindow) {
  // A header alone doesn't show that this generation covers the scan.
  for await (const { event } of exportRecords(session, window))
    if (event["type"] !== "session_meta") return true;
  return false;
}

async function* scanRecords(
  session: SessionLog,
  start: string | undefined,
  end: string | null | undefined,
  exporting?: { worker: boolean; signal?: AbortSignal },
) {
  // Only buffer turns until the first timestamp places them in the scan.
  const pending: SessionRecord[] = [];
  let turnStart = 0;
  let reachedScan = false;
  let beforeScan = false;
  let turn: { id?: string; pastEnd?: boolean } | undefined;
  const worker = exporting?.worker;
  let replaying = false;
  const copiedTurns =
    exporting && !z.regexes.uuid7.test(session.threadId)
      ? new Set<string>()
      : undefined;
  let first = true;
  for await (const record of sessionEvents(session.path)) {
    exporting?.signal?.throwIfAborted();
    const { event } = record;
    if (first) {
      first = false;
      if (!isDeepStrictEqual(sessionIdentity(session.path, event), session))
        throw new CodexSecurityError(
          "Saved log ownership changed during export.",
        );
      yield record;
      continue;
    }
    const payload = asRecord(event["payload"]);
    if (event["type"] === "session_meta" && (payload || exporting))
      replaying = payload?.["id"] !== session.threadId;
    const message = event["type"] === "event_msg" ? payload : undefined;
    const taskEnded =
      message?.["type"] === "task_complete" ||
      message?.["type"] === "turn_aborted";
    const timestamp = event["timestamp"];
    const starting = message?.["type"] === "task_started";
    const responseMetadata =
      event["type"] === "response_item"
        ? asRecord(payload?.["internal_chat_message_metadata_passthrough"])
        : undefined;
    const id = responseMetadata?.["turn_id"] ?? payload?.["turn_id"];
    // A worker can inherit turns without a second header. Only export its
    // records inside a verified turn, including after a previous turn ends.
    if (worker && (starting || event["type"] === "session_meta"))
      turn = undefined;
    if (replaying || (worker && !turn)) {
      // A replay can give a known parent turn a fresh timestamp.
      const turnId = typeof id === "string" && id;
      if (turnId && copiedTurns?.has(turnId)) continue;
      const owned =
        starting &&
        (exporting
          ? sessionOwnsTurn(session, message, timestamp, true)
          : sessionOwnsTurn(session, message));
      if (!owned) {
        if (turnId) copiedTurns?.add(turnId);
        continue;
      }
      replaying = false;
    }
    const endOrder = timeOrder(timestamp, end);
    if (starting) {
      if (endOrder >= 0) break;
      turn = {};
      // Another start interrupts the previous turn. Export undated turns only
      // when timestamps on both sides place them inside the scan.
      if (beforeScan || (exporting && !reachedScan)) pending.length = 0;
      beforeScan = false;
      turnStart = pending.length;
    }
    if (exporting && turn && endOrder >= 0) turn.pastEnd = true;
    // A context or response item can identify a turn even when the previous
    // completion and the next start are missing.
    if (exporting && turn && typeof id === "string") {
      // An undated follow-up cannot identify an interrupted scan turn.
      if (starting || (!turn.pastEnd && endOrder < 0)) turn.id ??= id;
      if (turn.id !== id) {
        turn = undefined;
        pending.length = 0;
        if (worker) continue;
      }
    } else if (
      turn?.pastEnd &&
      (message?.["type"] === "user_message" ||
        (event["type"] === "response_item" && payload?.["role"] === "user"))
    ) {
      // A late reply can finish the scan, but an untagged prompt can start
      // unrelated work when both turn boundaries are missing.
      break;
    }
    if (!turn && (exporting || message || event["type"] === "response_item")) {
      const order = timeOrder(timestamp, start);
      if (exporting && Number.isNaN(order)) continue;
      if (order < 0 || endOrder >= 0) continue;
    }
    if (taskEnded) turn = undefined;
    if (start === undefined || (!starting && !pending.length)) {
      yield record;
      continue;
    }
    pending.push(record);
    const order = timeOrder(timestamp, start);
    if (order >= 0) {
      // An undated start alone does not establish that a later prompt
      // belongs to the scan. A dated launching turn may span both bounds.
      if (exporting && !beforeScan && endOrder >= 0) break;
      reachedScan = true;
      yield* pending;
      pending.length = 0;
      beforeScan = false;
    } else if (order < 0 || (exporting && taskEnded)) {
      // A later orphan cannot place an already closed turn inside the scan.
      if (taskEnded) pending.length = 0;
      else if (!beforeScan) pending.splice(0, turnStart);
      beforeScan = !taskEnded;
    }
  }
  if (!exporting) yield* pending;
}

// Only a full prefix can be extended. Raw exports compare the original
// lines because parsing large JSON numbers can collapse distinct values.
async function compareCopies(
  previous: SessionLog,
  candidate: SessionLog,
  window?: ExportWindow,
) {
  const records = (session: SessionLog) =>
    window ? exportRecords(session, window) : sessionEvents(session.path);
  const events = records(candidate);
  try {
    for await (const record of records(previous)) {
      const next = await events.next();
      if (next.done) return "prefix";
      if (
        window
          ? record.line !== next.value.line
          : !isDeepStrictEqual(record.event, next.value.event)
      )
        return "divergent";
    }
    return (await events.next()).done ? "prefix" : "longer";
  } finally {
    await events.return(undefined);
  }
}

async function firstSessionEvent(path: string, damage: HeaderDamage) {
  const event = parseSessionLine(await firstNativeSessionLine(path));
  if (event) return event;
  // Also handles metadata split across frames and malformed prefix lines.
  for await (const { event } of sessionEvents(path, damage)) return event;
}

async function* sessionEvents(path: string, damage?: HeaderDamage) {
  try {
    for await (const line of sessionLines(path, damage)) {
      const event = parseSessionLine(line);
      if (event) yield { event, line };
    }
  } catch (error) {
    if (asRecord(error)?.["code"] !== "ENOENT") throw error;
  }
}
