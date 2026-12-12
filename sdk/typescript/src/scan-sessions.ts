import { realpath, stat } from "node:fs/promises";
import { isAbsolute, join, relative, sep } from "node:path";
export { sessionOwnsTurn, sessionStartedAt } from "./session-lines.js";
import { compareTimestamps } from "./timestamps.js";
import { isRecord } from "./record.js";

export async function recordedScanCodexHome(
  _scanDirectory: string,
  attribution?: ScanExecutionAttribution | null,
): Promise<string | undefined> {
  const home = attribution?.workerCodexHome;
  if (home == null) return undefined;
  try {
    return await realpath(home);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
}

export interface ScanExecutionAttribution {
  formatVersion: 1;
  legacy?: true;
  workerCodexHome?: string | null;
  executionThreadIds: string[];
  owner: {
    threadId: string | null;
    turnId: string | null;
    startedAt: string;
    dedicated?: boolean;
  };
  startedAt: string;
  completedAt: string | null;
}

/** Reuse attribution until SQLite changes; token-log polling remains independent. */
export function cachedScanAttributionReader(
  stateDirectory: string,
  read: () => Promise<ScanExecutionAttribution | null | undefined>,
): (force?: boolean) => Promise<ScanExecutionAttribution | null | undefined> {
  const database = join(stateDirectory, "workbench.sqlite3");
  let cachedKey: string | null = null;
  let cached: ScanExecutionAttribution | null | undefined;
  return async (force = false) => {
    const [main, wal] = await Promise.all([
      databaseSignature(database),
      databaseSignature(`${database}-wal`),
    ]);
    const key = main === null ? null : `${main};${wal}`;
    if (!force && key !== null && key === cachedKey) return cached;
    const value = await read();
    // Save the pre-read signature so a concurrent transaction is read next time.
    cachedKey = key;
    cached = value;
    return value;
  };
}

async function databaseSignature(path: string): Promise<string | null> {
  try {
    const metadata = await stat(path, { bigint: true });
    return `${metadata.dev}:${metadata.ino}:${metadata.size}:${metadata.mtimeNs}`;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

export function attributedScanThreads(
  sessions: Iterable<{
    threadId: string | null;
    parentThreadId: string | null;
  }>,
  attribution: ScanExecutionAttribution,
): Set<string> {
  const included = new Set(attribution.executionThreadIds);
  const pending = [...included];
  const all = [...sessions];
  for (const parent of pending) {
    for (const session of all) {
      if (
        session.threadId !== null &&
        session.parentThreadId === parent &&
        !included.has(session.threadId)
      ) {
        included.add(session.threadId);
        pending.push(session.threadId);
      }
    }
  }
  if (attribution.owner.threadId) included.add(attribution.owner.threadId);
  return included;
}

export function isAttributedScanEvent(
  attribution: ScanExecutionAttribution,
  threadId: string,
  turnId: string | null,
  timestamp: unknown,
): boolean {
  if (
    typeof timestamp !== "string" ||
    !(compareTimestamps(timestamp, attribution.startedAt) >= 0) ||
    (attribution.completedAt !== null &&
      !(compareTimestamps(timestamp, attribution.completedAt) <= 0))
  )
    return false;
  if (
    threadId !== attribution.owner.threadId ||
    attribution.executionThreadIds.includes(threadId)
  )
    return true;
  return (
    attribution.owner.turnId !== null && turnId === attribution.owner.turnId
  );
}

export function sessionParentThreadId(
  metadata: Readonly<Record<string, unknown>>,
): string | null {
  const source = metadata["source"];
  const subagent = isRecord(source) ? source["subagent"] : undefined;
  const spawn = isRecord(subagent) ? subagent["thread_spawn"] : undefined;
  for (const parent of [
    isRecord(spawn) ? spawn["parent_thread_id"] : undefined,
    metadata["parent_thread_id"],
    metadata["forked_from_id"],
  ]) {
    if (typeof parent === "string" && parent !== "") return parent;
  }
  return null;
}

export function isScanArtifactDirectory(
  scanDirectory: string,
  workingDirectory: string,
): boolean {
  const artifacts = join(scanDirectory, "artifacts");
  if (relative(artifacts, workingDirectory) === "") return true;

  const deepDirectory = join(artifacts, "deep_discovery");
  if (relative(deepDirectory, workingDirectory) === "") return true;

  const workers = join(deepDirectory, "workers");
  const directory = relative(workers, workingDirectory);
  const components = directory.split(sep);
  return (
    !isAbsolute(directory) &&
    components.length === 2 &&
    components[0] !== ".." &&
    relative(join(workers, components[0]!, "output"), workingDirectory) === ""
  );
}
