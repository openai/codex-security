import { isAbsolute, join, relative, sep } from "node:path";
import { isRecord } from "./record.js";
import { compareTimestamps } from "./timestamps.js";

export interface ScanExecutionAttribution {
  formatVersion: 1;
  legacy?: true;
  /** Committed worker home supplied only by the private workbench projection. */
  codexHome?: string;
  executionThreadIds: string[];
  owner: { threadId: string | null; turnId: string | null; startedAt: string };
  startedAt: string;
  completedAt: string | null;
}

export function attributedScanThreads(
  children: ReadonlyMap<string | null, readonly { threadId: string | null }[]>,
  attribution: ScanExecutionAttribution,
): Set<string> {
  const included = new Set(attribution.executionThreadIds);
  for (const parent of included) {
    for (const child of children.get(parent) ?? []) {
      if (child.threadId !== null) included.add(child.threadId);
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

export function sessionStartedAt(timestamp: unknown): number | null {
  const startedAt =
    typeof timestamp === "string" ? Date.parse(timestamp) : Number.NaN;
  return Number.isFinite(startedAt) ? startedAt : null;
}

export function sessionOwnsTurn(
  session: { threadId: string | null; startedAt: number | null },
  payload: Readonly<Record<string, unknown>>,
  timestamp?: unknown,
): boolean {
  // Fresh Codex worker thread/turn IDs share a same-process monotonic UUIDv7 generator.
  const threadOrder = uuid7Order(session.threadId);
  const turnOrder = uuid7Order(payload["turn_id"]);
  return threadOrder === null
    ? typeof payload["started_at"] === "number" &&
        session.startedAt !== null &&
        payload["started_at"] >= Math.floor(session.startedAt / 1_000) &&
        // Copied events can have new timestamps, but an older one rules out ownership.
        (sessionStartedAt(timestamp) ?? session.startedAt) >= session.startedAt
    : turnOrder !== null && turnOrder >= threadOrder;
}

function uuid7Order(value: unknown): bigint | null {
  if (
    typeof value !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(
      value,
    )
  ) {
    return null;
  }
  return BigInt(`0x${value.replaceAll("-", "")}`);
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
