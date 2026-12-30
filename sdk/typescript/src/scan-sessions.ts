import { isAbsolute, join, parse, relative, sep } from "node:path";
import { regexes } from "zod/v4/core";
import { isRecord } from "./record.js";

export function sessionStartedAt(timestamp: unknown): number | null {
  const startedAt =
    typeof timestamp === "string" ? Date.parse(timestamp) : Number.NaN;
  return Number.isFinite(startedAt) ? startedAt : null;
}

export function sessionOwnsTurn(
  session: { threadId: string | null; startedAt: number | null },
  payload: Readonly<Record<string, unknown>>,
  timestamp: unknown,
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
  if (typeof value !== "string" || !regexes.uuid7.test(value)) return null;
  return BigInt(`0x${value.replaceAll("-", "")}`);
}

/** A saved cwd must identify a directory independently of the reader's cwd or drive. */
export function sessionWorkingDirectory(cwd: unknown): string | null {
  if (typeof cwd !== "string" || !isAbsolute(cwd)) return null;
  return process.platform === "win32" && parse(cwd).root.length === 1
    ? null
    : cwd;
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
