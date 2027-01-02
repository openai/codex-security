import { join, sep } from "node:path";
import { relativeWithin } from "./windows-path.js";
import { regexes } from "zod/v4/core";
import { isRecord } from "./record.js";
import { compareTimestamps } from "./timestamps.js";

export function sessionStartedAt(timestamp: unknown): number | null {
  const startedAt =
    typeof timestamp === "string" ? Date.parse(timestamp) : Number.NaN;
  return Number.isFinite(startedAt) ? startedAt : null;
}

// Undated records are unordered. Neither boundary comparison matches them.
export function timeOrder(timestamp: unknown, boundary: unknown) {
  return typeof timestamp === "string" && typeof boundary === "string"
    ? compareTimestamps(timestamp, boundary)
    : NaN;
}

export function sessionOwnsTurn(
  session: { threadId: string | null; startedAt: number | null },
  payload: Readonly<Record<string, unknown>>,
  timestamp?: unknown,
  exporting = false,
): boolean {
  // Fresh Codex worker thread/turn IDs share a same-process monotonic UUIDv7 generator.
  const threadOrder = uuid7Order(session.threadId);
  const turnOrder = uuid7Order(payload["turn_id"]);
  if (threadOrder !== null)
    return turnOrder !== null && turnOrder >= threadOrder;
  const started = payload["started_at"];
  const { startedAt } = session;
  if (typeof started !== "number" || startedAt === null) return false;
  const second = Math.floor(startedAt / 1_000);
  const recordedAt = sessionStartedAt(timestamp);
  // Copies can receive fresh event timestamps. For a raw export, only the
  // original turn start can establish ownership. Its whole-second precision
  // leaves the worker's creation second ambiguous.
  if (exporting)
    return (
      Math.floor(started) > second &&
      (recordedAt === null || recordedAt >= started * 1_000)
    );
  return started >= second && (recordedAt ?? startedAt) >= startedAt;
}

function uuid7Order(value: unknown): bigint | null {
  if (typeof value !== "string" || !regexes.uuid7.test(value)) return null;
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
  const local = relativeWithin(
    join(scanDirectory, "artifacts"),
    workingDirectory,
  );
  if (local === undefined) return false;
  const path = process.platform === "win32" ? local.toLowerCase() : local;
  if (path === "" || path === "deep_discovery") return true;
  const parts = path.split(sep);
  return (
    parts.length === 4 &&
    parts[0] === "deep_discovery" &&
    parts[1] === "workers" &&
    parts[3] === "output"
  );
}
