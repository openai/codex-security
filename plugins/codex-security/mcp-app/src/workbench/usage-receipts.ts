import { ancestors } from "../helpers/inventory-paths";
import { lstatSync, readdirSync, realpathSync } from "node:fs";
import { basename, join } from "node:path";
import { compareCodePoints } from "../helpers/json";
import { isRecord } from "../record";
import { readReceipt, rolloutPath } from "./rollout-files";
import type { SessionLinks } from "./scan-thread";
import { compareTokenQuality } from "./usage-merge";
import { usageCounts } from "./rollout-snapshots";
import {
  parseUsageJson,
  timestamp,
  UsageError,
  type Tokens,
} from "./usage-values";

type Receipt = { tokens: Tokens; updated: bigint };

function prefer(previous: Receipt, next: Receipt) {
  const quality = compareTokenQuality(next.tokens, previous.tokens);
  return quality > 0 || (!quality && next.updated > previous.updated)
    ? next
    : previous;
}

export function usageReceipts(
  state: string,
  scan: { id: string; mode: string; warnings: Set<string> },
  begin: bigint,
  end: bigint,
  {
    sessionsOnly,
    sessionLinks,
  }: { sessionsOnly?: boolean; sessionLinks?: SessionLinks } = {},
) {
  const receipts = new Map<string, Receipt>();
  const missing = new Set<string>();
  const scope = new Set<string>();
  const sessionIds = new Set<string>();
  const result = { receipts, missing, scope, sessionIds };
  if (basename(scan.id) !== scan.id || scan.id === "." || scan.id === "..")
    throw new Error("Invalid scan identifier for worker usage receipts.");
  const directory = join(state, "codex-home", "worker-usage", scan.id);
  let entries: string[];
  try {
    if (
      !realpathSync
        .native(directory, { encoding: "buffer" })
        .equals(Buffer.from(directory))
    )
      throw new UsageError();
    entries = readdirSync(directory).sort(compareCodePoints);
  } catch (error) {
    if (
      (error as NodeJS.ErrnoException).code === "ENOENT" &&
      ![...ancestors(directory)].some((path) =>
        lstatSync(path, { throwIfNoEntry: false })?.isSymbolicLink(),
      )
    )
      return result;
    if (scan.mode === "deep") {
      scan.warnings.add("worker_usage_receipt_unavailable");
      missing.add("worker-receipts");
    } else scan.warnings.add("session_usage_receipt_unavailable");
    return result;
  }
  const byThread = new Map<string, Map<string, Receipt>>();
  for (const file of entries) {
    if (!file.endsWith(".json")) continue;
    const attempt = file.slice(0, -5);
    const session = attempt.startsWith("session-");
    if (!session && (sessionsOnly || scan.mode !== "deep")) continue;
    try {
      const path = rolloutPath(join(directory, file));
      if (!path || !attempt || file.includes("\ufffd")) throw new UsageError();
      const bytes = readReceipt(path);
      if (bytes.subarray(0, 3).equals(Buffer.from("\ufeff")))
        throw new UsageError();
      const receipt = parseUsageJson(bytes);
      if (
        !isRecord(receipt) ||
        receipt.schemaVersion !== 1 ||
        receipt.source !== "codex_sdk" ||
        receipt.usageScope !== "thread_cumulative" ||
        receipt.scanId !== scan.id ||
        receipt.attemptId !== attempt ||
        !(
          session
            ? ["scan", "validation", "review"]
            : ["discovery", "compare", "dedup"]
        ).includes(receipt.kind as string)
      )
        throw new UsageError();
      const started = timestamp(receipt.startedAt);
      const updated = timestamp(receipt.observedAt);
      if (started === undefined || updated === undefined)
        throw new UsageError();
      if (started < begin || started > end) continue;
      if (!session) scope.add(`worker-attempt:${attempt}`);
      const id = receipt.threadId;
      if (typeof id !== "string" || !id) {
        if (session) throw new UsageError();
        missing.add(`worker-attempt:${attempt}`);
        continue;
      }
      if (session) sessionIds.add(id);
      if (sessionsOnly) continue;
      sessionLinks?.set(id, null);
      const tokens = usageCounts(receipt.usage);
      if (!tokens) {
        if (!session) missing.add(`thread:${id}`);
        continue;
      }
      // A different breakdown can tie both a strong and a weak write
      // minimum. Remove weaker readings before comparing corrections by time.
      const key =
        tokens.cacheWriteInputTokensReported === false
          ? JSON.stringify({ ...tokens, cacheWriteInputTokens: 0 })
          : "";
      const readings = byThread.get(id) ?? new Map<string, Receipt>();
      const previous = readings.get(key);
      const next = { tokens, updated };
      readings.set(key, previous ? prefer(previous, next) : next);
      byThread.set(id, readings);
    } catch {
      // One damaged attempt must not erase other measurements.
      if (session) scan.warnings.add("session_usage_receipt_unavailable");
      else {
        scan.warnings.add("worker_usage_receipt_unavailable");
        missing.add("worker-attempt:" + attempt);
      }
    }
  }
  for (const [id, readings] of byThread)
    receipts.set(id, Array.from(readings.values()).reduce(prefer));
  return result;
}
