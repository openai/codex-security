import { promises as fs } from "node:fs";
import { dirname, join } from "node:path";
import { requireArtifactRoot } from "../artifact-io.js";
import { parseTokenCounters, type ScanTokenUsage } from "../token-usage.js";
import { writeJsonAtomic } from "./artifacts.js";
import type { DeepScanWorkerKind } from "./types.js";

export interface WorkerUsageFields {
  usage: ScanTokenUsage | null;
  // Keep usage nullable for older readers. Overflow rules out a stale
  // rollout total that could otherwise cover an absent worker receipt.
  usageOverflow?: true;
}

/** One host invocation records the SDK's cumulative thread usage. */
export interface WorkerUsageReceipt extends WorkerUsageFields {
  schemaVersion: 1;
  source: "codex_sdk";
  usageScope: "thread_cumulative";
  scanId: string;
  workerId: string;
  kind: DeepScanWorkerKind | "compare";
  attemptId: string;
  attempt: number;
  resumed: boolean;
  threadId?: string;
  turnId?: string;
  startedAt: string;
  observedAt: string;
  outcome: "running" | "succeeded" | "failed" | "canceled";
}

export function createWorkerUsageReceipt(
  identity: Pick<
    WorkerUsageReceipt,
    "scanId" | "workerId" | "kind" | "attemptId" | "attempt"
  >,
  startedAt: string,
  threadId?: string,
): WorkerUsageReceipt {
  return {
    schemaVersion: 1,
    source: "codex_sdk",
    usageScope: "thread_cumulative",
    ...identity,
    resumed: threadId !== undefined,
    ...(threadId ? { threadId } : {}),
    startedAt,
    observedAt: startedAt,
    outcome: "running",
    usage: null,
  };
}

/** Retain numeric usage only; model and diagnostic text are not receipt fields. */
export function workerUsageFields(
  value: unknown,
  cacheWritesMayBeDefaulted = false,
): WorkerUsageFields {
  const parsed = parseTokenCounters(value);
  if (parsed === "overflow") return { usage: null, usageOverflow: true };
  if (parsed === null) return { usage: null };
  if (cacheWritesMayBeDefaulted && parsed.cache_write_input_tokens === 0)
    parsed.cache_write_input_tokens_reported = false;
  // Keep individually exact counters for reconciliation by the readers.
  return {
    usage: {
      ...parsed,
      total_tokens: parsed.input_tokens + parsed.output_tokens,
    },
  };
}

export async function writeWorkerUsageReceipt(
  directory: string,
  receipt: WorkerUsageReceipt,
): Promise<void> {
  const privateHome = dirname(dirname(directory));
  await requireArtifactRoot(dirname(privateHome), "Worker usage");
  for (const path of [privateHome, dirname(directory), directory]) {
    await fs
      .mkdir(path, { mode: 0o700 })
      .catch((error: NodeJS.ErrnoException) => {
        if (error.code !== "EEXIST") throw error;
      });
    await requireArtifactRoot(path, "Worker usage");
  }
  await writeJsonAtomic(join(directory, `${receipt.attemptId}.json`), receipt);
}
