import { promises as fs } from "node:fs";
import { dirname, join } from "node:path";
import { requireArtifactRoot } from "../artifact-io.js";
import { normalizeTokenUsage, type ScanTokenUsage } from "../token-usage.js";
import { writeJsonAtomic } from "./artifacts.js";
import type { DeepScanWorkerKind } from "./types.js";

export interface WorkerTokenUsage extends ScanTokenUsage {
  cache_write_input_tokens_reported?: false;
}

/** One host invocation records the SDK's cumulative thread usage. */
export interface WorkerUsageReceipt {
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
  inputSha256?: string;
  startedAt: string;
  observedAt: string;
  outcome: "running" | "succeeded" | "failed" | "canceled";
  usage: WorkerTokenUsage | null;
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
export function workerTokenUsage(
  value: unknown,
  cacheWritesMayBeDefaulted = false,
): WorkerTokenUsage | null {
  if (value === null || typeof value !== "object") return null;
  const normalized = normalizeTokenUsage(value as Record<string, unknown>);
  if (!normalized) return null;
  const { cache_write_input_tokens_reported: reported, ...counts } = normalized;
  if (
    reported === false ||
    (cacheWritesMayBeDefaulted && counts.cache_write_input_tokens === 0)
  )
    return { ...counts, cache_write_input_tokens_reported: false };
  return counts;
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
