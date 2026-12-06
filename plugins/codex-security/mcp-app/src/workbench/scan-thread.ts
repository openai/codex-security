import type { DatabaseSync } from "node:sqlite";
import statement from "../../../shared/workbench-bind-scan-thread.json";
import { isRecord } from "../record";

export function bindScanThread(database: DatabaseSync, payload: unknown) {
  if (
    !isRecord(payload) ||
    typeof payload.scanId !== "string" ||
    typeof payload.threadId !== "string" ||
    (payload.timeBudgetStartedAt !== undefined &&
      typeof payload.timeBudgetStartedAt !== "string")
  )
    throw new Error("Expected a scan ID, thread ID and optional budget start.");
  const { scanId, threadId, timeBudgetStartedAt } = payload;
  // JSON quoting preserves embedded NULs when reading SQLite text on Node 22.
  const [row] = database
    .prepare(
      statement.join("\n") +
        " RETURNING json_quote(continuation_thread_id) AS thread",
    )
    .all({
      scanId,
      threadId,
      timeBudgetStartedAt: timeBudgetStartedAt ?? null,
      timestamp: new Date().toISOString(),
    });
  if (!row) throw new Error("Codex Security scan not found.");
  return { scanId, threadId: JSON.parse(String(row.thread)) as string };
}
