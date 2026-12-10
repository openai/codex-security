import type { DatabaseSync } from "node:sqlite";
import statement from "../../../shared/workbench-bind-scan-thread.json";
import * as z from "zod/v4";

const binding = z.object({
  scanId: z.string(),
  threadId: z.string(),
  timeBudgetStartedAt: z.string().optional(),
});

export function bindScanThread(database: DatabaseSync, payload: unknown) {
  const { scanId, threadId, timeBudgetStartedAt } = binding.parse(payload);
  // JSON quoting preserves embedded NULs when reading SQLite text on Node 22.
  const row = database
    .prepare(
      statement.join("\n") +
        " RETURNING json_quote(continuation_thread_id) AS thread",
    )
    .get({
      scanId,
      threadId,
      timeBudgetStartedAt: timeBudgetStartedAt ?? null,
      timestamp: new Date().toISOString(),
    });
  if (!row) throw new Error("Codex Security scan not found.");
  return { scanId, threadId: JSON.parse(String(row.thread)) as string };
}
