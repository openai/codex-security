import type { DatabaseSync } from "node:sqlite";
import statement from "../../../shared/workbench-bind-scan-thread.json";
import * as z from "zod/v4";

const binding = z.object({
  scanId: z.string(),
  threadId: z.string(),
  timeBudgetStartedAt: z.string().optional(),
});

export function resolveScanId(database: DatabaseSync, requested: string) {
  // Match the workbench's full UUID spellings before looking for a prefix.
  const value = requested.replaceAll("urn:", "").replaceAll("uuid:", "");
  const compact = /^[{}]*([0-9a-f-]+)[{}]*$/i
    .exec(value)?.[1]
    ?.replaceAll("-", "");
  if (compact?.length === 32)
    return compact
      .toLowerCase()
      .replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
  const length = Array.from(requested).length;
  if (length < 8)
    throw new Error("Scan ID prefixes must be at least eight characters.");
  const matches = database
    .prepare("SELECT id FROM scans WHERE substr(id, 1, ?) = ? LIMIT 2")
    .all(length, requested.toLowerCase());
  if (!matches.length) throw new Error("Codex Security scan not found.");
  if (matches.length > 1)
    throw new Error(
      `Scan ID prefix "${requested}" matches multiple scans; use a longer prefix.`,
    );
  return String(matches[0].id);
}

export function bindScanThread(database: DatabaseSync, payload: unknown) {
  const { scanId: id, threadId, timeBudgetStartedAt } = binding.parse(payload);
  const scanId = resolveScanId(database, id);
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
