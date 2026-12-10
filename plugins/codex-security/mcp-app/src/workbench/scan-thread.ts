import type { DatabaseSync } from "node:sqlite";
import statement from "../../../shared/workbench-bind-scan-thread.json";
import * as z from "zod/v4";

const binding = z.object({
  scanId: z.string(),
  threadId: z.string(),
  timeBudgetStartedAt: z.string().optional(),
});

function resolveScanId(database: DatabaseSync, requested: string) {
  // Match the workbench's full UUID spellings before looking for a prefix.
  const compact = requested
    .replaceAll("urn:", "")
    .replaceAll("uuid:", "")
    .replace(/^\{|\}$/g, "")
    .replaceAll("-", "");
  if (/^[0-9a-f]{32}$/i.test(compact))
    return compact
      .toLowerCase()
      .replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
  if (requested.length < 8)
    throw new Error("Scan ID prefixes must be at least eight characters.");
  const matches = database
    .prepare("SELECT id FROM scans WHERE substr(id, 1, ?) = ? LIMIT 2")
    .all(requested.length, requested.toLowerCase());
  if (!matches.length) throw new Error("Codex Security scan not found.");
  if (matches.length > 1)
    throw new Error(
      `Scan ID prefix "${requested}" matches multiple scans; use a longer prefix.`,
    );
  return String(matches[0].id);
}

export function bindScanThread(database: DatabaseSync, payload: unknown) {
  const {
    scanId: requested,
    threadId,
    timeBudgetStartedAt,
  } = binding.parse(payload);
  const scanId = resolveScanId(database, requested);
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
