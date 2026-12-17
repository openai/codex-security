import { dirname } from "node:path";
import { compareCodePoints } from "../helpers/json";
import { databaseEncoding } from "./database";
import { usageReceipts } from "./usage-receipts";
import { timestamp } from "./usage-values";
import { stripScanText } from "./scan-text";
import type { DatabaseSync } from "node:sqlite";
import statement from "../../../shared/workbench-bind-scan-thread.json";
import * as z from "zod/v4";

const binding = z.object({
  scanId: z.string(),
  threadId: z.string(),
  timeBudgetStartedAt: z.string().optional(),
});

export function scanUuid(requested: string): string | undefined {
  const value = requested.replaceAll("urn:", "").replaceAll("uuid:", "");
  const compact = /^[{}]*([0-9a-f-]+)[{}]*$/i
    .exec(value)?.[1]
    ?.replaceAll("-", "");
  if (compact?.length === 32)
    return compact
      .toLowerCase()
      .replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
}

export function resolveScanId(database: DatabaseSync, requested: string) {
  // Match the workbench's full UUID spellings before looking for a prefix.
  const id = scanUuid(requested);
  if (id) return id;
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

export function scanThreads(database: DatabaseSync, scanId: string) {
  const scan = database
    .prepare(
      `
    SELECT json_array(s.continuation_thread_id,s.deep_scan_owner_thread_id,w.thread_id) AS owners,
      s.mode, s.recipe_json IS NOT NULL AS dedicated
    FROM scans s LEFT JOIN workspaces w ON w.id=s.workspace_id WHERE s.id=?
  `,
    )
    .get(scanId)!;
  const owners = JSON.parse(String(scan.owners)) as (string | null)[];
  const workers =
    scan.mode === "deep"
      ? database
          .prepare(
            `
      SELECT DISTINCT json_quote(sdk_thread_id) AS thread
      FROM deep_scan_worker_threads WHERE scan_id=? ORDER BY sdk_thread_id
    `,
          )
          .all(scanId)
          .map((row) => JSON.parse(String(row.thread)) as string)
      : [];
  return { owners, workers, dedicated: !!scan.dedicated };
}

export function threads(ids: (string | null)[]) {
  return [
    ...new Set(
      ids.filter(
        (id): id is string =>
          typeof id === "string" && stripScanText(id) !== "",
      ),
    ),
  ];
}

export function scanThreadFields(database: DatabaseSync, scanId: string) {
  const { owners, workers, dedicated } = scanThreads(database, scanId);
  const row = database
    .prepare(
      `
    SELECT mode, started_at, coalesce(log_completed_at,completed_at) AS ended,
      (SELECT CAST(file AS BLOB) FROM pragma_database_list WHERE name='main') AS file
    FROM scans WHERE id=?`,
    )
    .get(scanId)!;
  if (row.file instanceof Uint8Array && row.file.length) {
    try {
      const begin = timestamp(row.started_at);
      const end = timestamp(row.ended) ?? BigInt(Date.now()) * 1000n;
      if (begin !== undefined) {
        const state = dirname(
          new TextDecoder(databaseEncoding(database), {
            fatal: true,
            ignoreBOM: true,
          }).decode(row.file),
        );
        const { sessionIds } = usageReceipts(
          state,
          { id: scanId, mode: String(row.mode), warnings: new Set() },
          begin,
          end,
          true,
        );
        workers.push(...[...sessionIds].sort(compareCodePoints));
      }
    } catch {
      // Unavailable usage telemetry must not prevent opening a saved scan.
    }
  }
  return {
    threadIds: threads([...owners, ...workers]),
    executionThreadIds: threads(dedicated ? [owners[0], ...workers] : workers),
  };
}
