import { dirname } from "node:path";
import { compareCodePoints } from "../helpers/json";
import { databaseDecoder } from "./database";
import { usageReceipts } from "./usage-receipts";
import { timestamp } from "./usage-values";
import { scanUuid } from "../workbench-arguments";
import { stripScanText } from "./scan-text";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";

const binding = z.object({
  scanId: z.string(),
  threadId: z.string(),
  timeBudgetStartedAt: z.string().optional(),
});

export function resolveScanId(database: DatabaseSync, requested: string) {
  const id = scanUuid(requested, "lookup");
  if (id) return id;
  const length = Array.from(requested).length;
  if (length < 8)
    throw new Error("Scan ID prefixes must be at least eight characters.");
  const matches = database
    .prepare(
      "SELECT json_quote(id) AS id FROM scans WHERE substr(id, 1, ?) = ? LIMIT 2",
    )
    .all(length, requested.toLowerCase());
  if (!matches.length) throw new Error("Codex Security scan not found.");
  if (matches.length > 1)
    throw new Error(
      `Scan ID prefix "${requested}" matches multiple scans; use a longer prefix.`,
    );
  return JSON.parse(String(matches[0].id)) as string;
}

const bindThread = `UPDATE scans SET continuation_thread_id = CASE
    WHEN json_extract(recipe_json, '$._codexSecurityHostedScanId') = id
    THEN coalesce(continuation_thread_id, :threadId) ELSE :threadId END,
    updated_at = :timestamp,
    recipe_json = CASE WHEN :timeBudgetStartedAt IS NULL THEN recipe_json
        ELSE json_insert(recipe_json, '$.timeBudgetStartedAt', :timeBudgetStartedAt) END
WHERE id = :scanId RETURNING json_quote(continuation_thread_id) AS thread`;

export function bindScanThread(database: DatabaseSync, payload: unknown) {
  const { scanId: id, threadId, timeBudgetStartedAt } = binding.parse(payload);
  const scanId = resolveScanId(database, id);
  // JSON quoting preserves embedded NULs when reading SQLite text on Node 22.
  const row = database.prepare(bindThread).get({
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
  return new Set(
    ids.filter(
      (id): id is string => typeof id === "string" && stripScanText(id) !== "",
    ),
  );
}

export type SessionLinks = Map<string, string | null>;

// This optional write runs after the scan state commits. Reconciliation
// without native logs must not erase an earlier verified parent.
export function saveScanSessions(
  db: DatabaseSync,
  scanId: string,
  links: SessionLinks,
) {
  if (!links.size) return;
  try {
    db.prepare(
      `INSERT INTO scan_session_links(scan_id, thread_id, parent_thread_id)
      SELECT ?, key, value FROM json_each(?) WHERE key != ''
      ON CONFLICT(scan_id, thread_id) DO UPDATE SET
        parent_thread_id=coalesce(parent_thread_id, excluded.parent_thread_id)`,
    ).run(scanId, JSON.stringify(Object.fromEntries(links)));
  } catch (error) {
    console.error(
      "Could not save scan session relationships:",
      (error as Error).message,
    );
  }
}

export function scanThreadFields(database: DatabaseSync, scanId: string) {
  const { owners, workers, dedicated } = scanThreads(database, scanId);
  const registered = threads([...owners, ...workers]);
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
        const state = dirname(databaseDecoder(database).decode(row.file));
        const { sessionIds } = usageReceipts(
          state,
          { id: scanId, mode: String(row.mode), warnings: new Set() },
          begin,
          end,
          { sessionsOnly: true },
        );
        workers.push(...[...sessionIds].sort(compareCodePoints));
      }
    } catch {
      // Unavailable usage telemetry must not prevent opening a saved scan.
    }
  }
  const threadIds = [...threads([...owners, ...workers])];
  const links: SessionLinks = new Map([...registered].map((id) => [id, null]));
  for (const { link } of database
    .prepare(
      `SELECT json_array(thread_id, parent_thread_id) AS link
     FROM scan_session_links WHERE scan_id=? ORDER BY thread_id`,
    )
    .all(scanId)) {
    const [id, parent] = JSON.parse(String(link));
    links.set(id, parent);
  }
  for (const id of threadIds) if (!links.has(id)) links.set(id, null);
  return {
    threadIds,
    rolloutSessions: Array.from(links, ([threadId, parentThreadId]) => ({
      threadId,
      parentThreadId,
    })),
    executionThreadIds: [
      ...threads(dedicated ? [owners[0], ...workers] : workers),
    ],
  };
}
