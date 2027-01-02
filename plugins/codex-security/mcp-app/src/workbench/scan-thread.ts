import { lstatSync } from "node:fs";
import { dirname } from "node:path";
import { compareCodePoints } from "../helpers/json";
import { databaseDecoder } from "./database";
import { usageReceipts } from "./usage-receipts";
import { timestamp } from "./usage-values";
import { scanLookup, shortScanPrefixMessage } from "../workbench-arguments";
import { stripScanText } from "./scan-text";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";

const binding = z.object({
  scanId: z.string(),
  threadId: z.string(),
  timeBudgetStartedAt: z.string().optional(),
});

// Opening a missing profile would initialize it even when the scan lookup fails.
export function requireScanHistory(path: string, requested: string) {
  if (lstatSync(path, { throwIfNoEntry: false })) return;
  if (!scanLookup(requested)) throw new Error(shortScanPrefixMessage);
  throw new Error("Codex Security scan not found.");
}

export function resolveScanId(database: DatabaseSync, requested: string) {
  const lookup = scanLookup(requested);
  if (!lookup) throw new Error(shortScanPrefixMessage);
  if (lookup.uuid !== undefined) return lookup.uuid;
  const matches = database
    .prepare(
      "SELECT json_quote(id) AS id FROM scans WHERE instr(id, ?) = 1 LIMIT 2",
    )
    .all(lookup.prefix);
  if (!matches.length) throw new Error("Codex Security scan not found.");
  if (matches.length > 1)
    throw new Error(
      `Scan ID prefix "${requested}" matches multiple scans; use a longer prefix.`,
    );
  return JSON.parse(String(matches[0].id)) as string;
}

const bindThread = `UPDATE scans SET continuation_thread_id = CASE
    WHEN mode='standard' AND json_extract(recipe_json, '$._codexSecurityHostedScanId') = id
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

// A malformed SQLite value must not select a different thread or file after
// replacement decoding. Keep NULL distinct from a non-text storage class.
export function textColumn(column: string) {
  return `CASE typeof(${column}) WHEN 'text' THEN CAST(${column} AS BLOB)
    WHEN 'null' THEN NULL ELSE 0 END`;
}

export function scanTextReader(database: DatabaseSync, warnings?: Set<string>) {
  const decoder = databaseDecoder(database);
  return (value: unknown, warning?: string) => {
    if (value === null) return null;
    if (value instanceof Uint8Array) {
      try {
        return decoder.decode(value);
      } catch {
        // Retain valid measurements for the rest of the graph.
      }
    }
    if (warning) warnings?.add(warning);
    return null;
  };
}

export function scanThreads(
  database: DatabaseSync,
  scanId: string,
  read = scanTextReader(database),
) {
  const scan = database
    .prepare(
      `
    SELECT ${textColumn("s.continuation_thread_id")} AS continuation,
      ${textColumn("s.deep_scan_owner_thread_id")} AS owner,
      ${textColumn("w.thread_id")} AS workspace,
      s.mode, s.recipe_json IS NOT NULL AS dedicated,
      CASE WHEN s.mode='deep' AND json_valid(s.source_scopes_json)
        THEN json_extract(s.source_scopes_json, '$.quotaPausedAt') END AS paused
    FROM scans s LEFT JOIN workspaces w ON w.id=s.workspace_id WHERE s.id=?
  `,
    )
    .get(scanId)!;
  const owners = [scan.continuation, scan.owner, scan.workspace].map((value) =>
    read(value, "scan_root_unavailable"),
  );
  const workers =
    scan.mode === "deep"
      ? database
          .prepare(
            `
      SELECT DISTINCT ${textColumn("sdk_thread_id")} AS thread
      FROM deep_scan_worker_threads WHERE scan_id=? ORDER BY sdk_thread_id
    `,
          )
          .all(scanId)
          .map((row) => read(row.thread, "worker_thread_unavailable"))
      : [];
  const quotaPausedAt =
    typeof scan.paused === "string" ? scan.paused : undefined;
  return { owners, workers, dedicated: !!scan.dedicated, quotaPausedAt };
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
        parent_thread_id=excluded.parent_thread_id
        WHERE parent_thread_id IS NULL AND excluded.parent_thread_id IS NOT NULL`,
    ).run(scanId, JSON.stringify(Object.fromEntries(links)));
  } catch (error) {
    console.error(
      "Could not save scan session relationships:",
      (error as Error).message,
    );
  }
}

export function scanThreadFields(database: DatabaseSync, scanId: string) {
  const { owners, workers, dedicated, quotaPausedAt } = scanThreads(
    database,
    scanId,
  );
  const row = database
    .prepare(
      `
    SELECT mode, started_at, coalesce(log_completed_at,completed_at) AS ended,
      (SELECT CAST(file AS BLOB) FROM pragma_database_list WHERE name='main') AS file
    FROM scans WHERE id=?`,
    )
    .get(scanId)!;
  const links: SessionLinks = new Map();
  for (const id of threads([...owners, ...workers])) links.set(id, null);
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
          true,
          links,
        );
        workers.push(...[...sessionIds].sort(compareCodePoints));
      }
    } catch {
      // Unavailable usage telemetry must not prevent opening a saved scan.
    }
  }
  const threadIds = [...threads([...owners, ...workers])];
  try {
    const read = scanTextReader(database);
    for (const row of database
      .prepare(
        `SELECT ${textColumn("thread_id")} AS thread, ${textColumn("parent_thread_id")} AS parent
         FROM scan_session_links WHERE scan_id=? ORDER BY thread_id`,
      )
      .all(scanId)) {
      const id = read(row.thread);
      const parent = read(row.parent);
      // A damaged parent must not match a parentless native session.
      if (id && (row.parent === null || parent)) links.set(id, parent);
    }
  } catch {
    // Older or damaged indexes must not prevent reading or completing a scan.
  }
  return {
    threadIds,
    ...(quotaPausedAt && { quotaPausedAt }),
    rolloutSessions: Array.from(links, ([threadId, parentThreadId]) => ({
      threadId,
      parentThreadId,
    })),
    executionThreadIds: [
      ...threads(dedicated ? [owners[0], ...workers] : workers),
    ],
  };
}
