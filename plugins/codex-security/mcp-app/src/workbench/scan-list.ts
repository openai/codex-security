import { lstatSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import type { DatabaseSync, SQLInputValue } from "node:sqlite";
import { sameFile } from "../helpers/inventory-paths";
import { DeferredRepositoryRepair } from "./migrations";
import { repositoryScope } from "./repository-scope";
import { resolvedPathText } from "../helpers/helper-files";
import { databaseEncoding, openWorkbenchDatabase } from "./database";
import { caseFold, folderName, stripScanText } from "./scan-text";
import { scanStartKey, scanSummary } from "./scan-summary";
import { transaction } from "./transaction";

export type ScanList = {
  scanId?: string;
  targetId?: string;
  mode?: string;
  status?: string;
  sort?: string;
  query?: string;
  scanRoot?: string;
  repository?: string;
  preferWorktree?: boolean;
  offset?: number;
  limit?: number;
};

// Node 22 truncates SQLite text at embedded NULs, including in saved names.
const textColumns = [
  "id",
  "name",
  "parent_scan_id",
  "continuation_thread_id",
  "target_id",
  "target_path",
  "target_revision",
  "target_summary",
  "mode",
  "scope",
  "scan_dir",
  "model",
  "reasoning_effort",
  "status",
  "phase",
  "handoff_status",
  "canceled_at",
  "started_at",
  "updated_at",
  "completed_at",
  "log_completed_at",
  "cost_json",
  "completion_warnings_json",
]
  .map((column) => `CAST(scans.${column} AS BLOB) AS ${column}`)
  .join(", ");
const columns = `${textColumns},
  scans.recipe_json IS NOT NULL AS recipe_available,
  lifecycle.snapshot AS lifecycle_json,
  progress.reportable_findings_count, progress.scope_file_count,
  progress.review_items_completed, progress.review_items_total,
  CAST(progress.updated_at AS BLOB) AS progress_updated_at,
  (SELECT COUNT(*) FROM finding_occurrences WHERE scan_id = scans.id) AS finding_count`;

function readPage(database: DatabaseSync, request: ScanList, limit?: number) {
  // Unscanned checkouts can defer target backfill to Python. Filtering before
  // that repair would silently hide older scans in the same history.
  if (
    database
      .prepare("SELECT 1 FROM scans WHERE target_id IS NULL LIMIT 1")
      .get()
  )
    return { requiresPython: true };

  const filters: string[] = [];
  const values: SQLInputValue[] = [];
  const decoder = new TextDecoder(databaseEncoding(database), {
    fatal: true,
    ignoreBOM: true,
  });
  const scope = request.repository
    ? repositoryScope(database, request.repository, decoder)
    : undefined;
  if (request.repository && !scope) return { requiresPython: true };
  if (scope) {
    filters.push(scope.clause);
    values.push(...scope.values);
  }
  if (request.scanRoot) {
    const root = resolvedPathText(request.scanRoot, false);
    if (!root.isWellFormed()) return { requiresPython: true };
    const prefix = root.endsWith("/") ? root : root + "/";
    filters.push("(scans.scan_dir = ? OR substr(scans.scan_dir, 1, ?) = ?)");
    values.push(root, Array.from(prefix).length, prefix);
  }
  for (const [column, value] of Object.entries({
    id: request.scanId?.toLowerCase(),
    target_id: request.targetId,
    mode: request.mode,
  })) {
    if (value) {
      filters.push(`scans.${column} = ?`);
      values.push(value);
    }
  }
  if (request.status === "canceled")
    filters.push("scans.canceled_at IS NOT NULL");
  else if (request.status) {
    filters.push("scans.status = ? AND scans.canceled_at IS NULL");
    values.push(request.status);
  }
  // Some SQLite bindings swallow exceptions in callbacks. Remember
  // unsupported values even when filtering or LIMIT excludes their row.
  let requiresPython = false;
  function fold(value: string) {
    const folded = caseFold(value);
    if (folded === undefined) requiresPython = true;
    return folded ?? "";
  }
  const query = fold(stripScanText(request.query ?? ""));
  if (requiresPython) return { requiresPython: true };
  if (query) {
    database.function("scan_matches", { deterministic: true }, (value) =>
      Number(
        value !== null &&
          fold(decoder.decode(value as Uint8Array)).includes(query),
      ),
    );
    const matches = [
      "id",
      "target_path",
      "name",
      "target_summary",
      "scope",
      "mode",
    ].map((column) => `scan_matches(CAST(scans.${column} AS BLOB))`);
    filters.push(`(${matches.join(" OR ")})`);
  }
  const from = `FROM scans
    JOIN scan_progress AS progress ON progress.scan_id = scans.id
    JOIN scan_lifecycles AS lifecycle ON lifecycle.scan_id = scans.id
    ${filters.length ? "WHERE " + filters.join(" AND ") : ""}`;
  let order = `CASE WHEN scans.status = 'running' AND scans.canceled_at IS NULL THEN 0 ELSE 1 END,
    MAX(julianday(upper(scans.updated_at)), julianday(upper(progress.updated_at))) DESC,
    julianday(upper(scans.started_at)) DESC`;
  const completed = scope && request.status === "complete" && !request.sort;
  if (request.sort || completed) {
    database.function("scan_start", { deterministic: true }, (value) => {
      const key = scanStartKey(decoder.decode(value as Uint8Array));
      if (key !== "legacy") return key;
      requiresPython = true;
      return null;
    });
    const direction = request.sort === "started_asc" ? "ASC" : "DESC";
    // Remediation changes activity dates. Completed repository scans use
    // completion sequence, then precise completion time and descending ID.
    order = completed
      ? "scans.completion_sequence DESC, scan_start(CAST(COALESCE(scans.completed_at, scans.started_at) AS BLOB)) DESC NULLS LAST"
      : `scan_start(CAST(scans.started_at AS BLOB)) ${direction} NULLS LAST`;
  }

  if (request.sort === "name_asc" || request.sort === "name_desc") {
    database.function("scan_folder", { deterministic: true }, (value) =>
      fold(folderName(decoder.decode(value as Uint8Array))),
    );
    const direction = request.sort === "name_asc" ? "ASC" : "DESC";
    order = `scan_folder(CAST(scans.target_path AS BLOB)) ${direction}, ${order}`;
  }

  let worktreeColumn = "";
  if (scope && request.preferWorktree) {
    const cache = new Map<string, number>();
    database.function("in_worktree", (value) => {
      const target = decoder.decode(value as Uint8Array);
      if (!cache.has(target))
        cache.set(target, Number(sameFile(scope.path, target)));
      return cache.get(target)!;
    });
    worktreeColumn =
      ", in_worktree(CAST(scans.target_path AS BLOB)) AS in_current_worktree";
    order = "in_current_worktree DESC, " + order;
  }

  // Count and select from the same snapshot, even if a scan changes status.
  const offset = request.offset ?? 0;
  const total =
    limit === undefined
      ? 0
      : Number(
          database.prepare(`SELECT COUNT(*) AS total ${from}`).get(...values)!
            .total,
        );
  if (limit !== undefined) values.push(limit, offset);
  const select =
    database.prepare(`SELECT ${columns}${worktreeColumn} ${from} ORDER BY ${order}, scans.id ${completed ? "DESC" : "ASC"}
    ${limit === undefined ? "" : "LIMIT ? OFFSET ?"}`);
  select.setReadBigInts(true);
  const scans = [];
  for (const row of select.iterate(...values)) {
    if (requiresPython) return { requiresPython: true };
    for (const [column, value] of Object.entries(row)) {
      if (value instanceof Uint8Array) row[column] = decoder.decode(value);
    }
    const summary = scanSummary(row);
    if (!summary) return { requiresPython: true };
    scans.push(summary);
  }
  if (requiresPython) return { requiresPython: true };
  return page(scans, total, limit, offset);
}

function page(
  scans: NonNullable<ReturnType<typeof scanSummary>>[],
  total: number,
  limit?: number,
  offset = 0,
) {
  if (limit === undefined) return { scans };
  const nextOffset = offset + limit < total ? offset + limit : null;
  return { scans, total, offset, limit, nextOffset };
}

export async function listScans(path: string, request: ScanList) {
  if (
    (request.repository !== undefined &&
      (process.platform !== "linux" ||
        request.repository !== resolve(request.repository))) ||
    (request.sort &&
      !["started_asc", "started_desc", "name_asc", "name_desc"].includes(
        request.sort,
      )) ||
    (request.scanRoot &&
      (process.platform === "win32" || !isAbsolute(request.scanRoot)))
  )
    return { requiresPython: true };
  const { offset = 0, limit = offset ? 20 : undefined } = request;
  if (
    !Number.isSafeInteger(offset) ||
    offset < 0 ||
    (limit !== undefined && (!Number.isSafeInteger(limit) || limit <= 0))
  )
    throw new Error(
      "limit must be a positive integer and offset a non-negative integer.",
    );
  // Browsing a fresh profile must not initialize persistent history.
  if (!lstatSync(path, { throwIfNoEntry: false }))
    return page([], 0, limit, offset);
  const database = await openWorkbenchDatabase(path, {
    deferred: true,
    requireRepository: Boolean(request.repository),
  }).catch((error: unknown) => {
    if (error instanceof DeferredRepositoryRepair) return undefined;
    throw error;
  });
  if (!database) return { requiresPython: true };
  try {
    return transaction(database, "BEGIN", () =>
      readPage(database, request, limit),
    );
  } finally {
    database.close();
  }
}
