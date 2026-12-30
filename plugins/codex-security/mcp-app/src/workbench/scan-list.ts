import * as lists from "./collection-filters";
import { z } from "zod";
import { lstatSync } from "node:fs";
import { isAbsolute, sep } from "node:path";
import type { DatabaseSync, SQLInputValue } from "node:sqlite";
import { sameFile } from "../helpers/inventory-paths";
import { decodedRows } from "./sqlite-rows";
import { repositoryScopeReader } from "./repository-scope";
import { resolvedPathText } from "../helpers/helper-files";
import { databaseDecoder, readHistory, requireSqliteText } from "./database";
import { caseFold, folded, folderName, stripScanText } from "./scan-text";
import {
  registerScanTime,
  scanSummary,
  scanSummaryColumns,
} from "./scan-summary";

// The CLI and SDK also accept filesystem selectors and larger pages than MCP.
const absolutePath = z.string().refine(isAbsolute).optional();
const scanFilters = z.object({
  sort: lists.scans.sort,
  mode: lists.scans.mode,
  status: lists.scans.status,
  query: z.string().optional(),
  targetId: z.string().optional(),
  scanId: z.string().optional(),
  scanRoot: absolutePath,
  repository: absolutePath,
  skipUnverifiedRepository: z.boolean().optional(),
  preferWorktree: z.boolean().optional(),
  eligibleIdsOnly: z.boolean().optional(),
});
export type ScanList = z.infer<typeof scanFilters> &
  z.infer<typeof lists.pagination>;

function readPage(database: DatabaseSync, request: ScanList, limit?: number) {
  const filters: string[] = [];
  const values: SQLInputValue[] = [];
  const decoder = databaseDecoder(database);
  const scope = request.repository
    ? repositoryScopeReader(database, decoder, "scan-list")(request.repository)
    : undefined;
  if (request.repository && !scope) {
    // Explicitly disabling Git excludes Git history. SDK latest selection
    // can also skip an unverified candidate to try the next checkout.
    if (
      request.skipUnverifiedRepository === true ||
      process.env.CODEX_SECURITY_GIT === ""
    )
      return page([], 0, limit, request.offset);
    throw new Error(
      "Could not verify the checkout against its saved scan history. Check the repository and CODEX_SECURITY_GIT, or list by --scan-root.",
    );
  }
  if (scope) {
    filters.push(scope.clause);
    values.push(...scope.values);
  }
  if (request.scanRoot) {
    const root = resolvedPathText(request.scanRoot, false);
    requireSqliteText([root]);
    if (process.platform === "win32") {
      // Stored directories may use a different case, separator or junction.
      const key = root.toLowerCase();
      const prefix = key.endsWith(sep) ? key : key + sep;
      database.function("in_scan_root", (value) => {
        const path = decoder.decode(value as Uint8Array);
        try {
          const saved = resolvedPathText(path, false).toLowerCase();
          return Number(saved === key || saved.startsWith(prefix));
        } catch {
          // An inaccessible directory cannot establish a match.
          return 0;
        }
      });
      filters.push("in_scan_root(CAST(scans.scan_dir AS BLOB))");
    } else {
      const prefix = root.endsWith(sep) ? root : root + sep;
      filters.push("(scans.scan_dir = ? OR substr(scans.scan_dir, 1, ?) = ?)");
      values.push(root, Array.from(prefix).length, prefix);
    }
  }
  for (const [column, value] of Object.entries({
    id: request.scanId?.toLowerCase(),
    target_id: request.targetId,
    mode: request.mode,
  })) {
    if (value !== undefined) {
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
  const query = folded(stripScanText(request.query ?? ""));
  if (query) {
    database.function("scan_matches", { deterministic: true }, (value) =>
      Number(
        value !== null &&
          folded(decoder.decode(value as Uint8Array)).includes(query),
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
  if (request.eligibleIdsOnly) {
    if (
      !scope ||
      request.status !== "complete" ||
      !request.skipUnverifiedRepository ||
      limit !== undefined ||
      request.sort ||
      request.preferWorktree
    )
      throw new Error("Expected an unpaged, verified repository selection.");
    // The SDK ranks these IDs across checkouts before reading the winner.
    const select = database.prepare(
      `SELECT CAST(scans.id AS BLOB) AS id ${from}`,
    );
    return {
      scans: Array.from(decodedRows(select, decoder, values), (row) => ({
        scanId: row["id"],
      })),
    };
  }
  registerScanTime(database, decoder);
  const start = "scan_time(CAST(scans.started_at AS BLOB))";
  const completed = scope && request.status === "complete" && !request.sort;
  let order: string;
  if (completed) {
    // Remediation changes activity dates. Completed repository scans use
    // completion sequence, then precise completion time and descending ID.
    order = `scans.completion_sequence DESC,
      COALESCE(scan_time(CAST(scans.completed_at AS BLOB)), ${start}) DESC`;
  } else if (request.sort) {
    const direction = request.sort === "started_asc" ? "ASC" : "DESC";
    order = `${start} ${direction} NULLS LAST`;
  } else {
    order = `CASE WHEN scans.status = 'running' AND scans.canceled_at IS NULL THEN 0 ELSE 1 END,
      MAX(COALESCE(scan_time(CAST(scans.updated_at AS BLOB)), ''),
          COALESCE(scan_time(CAST(progress.updated_at AS BLOB)), '')) DESC,
      ${start} DESC`;
  }

  if (request.sort === "name_asc" || request.sort === "name_desc") {
    database.function("scan_folder", { deterministic: true }, (value) =>
      caseFold(folderName(decoder.decode(value as Uint8Array))),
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
    database.prepare(`SELECT ${scanSummaryColumns}${worktreeColumn} ${from} ORDER BY ${order}, scans.id ${completed ? "DESC" : "ASC"}
    ${limit === undefined ? "" : "LIMIT ? OFFSET ?"}`);
  select.setReadBigInts(true);
  const scans = Array.from(decodedRows(select, decoder, values), scanSummary);
  return page(scans, total, limit, offset);
}

function page(
  scans: ReturnType<typeof scanSummary>[],
  total: number,
  limit?: number,
  offset = 0,
) {
  if (limit === undefined) return { scans };
  const nextOffset = offset + limit < total ? offset + limit : null;
  return { scans, total, offset, limit, nextOffset };
}

export async function listScans(path: string, request: ScanList) {
  if (!scanFilters.validate(request))
    throw new Error("Invalid scan filters or sort order.");
  const { offset = 0, limit = offset ? 20 : undefined } = request;
  if (!lists.pagination.validate(request))
    throw new Error(
      "limit must be a positive integer and offset a non-negative integer.",
    );
  // Browsing a fresh profile must not initialize persistent history.
  if (!lstatSync(path, { throwIfNoEntry: false }))
    return page([], 0, limit, offset);
  return readHistory(path, (database) => readPage(database, request, limit));
}
