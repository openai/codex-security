import * as lists from "./collection-filters";
import { lstatSync } from "node:fs";
import { backfillLegacyDetails } from "./legacy-findings";
import type { DatabaseSync } from "node:sqlite";
import { hash } from "node:crypto";
import { compareCodePoints } from "../helpers/json";
import type { FindingsDocument } from "../models";
import { sourceForScan } from "./scan-source";
import { databaseDecoder, readHistory } from "./database";
import { findingSearch } from "./finding-text";
import { findingRelations } from "./finding-relations";
import { renderFindings } from "./finding-result";
import { folded, optionalText, stripScanText } from "./scan-text";
import { requireScanHistory, resolveScanId } from "./scan-thread";

export type FindingPageRequest = lists.Fields<typeof lists.findings> & {
  scanId: string;
};

const fields = [
  "id",
  "finding_id",
  "title",
  "summary",
  "severity",
  "confidence",
  "remediation",
  "details_json",
  "created_at",
] as const;
export type FindingOccurrence = Record<(typeof fields)[number], string>;

// SQLite JSON quoting preserves NULs even on Node 22.
export const occurrenceColumns = fields
  .map((field) => `'${field}', o.${field}`)
  .join(", ");
const { severityOrder, severityRank, findingPreviewLimit } = lists;
const rank = severityOrder
  .map((level, i) => `WHEN '${level}' THEN ${i}`)
  .join(" ");

// New occurrences share a timestamp. Check relations for the first page
// before publishing. Source excerpts are optional and resolved at render time.
export function canPreviewFindings(
  db: DatabaseSync,
  scanId: string,
  { findings }: FindingsDocument,
) {
  if (!findings.length) return true;
  if (!sourceForScan(db, scanId)) return false;
  const page = [...findings]
    .sort(
      (a, b) =>
        severityRank(a.severity.level) - severityRank(b.severity.level) ||
        compareCodePoints(a.occurrenceId, b.occurrenceId),
    )
    .slice(0, findingPreviewLimit);
  const scan = db
    .prepare("SELECT json_quote(started_at) AS started FROM scans WHERE id=?")
    .get(scanId);
  const proposed = Object.fromEntries(
    page.map((row) => [row.occurrenceId, row.findingId]),
  );
  return Boolean(
    scan &&
    findingRelations(
      db,
      scanId,
      JSON.parse(String(scan.started)) as string,
      proposed,
    ),
  );
}

function pageRows(
  database: DatabaseSync,
  from: string,
  values: string[],
  limit: number,
  offset: number,
  sort?: string,
) {
  return database
    .prepare(
      `
    SELECT json_object(${occurrenceColumns}) AS occurrence ${from}
    ORDER BY CASE o.severity ${rank} ELSE ${severityOrder.length} END ${sort === "severity_asc" ? "DESC" : "ASC"}, o.created_at, o.id
    LIMIT ? OFFSET ?
  `,
    )
    .all(...values, limit, offset)
    .map((row) => JSON.parse(String(row.occurrence)) as FindingOccurrence);
}

export function scanFindings(
  database: DatabaseSync,
  scanId: string,
  occurrenceId?: string,
) {
  const rows = pageRows(
    database,
    "FROM finding_occurrences o WHERE o.scan_id=?",
    [scanId],
    findingPreviewLimit,
    0,
  );
  if (occurrenceId !== undefined) {
    const id = optionalText(occurrenceId, 256);
    if (!id) throw new Error("occurrence-id is required.");
    if (!rows.some((row) => row.id === id)) {
      const selected = database
        .prepare(
          `
        SELECT o.scan_id = ? AS belongs, json_object(${occurrenceColumns}) AS occurrence
        FROM finding_occurrences o WHERE o.id=?
      `,
        )
        .get(scanId, id);
      if (!selected)
        throw new Error("Codex Security finding occurrence not found.");
      if (!selected.belongs)
        throw new Error("This finding does not belong to the selected scan.");
      rows.push(JSON.parse(String(selected.occurrence)) as FindingOccurrence);
    }
  }
  const findings = renderFindings(database, scanId, rows);
  if (!findings) return;
  const counts = database
    .prepare(
      `
    SELECT severity,count(*) AS n FROM finding_occurrences WHERE scan_id=? GROUP BY severity
  `,
    )
    .all(scanId);
  const findingCount = counts.reduce((total, row) => total + Number(row.n), 0);
  return {
    findings,
    findingCount,
    findingsTruncated: findingCount > findings.length,
    severityCounts: Object.fromEntries(
      counts.map((row) => [String(row.severity), row.n]),
    ),
  };
}

// A historical occurrence may be outside the scan preview and no longer
// represent its group in the repository index.
export function getFinding(
  path: string,
  { occurrenceId }: { occurrenceId: string },
) {
  const id = optionalText(occurrenceId, 256);
  if (!id) throw new Error("occurrence-id is required.");
  const missing = "Codex Security finding occurrence not found.";
  if (!lstatSync(path, { throwIfNoEntry: false })) throw new Error(missing);
  return readHistory(
    path,
    (db) => {
      const row = db
        .prepare(
          `
      SELECT json_array(o.scan_id,s.target_path,s.scan_dir,json_object(${occurrenceColumns})) AS data
      FROM finding_occurrences o JOIN scans s ON s.id=o.scan_id WHERE o.id=?
    `,
        )
        .get(id);
      if (!row) throw new Error(missing);
      const [scanId, targetPath, scanDir, occurrence] = JSON.parse(
        String(row.data),
      ) as [string, string, string, FindingOccurrence];
      const finding = renderFindings(db, scanId, [occurrence])?.[0];
      if (!finding)
        throw new Error("Could not read the indexed finding for this scan.");
      return { finding: { ...finding, scanId, targetPath, scanDir } };
    },
    async (db) => {
      const row = db
        .prepare(
          "SELECT json_quote(scan_id) AS scan FROM finding_occurrences WHERE id=? AND details_json='{}'",
        )
        .get(id);
      if (row)
        await backfillLegacyDetails(db, JSON.parse(String(row.scan)) as string);
    },
  );
}

export function listFindings(path: string, request: FindingPageRequest) {
  const { severity, sort, status } = request;
  if (
    !lists.pagination.validate(request) ||
    !lists.findings.severity.validate(severity) ||
    !lists.findings.sort.validate(sort) ||
    !lists.findings.status.validate(status)
  )
    throw new Error("Invalid finding page filters or pagination.");
  requireScanHistory(path, request.scanId);
  return readHistory(path, read, async (db) => {
    // Return indexed rows even when archived details cannot be restored.
    await backfillLegacyDetails(db, request.scanId);
  });
  function read(database: DatabaseSync) {
    const scanId = resolveScanId(database, request.scanId);
    const scan = database
      .prepare("SELECT status FROM scans WHERE id = ?")
      .get(scanId);
    if (!scan) throw new Error("Codex Security scan not found.");

    return indexedFindingPage(request)(database, scanId, renderFindings);
  }
}

// Callers choose how to render the page. Only the legacy workbench can open
// source files or recover archived details.
export function indexedFindingPage(request: FindingPageRequest) {
  const {
    limit = findingPreviewLimit,
    offset = 0,
    severity,
    sort,
    status,
    occurrenceHash,
  } = request;
  return function read<T>(
    database: DatabaseSync,
    scanId: string,
    render: (db: DatabaseSync, id: string, rows: FindingOccurrence[]) => T,
  ) {
    const decoder = databaseDecoder(database);
    const values = [scanId];
    const filters = ["o.scan_id = ?"];
    if (occurrenceHash !== undefined) {
      database.function("occurrence_hash", { deterministic: true }, (value) =>
        hash("sha256", decoder.decode(value as Uint8Array)),
      );
      filters.push("occurrence_hash(CAST(o.id AS BLOB)) = ?");
      values.push(occurrenceHash);
    }
    if (severity !== undefined) {
      filters.push("o.severity = ?");
      values.push(severity);
    }
    if (status !== undefined) {
      filters.push("COALESCE(t.status, 'open') = ?");
      values.push(status);
    }
    const query = folded(stripScanText(request.query ?? ""));
    if (query) {
      filters.push(findingSearch(database, decoder, query));
    }
    const from = `FROM finding_occurrences o LEFT JOIN finding_triage t ON t.occurrence_id = o.id
      WHERE ${filters.join(" AND ")}`;
    const total = Number(
      database.prepare("SELECT count(*) AS n " + from).get(...values)!.n,
    );
    const rows = pageRows(database, from, values, limit, offset, sort);
    const findings = render(database, scanId, rows);
    if (!findings)
      throw new Error("Could not read the indexed findings for this scan.");
    const nextOffset = offset + rows.length;
    return {
      findingsPage: {
        findings,
        limit,
        offset,
        nextOffset: nextOffset < total ? nextOffset : null,
        scanId,
        total,
      },
    };
  };
}
