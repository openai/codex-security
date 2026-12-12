import { backfillLegacyDetails } from "./legacy-findings";
import type { DatabaseSync } from "node:sqlite";
import { hash } from "node:crypto";
import { compareCodePoints } from "../helpers/json";
import type { FindingsDocument } from "../models";
import { sourceForScan } from "./scan-source";
import { databaseEncoding, readHistory } from "./database";
import { severityOrder, validPage } from "./finding-index";
import { findingRelations } from "./finding-relations";
import {
  locationLimit,
  previewLocations,
  renderFindings,
} from "./finding-result";
import { caseFold, stripScanText } from "./scan-text";
import { resolveScanId } from "./scan-thread";

export type FindingPageRequest = {
  scanId: string;
  occurrenceHash?: string;
  query?: string;
  severity?: string;
  status?: string;
  sort?: string;
  offset?: number;
  limit?: number;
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
const rank = severityOrder
  .map((level, i) => `WHEN '${level}' THEN ${i}`)
  .join(" ");

export const scanFindingLimit = 20;

// New occurrences share one timestamp. Probe the same first page and sites
// renderFindings will read after indexing, while Python can still take over.
export function canPreviewFindings(
  db: DatabaseSync,
  scanId: string,
  { findings }: FindingsDocument,
) {
  if (!findings.length) return true;
  const source = sourceForScan(db, scanId);
  if (!source) return false;
  const page = [...findings]
    .sort(
      (a, b) =>
        severityOrder.indexOf(a.severity.level) -
          severityOrder.indexOf(b.severity.level) ||
        compareCodePoints(a.occurrenceId, b.occurrenceId),
    )
    .slice(0, scanFindingLimit);
  const scan = db
    .prepare("SELECT json_quote(started_at) AS started FROM scans WHERE id=?")
    .get(scanId);
  const proposed = Object.fromEntries(
    page.map((row) => [row.occurrenceId, row.findingId]),
  );
  if (
    !scan ||
    !findingRelations(db, scanId, JSON.parse(String(scan.started)), proposed)
  )
    return false;
  return page.every(({ locations }) => {
    const sites = [...locations]
      .sort(
        (a, b) =>
          Number(b.role === "root_control") - Number(a.role === "root_control"),
      )
      .slice(0, locationLimit)
      .map(({ path, role, startLine, endLine }) => ({
        path,
        role: role ?? null,
        startLine,
        endLine: endLine ?? startLine,
      }));
    return previewLocations(source, sites) !== undefined;
  });
}

function needsPython(
  database: DatabaseSync,
  scanId: string,
  completed: boolean,
) {
  // Mutations cannot initiate backfill inside their writer transaction.
  return (
    database
      .prepare("SELECT 1 FROM sqlite_schema WHERE name = 'scan_admissions'")
      .get() ||
    (completed &&
      database
        .prepare(
          "SELECT 1 FROM finding_occurrences WHERE scan_id = ? AND details_json = '{}' LIMIT 1",
        )
        .get(scanId))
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
    ORDER BY CASE o.severity ${rank} ELSE 5 END ${sort === "severity_asc" ? "DESC" : "ASC"}, o.created_at, o.id
    LIMIT ? OFFSET ?
  `,
    )
    .all(...values, limit, offset)
    .map((row) => JSON.parse(String(row.occurrence)) as FindingOccurrence);
}

export function scanFindings(
  database: DatabaseSync,
  scanId: string,
  completed: boolean,
  occurrenceId?: string,
) {
  if (needsPython(database, scanId, completed)) return;
  const rows = pageRows(
    database,
    "FROM finding_occurrences o WHERE o.scan_id=?",
    [scanId],
    scanFindingLimit,
    0,
  );
  if (occurrenceId !== undefined) {
    const id = stripScanText(occurrenceId);
    if (!id) throw new Error("occurrence-id is required.");
    if ([...id].length > 256)
      throw new Error("Text value must be no longer than 256 characters.");
    if (!rows.some((row) => row.id === id)) {
      const selected = database
        .prepare(
          `
        SELECT scan_id, json_object(${occurrenceColumns}) AS occurrence
        FROM finding_occurrences o WHERE o.id=?
      `,
        )
        .get(id);
      if (!selected)
        throw new Error("Codex Security finding occurrence not found.");
      if (selected.scan_id !== scanId)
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

export function listFindings(path: string, request: FindingPageRequest) {
  const {
    limit = scanFindingLimit,
    offset = 0,
    severity,
    sort,
    status,
    occurrenceHash,
  } = request;
  if (
    !validPage(request) ||
    (severity !== undefined && !severityOrder.includes(severity)) ||
    (sort !== undefined && !["severity_asc", "severity_desc"].includes(sort)) ||
    (status !== undefined && !["open", "closed"].includes(status))
  )
    return { requiresPython: true };
  return readHistory(path, false, read, (db) =>
    backfillLegacyDetails(db, request.scanId),
  );
  function read(database: DatabaseSync) {
    const scanId = resolveScanId(database, request.scanId);
    const scan = database
      .prepare("SELECT status FROM scans WHERE id = ?")
      .get(scanId);
    if (!scan) throw new Error("Codex Security scan not found.");
    if (needsPython(database, scanId, scan.status === "complete"))
      return { requiresPython: true };

    const decoder = new TextDecoder(databaseEncoding(database), {
      fatal: true,
      ignoreBOM: true,
    });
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
    const query = caseFold(stripScanText(request.query ?? ""));
    if (query === undefined) return { requiresPython: true };
    let requiresPython = false;
    if (query) {
      database.function("finding_matches", { deterministic: true }, (value) => {
        const folded = caseFold(decoder.decode(value as Uint8Array));
        if (folded === undefined) requiresPython = true;
        return Number(folded?.includes(query) ?? false);
      });
      filters.push(`(finding_matches(CAST(o.title AS BLOB)) OR finding_matches(CAST(o.summary AS BLOB))
        OR EXISTS (SELECT 1 FROM finding_locations l WHERE l.occurrence_id = o.id
          AND finding_matches(CAST(l.relative_path AS BLOB))))`);
    }
    const from = `FROM finding_occurrences o LEFT JOIN finding_triage t ON t.occurrence_id = o.id
      WHERE ${filters.join(" AND ")}`;
    const total = Number(
      database.prepare("SELECT count(*) AS n " + from).get(...values)!.n,
    );
    const rows = pageRows(database, from, values, limit, offset, sort);
    if (requiresPython) return { requiresPython: true };
    const findings = renderFindings(database, scanId, rows);
    if (!findings) return { requiresPython: true };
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
  }
}
