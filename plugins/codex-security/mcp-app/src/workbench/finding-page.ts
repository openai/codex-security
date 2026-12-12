import { hash } from "node:crypto";
import { databaseEncoding, readHistory } from "./database";
import { severityOrder, validPage } from "./finding-index";
import { renderFindings } from "./finding-result";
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
const columns = fields.map((field) => `'${field}', o.${field}`).join(", ");
const rank = severityOrder
  .map((level, i) => `WHEN '${level}' THEN ${i}`)
  .join(" ");

export function listFindings(path: string, request: FindingPageRequest) {
  const {
    limit = 20,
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
  return readHistory(path, false, (database) => {
    if (
      database
        .prepare("SELECT 1 FROM sqlite_schema WHERE name = 'scan_admissions'")
        .get()
    )
      return { requiresPython: true };
    const scanId = resolveScanId(database, request.scanId);
    const scan = database
      .prepare("SELECT status FROM scans WHERE id = ?")
      .get(scanId);
    if (!scan) throw new Error("Codex Security scan not found.");
    // Python checks the seal and may backfill *any* legacy occurrence before
    // paging, including occurrences outside the requested filters and offset.
    if (
      scan.status === "complete" &&
      database
        .prepare(
          "SELECT 1 FROM finding_occurrences WHERE scan_id = ? AND details_json = '{}' LIMIT 1",
        )
        .get(scanId)
    )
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
    const rows = database
      .prepare(
        `
      SELECT json_object(${columns}) AS occurrence ${from}
      ORDER BY CASE o.severity ${rank} ELSE 5 END ${sort === "severity_asc" ? "DESC" : "ASC"}, o.created_at, o.id
      LIMIT ? OFFSET ?
    `,
      )
      .all(...values, limit, offset);
    if (requiresPython) return { requiresPython: true };
    const findings = renderFindings(
      database,
      scanId,
      rows.map(
        (row) => JSON.parse(String(row.occurrence)) as FindingOccurrence,
      ),
    );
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
  });
}
