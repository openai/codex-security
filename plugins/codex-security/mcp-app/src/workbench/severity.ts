import { renameSync } from "node:fs";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { parseJson, stringifyJson } from "../helpers/json";
import { sqliteFilename } from "../windows-path";
import { requireSqliteText } from "./database";
import { findingTable, type Finding } from "./findings";
import { transaction } from "./transaction";

const fields = {
  classificationRuns: "classification_runs",
  findingId: "finding_id",
  occurrenceId: "occurrence_id",
  inputSha256: "input_sha256",
  rubricSha256: "rubric_sha256",
  knowledgeBaseSha256: "knowledge_base_sha256",
  assessedAt: "assessed_at",
  source: "source",
  decision: "decision",
  level: "level",
  rubricLabel: "rubric_label",
  rationale: "rationale",
  confidence: "confidence",
  reviewTrigger: "review_trigger",
} as const;

type Assessment = Record<
  Exclude<keyof typeof fields, "classificationRuns">,
  string | null
> & { classificationRuns?: number | null };

export type SeverityCheckpoint =
  | {
      action: "begin";
      scanId: string;
      findingIds: string[];
      assessedAt: string;
      rubricSha256: string | null;
      reprocess?: boolean;
      rubric?: { sha256: string | null; revision?: number; reviewId?: string };
      knowledgeBaseSha256: string | null;
      classificationRuns?: number;
    }
  | {
      action: "finish";
      reviewId: string;
      scanId: string;
      temporary: string;
    }
  | {
      action: "save";
      reviewId?: string;
      scanId: string;
      finding: Finding;
      previousInputSha256?: string | null;
      assessment: Assessment;
    };

export function assessments(
  database: DatabaseSync,
  findingIds: string[],
  scanId?: string,
): Assessment[] {
  requireSqliteText([...findingIds, scanId]);
  const table =
    scanId === undefined
      ? "finding_severity_assessments"
      : "scan_severity_assessments";
  const scope = scanId === undefined ? "" : "WHERE assessment.scan_id = ?";
  // JSON preserves embedded NULs across Node 22 SQLite TEXT results.
  const hasRunCount = database
    .prepare(`PRAGMA table_info(${table})`)
    .all()
    .some((column) => column.name === "classification_runs");
  const projection = Object.entries(fields)
    .filter(([key]) => key !== "classificationRuns" || hasRunCount)
    .map(([key, column]) => `'${key}', assessment.${column}`)
    .join(", ");
  // Keep selected IDs first so each assessment is a primary-key lookup.
  const rows = database
    .prepare(
      `SELECT json_object(${projection}) AS value FROM json_each(?) AS selected
       CROSS JOIN ${table} AS assessment ON assessment.finding_id = selected.value
       ${scope} ORDER BY selected.key`,
    )
    .all(
      stringifyJson(findingIds, 0),
      ...(scanId === undefined ? [] : [scanId]),
    );
  return rows.map((row) => parseJson(String(row.value)) as Assessment);
}

export function severityCheckpoint(
  database: DatabaseSync,
  payload: SeverityCheckpoint,
  timestamp: string,
): { assessments?: Assessment[] } {
  requireSqliteText([payload.scanId, timestamp]);
  return transaction(database, "BEGIN IMMEDIATE", () => {
    if (payload.action === "begin") {
      requireSqliteText([
        ...payload.findingIds,
        payload.assessedAt,
        payload.rubricSha256,
        payload.knowledgeBaseSha256,
      ]);
      const findingIds = stringifyJson(payload.findingIds, 0);
      // Legacy callers without a review ID have no finish step.
      const binding =
        payload.rubric?.reviewId === undefined
          ? payload.rubric
          : { ...payload.rubric, pending: true };
      database
        .prepare(
          `INSERT INTO scan_severity_classifications (
            scan_id, finding_ids_json, assessed_at, rubric_sha256, knowledge_base_sha256, classification_runs, rubric_binding_json
          ) VALUES (?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(scan_id) DO UPDATE SET
            finding_ids_json = excluded.finding_ids_json,
            assessed_at = excluded.assessed_at,
            rubric_sha256 = excluded.rubric_sha256,
            knowledge_base_sha256 = excluded.knowledge_base_sha256,
            classification_runs = excluded.classification_runs,
            rubric_binding_json = excluded.rubric_binding_json`,
        )
        .run(
          payload.scanId,
          findingIds,
          payload.assessedAt,
          payload.rubricSha256,
          payload.knowledgeBaseSha256,
          payload.classificationRuns ?? null,
          binding === undefined ? null : stringifyJson(binding, 0),
        );
      // Cache hits are not saved again by the classifier. Keep each scan's own assessments.
      database
        .prepare(
          `INSERT INTO scan_severity_assessments
           SELECT ?, assessment.* FROM json_each(?) AS selected
           JOIN finding_severity_assessments AS assessment
             ON assessment.finding_id = selected.value
           WHERE true
           ON CONFLICT(scan_id, finding_id) DO NOTHING`,
        )
        .run(payload.scanId, findingIds);
      if (payload.reprocess) {
        // Keep a scan-local row so retries cannot re-seed a stale global vote.
        // An unrecorded run count is never a cache hit on a new review.
        database
          .prepare(
            `UPDATE scan_severity_assessments SET classification_runs = NULL
             WHERE scan_id = ? AND finding_id IN (SELECT value FROM json_each(?))`,
          )
          .run(payload.scanId, findingIds);
      }
      return {
        assessments: assessments(database, payload.findingIds, payload.scanId),
      };
    }
    const requireCurrentReview = () => {
      if (
        !database
          .prepare(
            `SELECT 1 FROM scan_severity_classifications
             WHERE scan_id = ? AND json_extract(rubric_binding_json, '$.reviewId') IS ?`,
          )
          .get(payload.scanId, payload.reviewId ?? null)
      ) {
        throw new Error(
          "A newer severity classification superseded this review.",
        );
      }
    };
    if (payload.action === "finish") {
      // Hold the same write transaction as begin through the atomic replacement.
      // Even a cache-only review can be superseded before exporting its result.
      requireCurrentReview();
      database
        .prepare(
          `UPDATE scan_severity_classifications
           SET rubric_binding_json = json_remove(rubric_binding_json, '$.pending')
           WHERE scan_id = ?`,
        )
        .run(payload.scanId);
      renameSync(
        payload.temporary,
        join(dirname(payload.temporary), "severity-classification.json"),
      );
      return {};
    }
    if (payload.action !== "save")
      throw new Error("Unknown severity checkpoint action.");
    const { finding } = payload;
    const assessment = { ...payload.assessment, assessedAt: timestamp };
    const values = Object.fromEntries(
      Object.entries(fields).map(([key, column]) => [
        column,
        assessment[key as keyof Assessment] ?? null,
      ]),
    );
    requireSqliteText([
      finding.findingId,
      ...Object.values(values).filter(
        (value): value is string => typeof value === "string",
      ),
    ]);
    // Another request can replace the scan settings while votes are in flight.
    // Compare the same bindings used for cache hits before updating either cache.
    if (
      database
        .prepare(
          `SELECT 1 FROM scan_severity_classifications
           WHERE scan_id = ? AND classification_runs IS NOT NULL
             AND (classification_runs IS NOT ? OR rubric_sha256 IS NOT ?
                  OR knowledge_base_sha256 IS NOT ?)`,
        )
        .get(
          payload.scanId,
          assessment.classificationRuns ?? null,
          assessment.rubricSha256,
          assessment.knowledgeBaseSha256,
        )
    ) {
      throw new Error(
        "Severity classification settings changed during review.",
      );
    }
    // A concurrent review may have saved different evidence under the
    // same settings. Leave both caches intact so a retry can resume.
    if (
      payload.previousInputSha256 !== undefined &&
      database
        .prepare(
          `SELECT 1 FROM scan_severity_assessments
           WHERE scan_id = ? AND finding_id = ?
             AND input_sha256 IS NOT ? AND input_sha256 IS NOT ?`,
        )
        .get(
          payload.scanId,
          assessment.findingId,
          payload.previousInputSha256,
          assessment.inputSha256,
        )
    ) {
      throw new Error(
        "Severity evidence changed during review. Retry classification.",
      );
    }
    requireCurrentReview();
    // External scan directories may not have been indexed on this machine.
    if (
      !database
        .prepare("SELECT 1 FROM findings WHERE id = ?")
        .get(finding.findingId)
    ) {
      requireSqliteText(findingTable.identity(finding));
      database
        .prepare(findingTable.insert)
        .run(
          finding.findingId,
          ...findingTable.identity(finding),
          stringifyJson(finding, 0),
          timestamp,
          timestamp,
        );
    }
    for (const [table, key, row] of [
      ["finding_severity_assessments", "finding_id", values],
      [
        "scan_severity_assessments",
        "scan_id, finding_id",
        { scan_id: payload.scanId, ...values },
      ],
    ] as const) {
      const columns = Object.keys(row);
      database
        .prepare(
          `INSERT INTO ${table} (${columns.join(", ")})
         VALUES (${columns.map(() => "?").join(", ")})
         ON CONFLICT(${key}) DO UPDATE SET ${columns.map((column) => `${column} = excluded.${column}`).join(", ")}`,
        )
        .run(...Object.values(row));
    }
    return {};
  });
}

export function readSeverityClassification(
  databasePath: string,
  scanId: string,
): unknown {
  requireSqliteText([scanId]);
  const database = new DatabaseSync(sqliteFilename(databasePath), {
    readOnly: true,
  });
  try {
    database.exec("PRAGMA busy_timeout = 5000");
    return transaction(database, "BEGIN", () => {
      const tables = database
        .prepare(
          `SELECT name FROM sqlite_master WHERE type = 'table'
           AND name IN ('scan_severity_classifications', 'scan_severity_assessments')`,
        )
        .all()
        .map((row) => row.name);
      if (!tables.includes("scan_severity_classifications")) return {};
      const columns = database
        .prepare("PRAGMA table_info(scan_severity_classifications)")
        .all()
        .map((column) => column.name);
      const row = database
        .prepare(
          `SELECT json_object(
            'findingIds', json(finding_ids_json), 'assessedAt', assessed_at,
            'rubricSha256', rubric_sha256, 'knowledgeBaseSha256', knowledge_base_sha256
            ${columns.includes("classification_runs") ? ", 'classificationRuns', classification_runs" : ""}
            ${columns.includes("rubric_binding_json") ? ", 'rubric', json(rubric_binding_json)" : ""}
          ) AS value FROM scan_severity_classifications WHERE scan_id = ?`,
        )
        .get(scanId);
      if (!row) return {};
      const classification = parseJson(String(row.value)) as {
        findingIds: string[];
      };
      return {
        scanId,
        ...classification,
        assessments: assessments(
          database,
          classification.findingIds,
          tables.includes("scan_severity_assessments") ? scanId : undefined,
        ),
      };
    });
  } finally {
    database.close();
  }
}
