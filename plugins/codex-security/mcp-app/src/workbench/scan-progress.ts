import { DatabaseSync } from "node:sqlite";
import { parseJson } from "../helpers/json";
import { sqliteFilename } from "../windows-path";
import { requireSqliteText } from "./database";
import { transaction } from "./transaction";

function independentReviews(
  database: DatabaseSync,
  scanId: string,
  parentRunning: boolean,
) {
  const statement = database.prepare(
    `SELECT run.phase, run.completion_sequence AS completed, run.max_discovery_runs AS maximum,
            count(*) FILTER (WHERE worker.status IN ('queued', 'running')) AS active,
            count(*) FILTER (WHERE worker.status = 'succeeded' AND worker.merge_state = 'buffered') AS buffered
       FROM deep_scan_runs AS run
       LEFT JOIN deep_scan_workers AS worker ON worker.scan_id = run.scan_id AND worker.kind = 'discovery'
      WHERE run.scan_id = ?
      GROUP BY run.scan_id`,
  );
  statement.setReadBigInts(true);
  const run = statement.get(scanId);
  if (!run) return undefined;
  return {
    active: run.active,
    completed: run.completed,
    maximum: run.maximum,
    consolidating:
      parentRunning &&
      (run.phase === "reducing" ||
        run.phase === "terminal" ||
        (run.active === 0n && run.buffered !== 0n)),
  };
}

export function readScanProgress(databasePath: string, scanId: string) {
  requireSqliteText([scanId]);
  const database = new DatabaseSync(sqliteFilename(databasePath), {
    readOnly: true,
  });
  try {
    database.exec("PRAGMA busy_timeout = 5000");
    return transaction(database, "BEGIN", () => {
      const row = database
        .prepare(
          `SELECT scans.mode, scans.status, json_object(
             'candidates', json_object('reportable', p.reportable_findings_count),
             'coverage', json_object('closedRows', p.review_items_completed,
                                     'filesTotal', p.scope_file_count,
                                     'worklistRows', p.review_items_total),
             'phase', scans.phase,
             'phaseProgress', json_object('completed', p.phase_items_completed,
                                          'total', p.phase_items_total, 'unit', p.phase_progress_unit),
             'preflightProgress', json_object('completed', p.preflight_checks_completed,
                                              'total', p.preflight_checks_total),
             'preflightIssues', json(p.preflight_issues_json),
             'reviewPass', p.deep_review_pass,
             'status', CASE WHEN scans.canceled_at <> '' THEN 'canceled' ELSE scans.status END,
             'updatedAt', p.updated_at
           ) AS progress
           FROM scans JOIN scan_progress AS p ON p.scan_id = scans.id
           WHERE scans.id = ?`,
        )
        .get(scanId);
      if (!row) throw new Error("Codex Security scan not found.");
      const progress = parseJson(String(row.progress)) as Record<
        string,
        unknown
      >;
      if (row.mode === "deep") {
        const reviews = independentReviews(
          database,
          scanId,
          row.status === "running",
        );
        if (reviews) progress.independentReviews = reviews;
      }
      return { scan: { progress } };
    });
  } finally {
    database.close();
  }
}
