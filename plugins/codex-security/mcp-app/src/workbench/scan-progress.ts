import { DatabaseSync } from "node:sqlite";
import { parseJson } from "../helpers/json";
import { sqliteFilename } from "../windows-path";
import { requireSqliteText } from "./database";

export function readScanProgress(databasePath: string, scanId: string) {
  requireSqliteText([scanId]);
  const database = new DatabaseSync(sqliteFilename(databasePath), {
    readOnly: true,
  });
  try {
    database.exec("PRAGMA busy_timeout = 5000");
    // One statement observes scan progress and discovery workers in the same snapshot.
    const statement = database.prepare(`
      SELECT json_object(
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
      ) AS progress, scans.status, run.phase AS review_phase,
      run.completion_sequence AS completed, run.max_discovery_runs AS maximum,
      count(*) FILTER (WHERE worker.status IN ('queued', 'running')) AS active,
      count(*) FILTER (WHERE worker.status = 'succeeded' AND worker.merge_state = 'buffered') AS buffered
      FROM scans JOIN scan_progress AS p ON p.scan_id = scans.id
      LEFT JOIN deep_scan_runs AS run ON scans.mode = 'deep' AND run.scan_id = scans.id
      LEFT JOIN deep_scan_workers AS worker ON worker.scan_id = run.scan_id AND worker.kind = 'discovery'
      WHERE scans.id = ?
      GROUP BY scans.id
    `);
    statement.setReadBigInts(true);
    const row = statement.get(scanId);
    if (!row) throw new Error("Codex Security scan not found.");
    const progress = parseJson(String(row.progress)) as Record<string, unknown>;
    if (row.review_phase !== null) {
      progress.independentReviews = {
        active: row.active,
        completed: row.completed,
        maximum: row.maximum,
        consolidating:
          row.status === "running" &&
          (row.review_phase === "reducing" ||
            row.review_phase === "terminal" ||
            (row.active === 0n && row.buffered !== 0n)),
      };
    }
    return { scan: { progress } };
  } finally {
    database.close();
  }
}
