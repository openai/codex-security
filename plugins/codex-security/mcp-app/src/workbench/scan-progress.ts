import {
  scanOwner,
  requireModelOwner,
  requireClaim,
  requireUuid,
} from "./scan-owner";
import { pausedProgress, canPause } from "./quota-state";
import { sqliteBusy } from "../sqlite";
import { reviewedFileCount } from "./scan-summary";
import { tableColumns } from "./sqlite-rows";
import { scopeCount } from "./scope-count";
import { requireGeneration } from "./deep-coordinator";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { parseJson } from "../helpers/json";
import { optionalText } from "./scan-text";
import { resolveScanId } from "./scan-thread";
import { phaseSchema, phaseProgressUnitSchema } from "./progress-phases";
import { transaction } from "./transaction";

const count = z.int().nonnegative().optional();
const update = z.strictObject({
  scanId: z.string(),
  modelUpdate: z.literal(true).optional(),
  ackOnly: z.literal(true).optional(),
  refreshScopeFileCount: z.literal(true).optional(),
  coordinatorGeneration: z.int().positive().optional(),
  deepReviewPass: z.int().positive().optional(),
  modelThreadId: z.string().optional(),
  claimToken: z.string().optional(),
  phase: phaseSchema.optional(),
  phaseProgressUnit: phaseProgressUnitSchema.optional(),
  phaseItemsCompleted: count,
  phaseItemsTotal: count,
  reviewItemsCompleted: count,
  reviewItemsTotal: count,
  reportableFindingsCount: count,
  model: z.string().optional(),
  reasoningEffort: z.string().optional(),
});

function current(database: DatabaseSync, id: string) {
  const select = database.prepare(`
    SELECT scans.mode, scans.status, scans.phase, p.*
    FROM scans JOIN scan_progress p ON p.scan_id = scans.id WHERE scans.id = ?`);
  select.setReadBigInts(true);
  const row = select.get(id);
  if (!row) throw new Error("Codex Security scan not found.");
  return row;
}

const progressSnapshot = (
  fileCount: string,
) => `SELECT p.scan_id, p.scope_file_count, p.updated_at AS progress_updated_at,
       coalesce(run.updated_at, '') AS review_updated_at,
       CASE WHEN ${canPause} AND run.status='interrupted' THEN run.coordinator_generation END AS pause,
       json_patch(
           json_object(
               'candidates', json_object('reportable', p.reportable_findings_count),
               'coverage', json_patch(
                   json_object('closedRows', p.review_items_completed,
                               'filesTotal', p.scope_file_count,
                               'worklistRows', p.review_items_total),
                   json_object('filesReviewed', nullif(${fileCount}, 0))
               ),
               'phase', scans.phase,
               'phaseProgress', json_object('completed', p.phase_items_completed,
                                            'total', p.phase_items_total, 'unit', p.phase_progress_unit),
               'preflightProgress', json_object('completed', p.preflight_checks_completed,
                                                'total', p.preflight_checks_total),
               'preflightIssues', json(p.preflight_issues_json),
               'reviewPass', p.deep_review_pass,
               'status', CASE WHEN scans.canceled_at <> '' THEN 'canceled' ELSE scans.status END,
               'updatedAt', p.updated_at
           ),
           CASE
               WHEN p.last_observed_phase_json IS NOT NULL
                   THEN json_object('lastObservedPhase', json(p.last_observed_phase_json))
               WHEN run.scan_id IS NULL THEN '{}' ELSE (
               SELECT json_object('independentReviews', json_object(
                   'active', active,
                   'completed', run.completion_sequence,
                   'maximum', run.max_discovery_runs,
                   'consolidating', json(CASE WHEN scans.status = 'running' AND run.status!='interrupted' AND (
                       run.phase IN ('reducing', 'terminal') OR (active = 0 AND buffered > 0)
                   ) THEN 'true' ELSE 'false' END)
               ))
               FROM (
                   SELECT count(*) FILTER (WHERE status IN ('queued', 'running')) AS active,
                          count(*) FILTER (WHERE status = 'succeeded' AND merge_state = 'buffered') AS buffered
                   FROM deep_scan_workers WHERE scan_id = run.scan_id AND kind = 'discovery'
               )
           ) END
       ) AS progress_json
FROM scans JOIN scan_progress AS p ON p.scan_id = scans.id
LEFT JOIN deep_scan_runs AS run ON scans.mode = 'deep' AND run.scan_id = scans.id
WHERE scans.id = ?`;

export function scanProgressResult(database: DatabaseSync, scanId: string) {
  // Read-only polling cannot migrate a database owned by an older host.
  const receipts = tableColumns(database, "standard_reviewed_files");
  const select = database.prepare(
    progressSnapshot(receipts.size ? reviewedFileCount : "0"),
  );
  select.setReadBigInts(true);
  const row = select.get(scanId);
  if (!row) throw new Error("Codex Security scan not found.");
  return {
    reviewUpdatedAt: String(row.review_updated_at),
    progress: {
      ...pausedProgress(row.pause),
      ...(parseJson(String(row.progress_json)) as {
        updatedAt: string;
        status: string;
        coverage: {
          filesTotal: number | bigint | null;
          filesReviewed?: number | bigint;
        };
      }),
    },
  };
}

export function readProgress(database: DatabaseSync, requested: string) {
  return {
    scan: {
      progress: scanProgressResult(database, resolveScanId(database, requested))
        .progress,
    },
  };
}

const ownershipError = "Scan updates are owned by another continuation.";

// Inventory refresh is optional. Never wait behind a scan writer or
// apply a count if the scan stopped or moved after reading its receipt.
function refreshScopeFileCount(
  db: DatabaseSync,
  scanId: string,
  token?: string,
) {
  const empty = { scopeFileCount: null };
  const directory = () => {
    const scan = scanOwner(db, scanId);
    if (scan.row.status !== "running") return;
    const path = String(
      db
        .prepare("SELECT json_quote(scan_dir) AS path FROM scans WHERE id=?")
        .get(scanId)!.path,
    );
    return { scan, dir: JSON.parse(path) as string };
  };
  const original = directory();
  if (!original) return empty;
  requireClaim(original.scan, token, ownershipError);
  const count = scopeCount(db, scanId, original.dir);
  if (count === null) return empty;
  const timeout = db.prepare("PRAGMA busy_timeout").get()!.timeout;
  db.exec("PRAGMA busy_timeout = 0");
  try {
    return transaction(db, "BEGIN IMMEDIATE", () => {
      const current = directory();
      if (current?.dir !== original.dir) return empty;
      requireClaim(current.scan, token, ownershipError);
      db.prepare(
        "UPDATE scan_progress SET scope_file_count=?,updated_at=? WHERE scan_id=?",
      ).run(count, new Date().toISOString(), scanId);
      return { scopeFileCount: count };
    });
  } catch (error) {
    if (sqliteBusy(error, true)) return { ...empty, retry: true };
    throw error;
  } finally {
    db.exec(`PRAGMA busy_timeout = ${timeout}`);
  }
}

function modelProgress(database: DatabaseSync, scanId: string) {
  const row = database
    .prepare(
      "SELECT json_quote(user_context) AS context, completion_warnings_json AS warnings FROM scans WHERE id=?",
    )
    .get(scanId)!;
  const warnings = parseJson(String(row.warnings)) as string[];
  return {
    scanId,
    progress: scanProgressResult(database, scanId).progress,
    userContext: JSON.parse(String(row.context)),
    ...(warnings.length ? { warnings } : {}),
  };
}

function authorize(
  database: DatabaseSync,
  args: z.infer<typeof update>,
  readOnly = false,
) {
  const scan = scanOwner(database, args.scanId);
  const deep = scan.row.mode === "deep";
  const preflight =
    args.modelUpdate &&
    deep &&
    scan.row.phase === "preflight" &&
    !scan.row.canceled;
  if (readOnly && !preflight) return;
  requireModelOwner(scan, args.modelThreadId);
  if (scan.row.status !== "running")
    throw new Error("Only a running scan can update progress.");
  if (preflight) {
    if (scan.token !== null)
      requireClaim(scan, args.claimToken, ownershipError);
    return { scan: modelProgress(database, args.scanId), deepPreflight: true };
  }
  if (deep) {
    const coordinator = database
      .prepare(
        "SELECT coordinator_generation,status FROM deep_scan_runs WHERE scan_id=?",
      )
      .get(args.scanId);
    if (coordinator?.status === "interrupted")
      throw new Error("Resume the paused Deep Scan before updating progress.");
    if (
      coordinator?.status === "running" &&
      args.modelUpdate &&
      !scan.row.cli
    ) {
      if (
        args.phase &&
        phaseSchema.options.indexOf(args.phase) >
          phaseSchema.options.indexOf("discovery")
      )
        throw new Error(
          "Wait for Deep Scan discovery to finish before advancing.",
        );
      args.model = undefined;
      args.reasoningEffort = undefined;
    }
    if (
      coordinator &&
      (coordinator.status === "running" ||
        args.coordinatorGeneration !== undefined)
    ) {
      requireGeneration(
        Number(coordinator.coordinator_generation),
        args.coordinatorGeneration,
      );
    }
  } else if (args.coordinatorGeneration !== undefined)
    throw new Error("Coordinator leases apply only to Deep Scan progress.");
  requireClaim(scan, args.claimToken, ownershipError);
  if (args.deepReviewPass !== undefined && !deep)
    throw new Error("Only Deep Scan can record a deep review pass.");
}

export function updateProgress(database: DatabaseSync, payload: unknown) {
  const args = update.parse(payload);
  args.scanId = requireUuid(args.scanId, "scan-id");
  const { scanId } = args;
  if (args.refreshScopeFileCount)
    return refreshScopeFileCount(database, scanId, args.claimToken);

  // A model preflight observes the committed state even while the
  // coordinator holds the writer lock. All updates reread under that lock.
  if (args.modelUpdate) {
    const preflight = transaction(database, "BEGIN", () =>
      authorize(database, args, true),
    );
    if (preflight) return preflight;
  }
  // Match the workbench's five 5s writer waits and 50/100/200/400ms backoff.
  // This connection is private to the command. Never retry a transaction body.
  database.exec("PRAGMA busy_timeout = 25750");
  return transaction(database, "BEGIN IMMEDIATE", () => {
    const result = authorize(database, args);
    if (result) return result;
    const model = optionalText(args.model, 200);
    const row = current(database, scanId);
    const old = phaseSchema.parse(row.phase);
    const phase = args.phase ?? old;
    const phases = phaseSchema.options;
    if (phases.indexOf(phase) < phases.indexOf(old))
      throw new Error("Scan progress cannot move to an earlier phase.");
    const changed = phase !== old;
    const total =
      args.phaseItemsTotal ?? (changed ? 0 : (row.phase_items_total as bigint));
    const completed =
      args.phaseItemsCompleted ??
      (changed ? 0 : (row.phase_items_completed as bigint));
    const unit =
      args.phaseProgressUnit ?? (changed ? null : row.phase_progress_unit);
    if (completed > total)
      throw new Error("Completed phase items cannot exceed total phase items.");
    if (total > 0 && unit === null)
      throw new Error(
        "Phase progress with a nonzero total requires a progress unit.",
      );
    if (!changed) {
      if (total < (row.phase_items_total as bigint))
        throw new Error("Phase item total cannot decrease within a phase.");
      if (completed < (row.phase_items_completed as bigint))
        throw new Error(
          "Completed phase items cannot decrease within a phase.",
        );
      if (row.phase_progress_unit !== null && unit !== row.phase_progress_unit)
        throw new Error("Phase progress unit cannot change within a phase.");
    }
    const reviews = args.reviewItemsTotal ?? (row.review_items_total as bigint);
    const closed =
      args.reviewItemsCompleted ?? (row.review_items_completed as bigint);
    const currentPass = (row.deep_review_pass ?? 0n) as bigint;
    const pass = args.deepReviewPass ?? currentPass;
    if (pass < currentPass)
      throw new Error(
        "Deep Scan progress cannot move to an earlier review pass.",
      );
    const advancing = pass > currentPass;
    if (advancing && args.reviewItemsCompleted !== 0)
      throw new Error(
        "A new Deep Scan review pass must start with zero completed items.",
      );
    if (!advancing && reviews < (row.review_items_total as bigint))
      throw new Error(
        "Review item total cannot decrease within a review pass.",
      );
    if (!advancing && closed < (row.review_items_completed as bigint))
      throw new Error(
        "Completed review items cannot decrease within a review pass.",
      );
    if (closed > reviews)
      throw new Error(
        "Completed review items cannot exceed total review items.",
      );
    const validation = phases.indexOf("validation");
    const reportable =
      args.reportableFindingsCount ??
      (phases.indexOf(old) < validation && phases.indexOf(phase) >= validation
        ? 0
        : row.reportable_findings_count);
    const timestamp = new Date().toISOString();
    database
      .prepare(
        `
      UPDATE scans SET phase=?, model=COALESCE(?,model), reasoning_effort=COALESCE(?,reasoning_effort), updated_at=?
      WHERE id=?`,
      )
      .run(phase, model, args.reasoningEffort ?? null, timestamp, scanId);
    database
      .prepare(
        `
      UPDATE scan_progress SET phase_items_total=?, phase_items_completed=?, phase_progress_unit=?,
        preflight_checks_total=?, preflight_checks_completed=?, review_items_total=?, review_items_completed=?,
        reportable_findings_count=?, deep_review_pass=?, updated_at=? WHERE scan_id=?`,
      )
      .run(
        total,
        completed,
        unit,
        phase === "preflight" && row.mode !== "deep"
          ? total
          : row.preflight_checks_total,
        phase === "preflight" && row.mode !== "deep"
          ? completed
          : row.preflight_checks_completed,
        reviews,
        closed,
        reportable,
        args.deepReviewPass ?? row.deep_review_pass,
        timestamp,
        scanId,
      );
    if (args.modelUpdate) return { scan: modelProgress(database, scanId) };
    return args.ackOnly ? {} : { readContext: scanId };
  });
}
