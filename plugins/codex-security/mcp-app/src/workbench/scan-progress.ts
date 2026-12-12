import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import * as z from "zod/v4";
import { parseJson } from "../helpers/json";
import snapshot from "../../../shared/workbench-scan-progress.json" with { type: "json" };
import { stripScanText } from "./scan-text";
import { resolveScanId } from "./scan-thread";
import { transaction } from "./transaction";

export const phaseSchema = z.enum([
  "preflight",
  "threat_model",
  "discovery",
  "validation",
  "attack_path",
  "reporting",
]);
export const phaseProgressUnitSchema = z.enum([
  "checks",
  "threat_surfaces",
  "review_receipts",
  "candidate_findings",
  "validated_findings",
  "report_artifacts",
]);

const count = z.int().nonnegative().optional();
const update = z.strictObject({
  scanId: z.guid().toLowerCase(),
  modelUpdate: z.literal(true),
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

export function scanProgressResult(database: DatabaseSync, scanId: string) {
  const select = database.prepare(snapshot.join("\n"));
  select.setReadBigInts(true);
  const row = select.get(scanId);
  if (!row) throw new Error("Codex Security scan not found.");
  return {
    reviewUpdatedAt: String(row.review_updated_at),
    progress: parseJson(String(row.progress_json)) as {
      updatedAt: string;
      status: string;
      coverage: { filesTotal: number | bigint | null };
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

function authorize(
  database: DatabaseSync,
  args: z.infer<typeof update>,
  status: SQLOutputValue,
) {
  // JSON quoting preserves embedded NULs in IDs on Node 22.
  const row = database
    .prepare(
      `
    SELECT s.handoff_status, s.launch_kind, json_quote(s.handoff_claim_token) AS token,
      json_quote(COALESCE(NULLIF(s.continuation_thread_id, ''), s.deep_scan_owner_thread_id, w.thread_id)) AS owner
    FROM scans s JOIN workspaces w ON w.id = s.workspace_id WHERE s.id = ?`,
    )
    .get(args.scanId)!;
  const token = JSON.parse(String(row.token));
  if (args.modelThreadId !== undefined && token === null) {
    if (row.handoff_status === "pending")
      throw new Error(
        "This Codex Security scan handoff has not been delivered. Claim the pending Codex Security scan handoff before continuing.",
      );
    const owner = JSON.parse(String(row.owner));
    if (owner === null) {
      if (!(row.launch_kind === "import" && status === "complete"))
        throw new Error("This scan is awaiting its owning Codex thread.");
    } else if (owner !== args.modelThreadId)
      throw new Error("This scan requires its owning Codex thread.");
  }
  if (status !== "running")
    throw new Error("Only a running scan can update progress.");
  if (
    token === null &&
    row.handoff_status === "delivered" &&
    args.claimToken === undefined
  )
    return;
  if (args.claimToken !== undefined) {
    if (!z.guid().safeParse(args.claimToken.replace(/^recovery_/u, "")).success)
      throw new Error("claim-token must be a UUID.");
    if (args.claimToken.toLowerCase() === token) return;
  }
  throw new Error("Scan updates are owned by another continuation.");
}

export function updateProgress(database: DatabaseSync, payload: unknown) {
  const args = update.parse(payload);
  const { scanId } = args;
  const model = stripScanText(args.model ?? "");
  if (Array.from(model).length > 200)
    throw new Error("Text value must be no longer than 200 characters.");

  // Python can acknowledge Deep preflight without a writer lock.
  if (
    database.prepare("SELECT mode FROM scans WHERE id=?").get(scanId)?.mode ===
    "deep"
  )
    return { requiresPython: true };
  // Match the workbench's five 5s writer waits and 50/100/200/400ms backoff.
  // This connection is private to the command. Never retry a transaction body.
  database.exec("PRAGMA busy_timeout = 25750");
  return transaction(database, "BEGIN IMMEDIATE", () => {
    const row = current(database, scanId);
    // Deep updates need Python's preflight and coordinator lease checks.
    if (row.mode === "deep") return { requiresPython: true };
    authorize(database, args, row.status);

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
    if (reviews < (row.review_items_total as bigint))
      throw new Error(
        "Review item total cannot decrease within a review pass.",
      );
    if (closed < (row.review_items_completed as bigint))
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
    const scan = database
      .prepare(
        `
      UPDATE scans SET phase=?, model=COALESCE(?,model), reasoning_effort=COALESCE(?,reasoning_effort), updated_at=?
      WHERE id=? RETURNING json_quote(user_context) AS context, completion_warnings_json AS warnings`,
      )
      .get(
        phase,
        model || null,
        args.reasoningEffort ?? null,
        timestamp,
        scanId,
      )!;
    database
      .prepare(
        `
      UPDATE scan_progress SET phase_items_total=?, phase_items_completed=?, phase_progress_unit=?,
        preflight_checks_total=?, preflight_checks_completed=?, review_items_total=?, review_items_completed=?,
        reportable_findings_count=?, updated_at=? WHERE scan_id=?`,
      )
      .run(
        total,
        completed,
        unit,
        phase === "preflight" ? total : row.preflight_checks_total,
        phase === "preflight" ? completed : row.preflight_checks_completed,
        reviews,
        closed,
        reportable,
        timestamp,
        scanId,
      );
    const warnings = parseJson(String(scan.warnings)) as string[];
    return {
      scan: {
        scanId,
        progress: scanProgressResult(database, scanId).progress,
        userContext: JSON.parse(String(scan.context)),
        ...(warnings.length ? { warnings } : {}),
      },
    };
  });
}
