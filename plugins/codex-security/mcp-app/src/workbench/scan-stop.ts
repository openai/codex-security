import { hash } from "node:crypto";
import { join } from "node:path";
import { budgetStop, committedBudgetStop } from "./completion-stop";
import { completeLocked } from "./scan-completion";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { isRecord } from "../record";
import { completionDocument } from "./completion-parent";
import { completionScan, readCompletionFile } from "./completion-binding";
import { withScanCompletionLock } from "./completion-lock";
import { cancelActiveWorkers, markRunningScanFailed } from "./deep-coordinator";
import { timestamp } from "./deep-workers";
import {
  requireClaim,
  requireModelOwner,
  requireUuid,
  scanOwner,
} from "./scan-owner";
import { optionalText } from "./scan-text";
import { collectScanUsage } from "./scan-usage";
import { transaction } from "./transaction";
import {
  encodeScanCost,
  mergeScanUsageFields,
  parseScanCost,
} from "./usage-merge";
import { parseUsageJson } from "./usage-values";
import { phaseSchema } from "./progress-phases";
import { scopeCount } from "./scope-count";
import { missingParentFindings } from "./scan-availability";
import { prepareStoppedResults } from "./scan-recovery";
import { workspaceState } from "./scan-context";
import { publishAfterStop, stoppedContext } from "./scan-retention";

const common = {
  scanId: z.string(),
  costJson: z.string().optional(),
  observedPhase: z.string().optional(),
  phaseObservedAt: z.string().optional(),
};
const fail = z.strictObject({
  ...common,
  claimToken: z.string().optional(),
  modelThreadId: z.string().optional(),
  message: z.string(),
});
const cancel = z.strictObject({ ...common, threadId: z.string().optional() });
type Stop = z.infer<typeof fail> | z.infer<typeof cancel>;

function authorize(db: DatabaseSync, request: Stop) {
  const scan = scanOwner(db, request.scanId);
  if ("message" in request) {
    requireModelOwner(scan, request.modelThreadId);
    if (scan.row.status === "complete")
      throw new Error("A completed scan cannot be marked failed.");
    requireClaim(
      scan,
      request.claimToken,
      "Scan failure is owned by another continuation.",
    );
  } else {
    if (request.threadId && scan.deliveryThread !== request.threadId)
      throw new Error(
        "A scan can only be canceled from its owning Codex thread.",
      );
    if (!scan.row.canceled && scan.row.status !== "running") {
      // The coordinator can record failure before SDK cancellation arrives.
      if (scan.row.status === "failed")
        recordStoppedPhase(db, request, scan.row.mode);
      throw new Error("Only a running scan can be canceled.");
    }
  }
  return scan;
}

// A late SDK cleanup may fill in a missing observation. Never change the
// checkpoint, the first stop outcome, or a previously recorded observation.
function recordStoppedPhase(db: DatabaseSync, request: Stop, mode: unknown) {
  if (mode !== "standard" || !request.observedPhase) return;
  const phase = phaseSchema.safeParse(request.observedPhase);
  const observedAt = request.phaseObservedAt;
  if (!phase.success || !observedAt || !Number.isFinite(Date.parse(observedAt)))
    return;
  db.prepare(
    "UPDATE scan_progress SET last_observed_phase_json=? WHERE scan_id=? AND last_observed_phase_json IS NULL",
  ).run(JSON.stringify({ phase: phase.data, observedAt }), request.scanId);
}

function transition(
  db: DatabaseSync,
  request: Stop,
  now: string,
  count: number | null,
) {
  const { scanId } = request;
  if ("message" in request) {
    const message = optionalText(request.message);
    if (!markRunningScanFailed(db, scanId, message, now))
      throw new Error("Only a running scan can be marked failed.");
    db.prepare(
      "UPDATE deep_scan_runs SET terminal_reviewed_surface_count=NULL WHERE scan_id=?",
    ).run(scanId);
    db.prepare(
      `UPDATE deep_scan_runs SET status='failed',phase='terminal',cancel_requested=1,
      error_message=?,completed_at=?,updated_at=? WHERE scan_id=? AND status IN ('running','interrupted')`,
    ).run(message, now, now, scanId);
  } else {
    const updated = db
      .prepare(
        `UPDATE scans SET status='failed',canceled_at=?,completed_at=?,updated_at=?,log_completed_at=?
      WHERE id=? AND status='running'`,
      )
      .run(now, now, now, now, scanId);
    if (!updated.changes)
      throw new Error("Only a running scan can be canceled.");
    db.prepare(
      `UPDATE deep_scan_runs SET status='canceled',phase='terminal',cancel_requested=1,error_message=NULL,
      terminal_reviewed_surface_count=NULL,completed_at=?,updated_at=? WHERE scan_id=? AND status IN ('running','succeeded','interrupted')`,
    ).run(now, now, scanId);
  }
  cancelActiveWorkers(db, scanId, now);
  const updated = db
    .prepare(
      "UPDATE scan_progress SET updated_at=?,scope_file_count=COALESCE(?,scope_file_count) WHERE scan_id=?",
    )
    .run(now, count, scanId);
  if (!updated.changes)
    throw new Error("Codex Security scan progress not found.");
}

async function stoppedCost(
  db: DatabaseSync,
  state: string,
  id: string,
  completedAt: string,
  receipt: ReturnType<typeof parseScanCost>,
) {
  const value = db
    .prepare("SELECT json_quote(cost_json) AS cost FROM scans WHERE id=?")
    .get(id);
  const cost = JSON.parse(String(value!.cost)) as string | null;
  const raw = cost === null ? undefined : parseUsageJson(cost, true);
  const previous = !isRecord(raw) ? {} : "usage" in raw ? raw : { cost: raw };
  const usage = await collectScanUsage(
    db,
    state,
    { scanId: id, threadId: "" },
    process.env,
    BigInt(Date.now()) * 1000n,
    completedAt,
  );
  return encodeScanCost(mergeScanUsageFields(previous, { usage }, receipt));
}

// Stop clears the coordinator's count. Save it with the original manifest
// digest first, then let retention verify the seal before indexing findings.
function legacyDeepReview(db: DatabaseSync, id: string, dir: string) {
  const name = "scan-manifest.json";
  const row = db
    .prepare(
      `SELECT r.terminal_reviewed_surface_count AS count
       FROM deep_scan_runs r JOIN scans s ON r.scan_id=s.id
       WHERE s.id=? AND s.finalized_review_json IS NULL AND r.status='succeeded'
       AND r.manifest_path=? AND r.terminal_reviewed_surface_count IS NOT NULL`,
    )
    .get(id, join(dir, name));
  if (!row) return;
  try {
    const bytes = readCompletionFile(dir, name);
    const body = bytes && completionDocument(bytes)?.scan;
    if (
      !bytes ||
      !isRecord(body) ||
      body.status !== "completed" ||
      body.coverageRef !== "coverage.json" ||
      body.id !== id
    )
      return;
    return JSON.stringify({
      manifestDigest: "sha256:" + hash("sha256", bytes),
      legacySurfaceCount: row.count,
    });
  } catch {
    // An unreadable aggregate must not prevent cancellation.
    return;
  }
}

async function stopLocked(db: DatabaseSync, state: string, request: Stop) {
  const { scanId } = request;
  const failure = "message" in request;
  if (!failure && request.threadId !== undefined) {
    request.threadId = optionalText(request.threadId, 512) ?? "";
  }

  const receipt = parseScanCost(request.costJson);
  const owner = authorize(db, request);
  const saved = completionScan(db, scanId);
  if (budgetStop(saved)) {
    if (!failure)
      throw new Error("This scan already stopped at its cost limit.");
    return completeLocked(db, state, "complete-scan", request);
  }
  if (failure && committedBudgetStop(saved)) return stoppedContext(db, scanId);
  const { dir } = db
    .prepare("SELECT json_quote(scan_dir) AS dir FROM scans WHERE id=?")
    .get(scanId)!;
  const directory = JSON.parse(String(dir)) as string;
  const count =
    owner.row.status === "running" ? scopeCount(db, scanId, directory) : null;
  const legacy =
    owner.row.status === "running" && owner.row.mode === "deep"
      ? legacyDeepReview(db, scanId, directory)
      : undefined;

  // Stop first so neither a damaged draft nor unavailable accounting can
  // leave a canceled scan running. Replaying a stop keeps the first outcome.
  const { completedAt, canceled } = transaction(db, "BEGIN IMMEDIATE", () => {
    const current = authorize(db, request);
    recordStoppedPhase(db, request, current.row.mode);
    const row = db
      .prepare(
        "SELECT completed_at, json_quote(scan_dir) AS dir FROM scans WHERE id=?",
      )
      .get(scanId)!;
    if (current.row.status === "running") {
      const now = timestamp();
      if (legacy && row.dir === dir)
        db.prepare(
          "UPDATE scans SET finalized_review_json=? WHERE id=? AND finalized_review_json IS NULL",
        ).run(legacy, scanId);
      transition(db, request, now, row.dir === dir ? count : null);
      return { completedAt: now, canceled: !failure };
    }
    return {
      completedAt: String(row.completed_at),
      canceled: Boolean(current.row.canceled),
    };
  });

  try {
    const cost = await stoppedCost(db, state, scanId, completedAt, receipt);
    db.prepare(
      "UPDATE scans SET cost_json=? WHERE id=? AND status='failed'",
    ).run(cost, scanId);
  } catch (error) {
    console.error(
      "Could not save stopped scan token usage:",
      (error as Error).message,
    );
  }

  if (!canceled || owner.row.status === "running") {
    await publishAfterStop(db, scanId, async () => {
      if (missingParentFindings(db, scanId, directory)) {
        const warning =
          "Could not read the saved parent draft: Saved parent findings: expected a file inside the scan directory";
        db.prepare(
          `UPDATE scans SET completion_warnings_json=json_insert(completion_warnings_json,'$[#]',?)
          WHERE id=? AND NOT EXISTS (SELECT 1 FROM json_each(completion_warnings_json) WHERE value=?)`,
        ).run(warning, scanId, warning);
        return;
      }
      const publish = await prepareStoppedResults(db, scanId, canceled);
      if (publish) await publish();
    });
  }

  // App requests return the currently selected workspace scan. An owning
  // conversation may only receive the scan it canceled.
  if (!failure && !request.threadId) {
    const active = scanOwner(db, scanId).active;
    if (!active)
      return {
        ...workspaceState(db, String(owner.row.workspace_id)),
        canceledScanId: scanId,
      };
    if (active !== scanId) {
      if (scanOwner(db, active).row.workspace_id !== owner.row.workspace_id)
        throw new Error("Codex Security scan not found.");
      const selected = await stoppedContext(db, active);
      if (!selected) throw new Error("Could not read the active scan.");
      return { ...selected.workspace, canceledScanId: scanId };
    }
  }
  const context = await stoppedContext(db, scanId);
  if (!context) throw new Error("Could not read the stopped scan.");
  return failure ? context : { ...context.workspace, canceledScanId: scanId };
}

export function failScanLocked(
  db: DatabaseSync,
  state: string,
  request: Omit<z.infer<typeof fail>, "message"> & { message?: string },
) {
  return stopLocked(db, state, {
    ...request,
    message: request.message ?? "",
  });
}

export async function stopScan(
  db: DatabaseSync,
  state: string,
  command: "cancel-scan" | "fail-scan",
  payload: unknown,
) {
  const request = (command === "cancel-scan" ? cancel : fail).parse(payload);
  request.scanId = requireUuid(request.scanId, "scan-id");
  return withScanCompletionLock(state, request.scanId, () =>
    stopLocked(db, state, request),
  );
}
