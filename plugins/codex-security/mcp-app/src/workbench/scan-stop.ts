import { accessSync, constants } from "node:fs";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { isRecord } from "../record";
import { withScanCompletionLock } from "./completion-lock";
import {
  cancelActiveWorkers,
  DeepRequiresPython,
  markRunningScanFailed,
  requireEmptyDrafts,
} from "./deep-coordinator";
import { timestamp } from "./deep-workers";
import {
  requireClaim,
  requireModelOwner,
  requireUuid,
  scanOwner,
} from "./scan-owner";
import { stripScanText } from "./scan-text";
import { collectScanUsage } from "./scan-usage";
import { transaction } from "./transaction";
import {
  encodeScanCost,
  mergeScanUsageFields,
  parseScanCost,
} from "./usage-merge";
import { parseUsageJson, UsageRequiresPython } from "./usage-values";
import { scopeCount } from "./scope-count";
import { missingParentFindings } from "./scan-availability";
import { savedWorkers } from "./worker-observation";
import {
  prepareRetention,
  publishAfterStop,
  stoppedContext,
} from "./scan-retention";

const common = { scanId: z.string(), costJson: z.string().optional() };
const fail = z.strictObject({
  ...common,
  claimToken: z.string().optional(),
  modelThreadId: z.string().optional(),
  message: z.string(),
});
const cancel = z.strictObject({ ...common, threadId: z.string().optional() });
type Stop = z.infer<typeof fail> | z.infer<typeof cancel>;
const defer = { requiresPython: true };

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
    if (!scan.row.canceled && scan.row.status !== "running")
      throw new Error("Only a running scan can be canceled.");
  }
  return scan;
}

function transition(
  db: DatabaseSync,
  request: Stop,
  now: string,
  count: number | null,
) {
  const { scanId } = request;
  if ("message" in request) {
    const message = stripScanText(request.message) || null;
    if (!markRunningScanFailed(db, scanId, message, now))
      throw new Error("Only a running scan can be marked failed.");
    db.prepare(
      "UPDATE deep_scan_runs SET terminal_reviewed_surface_count=NULL WHERE scan_id=?",
    ).run(scanId);
    db.prepare(
      `UPDATE deep_scan_runs SET status='failed',phase='terminal',cancel_requested=1,
      error_message=?,completed_at=?,updated_at=? WHERE scan_id=? AND status='running'`,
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
      terminal_reviewed_surface_count=NULL,completed_at=?,updated_at=? WHERE scan_id=? AND status IN ('running','succeeded')`,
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
  const raw =
    cost === null ? undefined : parseUsageJson(Buffer.from(cost), true);
  const previous = !isRecord(raw)
    ? {}
    : "usage" in raw
      ? { ...raw, costObservedAt: raw.costObservedAt ?? null }
      : { cost: raw };
  const usage = await collectScanUsage(
    db,
    state,
    { scanId: id, threadId: "" },
    process.env,
    BigInt(Date.now()) * 1000n,
    undefined,
    completedAt,
  );
  return encodeScanCost(mergeScanUsageFields(previous, { usage }, receipt));
}

async function stopLocked(db: DatabaseSync, state: string, request: Stop) {
  const { scanId } = request;
  const failure = "message" in request;
  if (!failure && request.threadId !== undefined) {
    request.threadId = stripScanText(request.threadId);
    if ([...request.threadId].length > 512)
      throw new Error("Text value must be no longer than 512 characters.");
  }
  const version = () => db.prepare("PRAGMA data_version").get()!.data_version;
  const before = version();
  const receipt = failure ? parseScanCost(request.costJson) : undefined;
  const owner = authorize(db, request);
  const supplied = receipt ?? parseScanCost(request.costJson);
  if (!failure && !request.threadId && owner.active !== scanId) return defer;
  const row = db
    .prepare(
      "SELECT completed_at,json_quote(scan_dir) AS dir FROM scans WHERE id=?",
    )
    .get(scanId)!;
  const dir = JSON.parse(String(row.dir)) as string;
  const workers = savedWorkers(db, scanId);
  const now = timestamp();
  let publish: (() => Promise<void>) | undefined;
  let missingFindings = false;
  if (owner.row.status === "running") {
    try {
      requireEmptyDrafts(db, scanId, dir, workers);
    } catch (error) {
      if (!(error instanceof DeepRequiresPython)) throw error;
      publish = await prepareRetention(db, scanId, {
        outcome: failure ? "failed" : "canceled",
        completedAt: now,
        message: failure ? stripScanText(request.message) : undefined,
      }).catch(() => undefined);
      if (!publish) {
        if (!missingParentFindings(db, scanId, dir)) return defer;
        missingFindings = true;
      }
    }
  }
  if (!(await stoppedContext(db, scanId))) return defer;
  const completedAt =
    owner.row.status === "running" ? now : String(row.completed_at);
  const cost = await stoppedCost(
    db,
    state,
    scanId,
    completedAt,
    supplied,
  ).catch(() => undefined);
  if (cost === undefined) return defer;
  const count =
    owner.row.status === "running" ? scopeCount(db, scanId, dir) : null;
  const ready = transaction(db, "BEGIN IMMEDIATE", () => {
    if (version() !== before) return false;
    const current = authorize(db, request);
    if (current.row.status === "running") {
      if (missingFindings) {
        if (!missingParentFindings(db, scanId, dir)) return false;
        const warning =
          "Could not read the saved parent draft: Saved parent findings: expected a file inside the scan directory";
        db.prepare(
          `UPDATE scans SET completion_warnings_json=json_insert(completion_warnings_json,'$[#]',?)
            WHERE id=? AND NOT EXISTS (SELECT 1 FROM json_each(completion_warnings_json) WHERE value=?)`,
        ).run(warning, scanId, warning);
      } else if (!publish) requireEmptyDrafts(db, scanId, dir, workers);
      transition(db, request, now, count);
    }
    return true;
  });
  if (!ready) return defer;
  // An optional accounting failure must never roll back a stop or replay it.
  try {
    db.prepare(
      "UPDATE scans SET cost_json=? WHERE id=? AND status='failed'",
    ).run(cost, scanId);
  } catch (error) {
    console.error(
      "Could not save stopped scan token usage:",
      (error as Error).message,
    );
  }
  if (publish) await publishAfterStop(db, scanId, publish);
  const context = await stoppedContext(db, scanId);
  if (!context) throw new Error("Could not read the stopped scan.");
  return failure ? context : { ...context.workspace, canceledScanId: scanId };
}

function unsupported(error: unknown) {
  if (
    error instanceof UsageRequiresPython ||
    error instanceof DeepRequiresPython
  )
    return defer;
  throw error;
}

export function failScanLocked(
  db: DatabaseSync,
  state: string,
  request: Omit<z.infer<typeof fail>, "message"> & { message?: string },
) {
  return stopLocked(db, state, {
    ...request,
    message: request.message ?? "",
  }).catch(unsupported);
}

export async function stopScan(
  db: DatabaseSync,
  state: string,
  command: "cancel-scan" | "fail-scan",
  payload: unknown,
) {
  if (process.platform !== "linux") return defer;
  try {
    accessSync("/usr/bin/flock", constants.X_OK);
  } catch {
    return defer;
  }
  const parsed = (command === "cancel-scan" ? cancel : fail).safeParse(payload);
  if (!parsed.success) return defer;
  const request = parsed.data;
  request.scanId = requireUuid(request.scanId, "scan-id");
  return withScanCompletionLock(state, request.scanId, () =>
    stopLocked(db, state, request),
  ).catch(unsupported);
}
