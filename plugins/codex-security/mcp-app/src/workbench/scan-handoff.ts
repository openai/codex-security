import type { HandoffCommand } from "../workbench-operations";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { openWorkbenchDatabase } from "./database";
import { requireFiniteNumbers } from "../helpers/json";
import { scanContext, scanResult, workspaceState } from "./scan-context";
import {
  authorizeContext,
  claimToken,
  requireClaim,
  requireUuid,
  scanOwner,
} from "./scan-owner";
import { stripScanText } from "./scan-text";
import { resolveScanId } from "./scan-thread";

const base = z.strictObject({ scanId: z.string() });
const claim = base.extend({ claimToken: z.string() });
const commands = {
  "claim-handoff-delivery": claim.extend({
    takeOverStale: z.boolean().optional(),
  }),
  "release-handoff-delivery": claim,
  "attach-scan-continuation-thread": claim.extend({ threadId: z.string() }),
  "mark-handoff-delivered": claim.extend({
    threadId: z.string().optional(),
    returnContext: z.boolean().optional(),
    occurrenceId: z.string().optional(),
  }),
  "update-scan-context": base.extend({
    threadId: z.string().optional(),
    workspaceId: z.string().optional(),
    claimToken: z.string().optional(),
    userContext: z.string().optional(),
    userContextStdin: z.boolean().optional(),
    maxTimeMinutes: z.number().optional(),
  }),
  "prepare-scan-draft": base.extend({ modelThreadId: z.string().optional() }),
} satisfies Record<HandoffCommand, z.ZodType>;

function threadId(value: string | undefined) {
  const thread = stripScanText(value ?? "");
  if ([...thread].length > 512)
    throw new Error("Text value must be no longer than 512 characters.");
  return thread || null;
}

function updateContext(
  database: DatabaseSync,
  id: string,
  args: z.infer<(typeof commands)["update-scan-context"]>,
  pluginRoot?: string,
) {
  const { workspaceId, userContext, maxTimeMinutes, claimToken: token } = args;
  if ((workspaceId === undefined) === (args.threadId === undefined))
    throw new Error("Choose exactly one scan context owner.");
  if (userContext === undefined && maxTimeMinutes === undefined)
    throw new Error("Provide a replacement user context or max-time-minutes.");
  const scan = scanOwner(database, id);
  const { row } = scan;
  if (row.status !== "running" || row.canceled)
    throw new Error("Only a running scan can update context.");
  if (workspaceId !== undefined) {
    if (token !== undefined)
      throw new Error("claim-token is only valid with thread-id.");
    if (requireUuid(workspaceId, "workspace-id") !== row.workspace_id)
      throw new Error("This scan does not belong to the selected workspace.");
  } else {
    const thread = threadId(args.threadId);
    const recovery =
      userContext === undefined &&
      row.handoff_status === "delivered" &&
      token?.startsWith("recovery_");
    if (!thread || (thread !== scan.deliveryThread && !recovery))
      throw new Error("This scan does not belong to the current Codex thread.");
    requireClaim(
      scan,
      token,
      "Scan context updates are owned by another continuation.",
    );
  }
  const now = new Date();
  if (maxTimeMinutes !== undefined) {
    if ((row.mode !== "standard" && row.mode !== "diff") || row.cli)
      throw new Error(
        "Only native Standard and diff scans accept an investigation allowance.",
      );
    if (!(maxTimeMinutes > 0))
      throw new Error(
        "max-time-minutes must be a finite positive number of minutes.",
      );
    const ms = maxTimeMinutes * 60000;
    const deadline = new Date(now.getTime() + ms);
    if (!(deadline.getUTCFullYear() <= 9999))
      throw new Error(
        "The requested investigation deadline is outside the supported date range.",
      );
    if (!row.timed) {
      // Python renders small floats and submillisecond deadlines differently.
      if (maxTimeMinutes < 0.0001 || !Number.isSafeInteger(ms)) return;
      const template = readFileSync(
        join(
          pluginRoot ?? join(__dirname, ".."),
          "references/investigation-time-budget.md",
        ),
        "utf8",
      );
      const policy = template
        .replaceAll(
          "{{budgetMinutes}}",
          Number.isInteger(maxTimeMinutes)
            ? maxTimeMinutes.toFixed(1)
            : String(maxTimeMinutes),
        )
        .replaceAll("{{startedAt}}", now.toISOString().replace("Z", "000Z"))
        .replaceAll(
          "{{deadlineAt}}",
          deadline.toISOString().replace("Z", "000Z"),
        );
      database
        .prepare("UPDATE scans SET investigation_policy=? WHERE id=?")
        .run(policy, id);
    }
  }
  if (userContext !== undefined) {
    const context = stripScanText(userContext) || null;
    const stamp = now.toISOString();
    database
      .prepare("UPDATE scans SET user_context=?,updated_at=? WHERE id=?")
      .run(context, stamp, id);
    if (workspaceId !== undefined)
      database
        .prepare("UPDATE workspaces SET user_context=?,updated_at=? WHERE id=?")
        .run(context, stamp, row.workspace_id!);
    else
      database
        .prepare("UPDATE workspaces SET updated_at=? WHERE id=?")
        .run(stamp, row.workspace_id!);
  }
  return scanContext(database, id, undefined, pluginRoot, false)?.();
}

async function transition(
  database: DatabaseSync,
  command: HandoffCommand,
  payload: unknown,
  pluginRoot?: string,
) {
  if (command === "prepare-scan-draft") {
    const { scanId, modelThreadId } = commands[command].parse(payload);
    if (
      modelThreadId &&
      scanId === process.env.CODEX_SECURITY_SCAN_ID &&
      process.env.CODEX_SECURITY_SCAN_DIR
    )
      database
        .prepare(
          `UPDATE scans SET continuation_thread_id=?,updated_at=?
        WHERE id=? AND scan_dir=? AND canceled_at IS NULL
          AND json_extract(recipe_json, '$._codexSecurityHostedScanId')=id
          AND status='running' AND handoff_status='delivered' AND handoff_claim_token IS NULL
          AND continuation_thread_id IS NULL AND deep_scan_owner_thread_id IS NULL
          AND NOT EXISTS (SELECT 1 FROM workspaces WHERE id=scans.workspace_id AND thread_id IS NOT NULL)`,
        )
        .run(
          modelThreadId,
          new Date().toISOString(),
          scanId,
          process.env.CODEX_SECURITY_SCAN_DIR,
        );
    const id = resolveScanId(database, scanId);
    authorizeContext(database, id, { modelThreadId });
    return scanContext(database, id, undefined, pluginRoot)?.();
  }
  if (command === "update-scan-context") {
    const args = commands[command].parse(payload);
    return updateContext(
      database,
      requireUuid(args.scanId, "scan-id"),
      args,
      pluginRoot,
    );
  }
  const args: z.infer<(typeof commands)["mark-handoff-delivered"]> & {
    takeOverStale?: boolean;
  } = commands[command].parse(payload);
  const id = requireUuid(args.scanId, "scan-id");
  const token = claimToken(args.claimToken);
  const now = new Date().toISOString().replace("Z", "000Z");
  const scan = scanOwner(database, id);
  const { row } = scan;
  const thread = threadId(args.threadId);
  const pending = row.handoff_status === "pending";
  if (command === "claim-handoff-delivery") {
    if (pending && scan.token !== token) {
      const takeover = args.takeOverStale;
      const stale = new Date(Date.now() - 120000)
        .toISOString()
        .replace("Z", "000Z");
      database
        .prepare(
          `UPDATE scans SET
        continuation_thread_id=CASE WHEN handoff_claim_token IS NULL THEN continuation_thread_id END,
        deep_scan_owner_thread_id=CASE WHEN handoff_claim_token IS NULL THEN deep_scan_owner_thread_id END,
        handoff_claim_token=?,handoff_claimed_at=?,updated_at=?
        WHERE id=? AND (handoff_claim_token IS NULL OR (? AND (handoff_claimed_at IS NULL OR handoff_claimed_at<=?)))`,
        )
        .run(token, now, now, id, takeover ? 1 : 0, stale);
    }
  } else if (command === "release-handoff-delivery") {
    if (pending && scan.token === token)
      database
        .prepare(
          `UPDATE scans SET handoff_claim_token=NULL,handoff_claimed_at=NULL,
        continuation_thread_id=NULL,deep_scan_owner_thread_id=NULL,updated_at=? WHERE id=?`,
        )
        .run(now, id);
  } else if (command === "attach-scan-continuation-thread") {
    if (!thread)
      throw new Error("Codex Security continuation thread ID is required.");
    if (scan.token !== token)
      throw new Error(
        "Codex Security continuation thread claim token does not match.",
      );
    if (scan.continuation !== null && scan.continuation !== thread)
      throw new Error(
        "Codex Security scan continuation is owned by another continuation.",
      );
    if (scan.continuation === null)
      database
        .prepare(
          `UPDATE scans SET continuation_thread_id=?,
        deep_scan_owner_thread_id=CASE WHEN mode='deep' THEN ? ELSE deep_scan_owner_thread_id END,
        updated_at=? WHERE id=?`,
        )
        .run(thread, thread, now, id);
  } else {
    if (
      thread &&
      scan.deliveryThread !== thread &&
      !token.startsWith("recovery_")
    )
      throw new Error(
        "A scan handoff can only be marked delivered from its owning Codex thread.",
      );
    if (
      scan.token !== token ||
      (!pending && row.handoff_status !== "delivered")
    )
      throw new Error(
        row.handoff_status === "delivered"
          ? "Codex Security handoff delivery is owned by another continuation."
          : "Codex Security handoff delivery could not be recorded.",
      );
    if (pending) {
      database
        .prepare(
          "UPDATE scans SET handoff_status='delivered',handoff_claimed_at=NULL,updated_at=? WHERE id=?",
        )
        .run(now, id);
      if (row.mode !== "deep")
        database
          .prepare(
            `UPDATE scan_progress SET phase_items_total=0,phase_items_completed=0,phase_progress_unit='checks',
          preflight_checks_total=0,preflight_checks_completed=0,updated_at=? WHERE scan_id=?`,
          )
          .run(now, id);
    }
    if (args.returnContext) {
      const occurrenceId = args.occurrenceId;
      // Python records delivery before checking an occurrence. Defer that
      // error path without persisting a partial transition here.
      if (
        occurrenceId !== undefined &&
        !database
          .prepare("SELECT 1 FROM finding_occurrences WHERE scan_id=? AND id=?")
          .get(id, occurrenceId)
      )
        return;
      const begin =
        thread &&
        occurrenceId === undefined &&
        row.mode === "standard" &&
        row.status === "running" &&
        !row.canceled &&
        row.phase === "preflight";
      if (begin) {
        database
          .prepare(
            "UPDATE scans SET phase='threat_model',updated_at=? WHERE id=?",
          )
          .run(now, id);
        database
          .prepare(
            "UPDATE scan_progress SET phase_items_total=0,phase_items_completed=0,phase_progress_unit=NULL,updated_at=? WHERE scan_id=?",
          )
          .run(now, id);
      }
      const context = await scanContext(
        database,
        id,
        occurrenceId,
        pluginRoot,
        false,
      )?.();
      return begin && context
        ? { ...context, beganStandardReview: true }
        : context;
    }
  }
  if (scan.active !== id) return;
  const saved = scanResult(database, id, undefined, undefined, pluginRoot);
  const files = await saved?.loadFiles();
  if (!saved || !files) return;
  const { reviewerFeedbackPath, coverage, ...artifacts } = files;
  return {
    ...workspaceState(database, String(row.workspace_id)),
    userContext: saved.result.userContext,
    results: { ...saved.result, ...artifacts },
  };
}

export async function handoffCommand(
  path: string,
  command: HandoffCommand,
  payload: unknown,
  pluginRoot?: string,
) {
  if (process.platform !== "linux") return { requiresPython: true };
  const database = await openWorkbenchDatabase(path, { deferred: true });
  try {
    database.exec("BEGIN IMMEDIATE");
    const result = await transition(database, command, payload, pluginRoot);
    if (!result) return { requiresPython: true };
    requireFiniteNumbers(result);
    database.exec("COMMIT");
    return result;
  } finally {
    // Closing an uncommitted transaction rolls it back before delegation.
    database.close();
  }
}
