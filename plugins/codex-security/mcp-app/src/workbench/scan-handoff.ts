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
import { optionalText } from "./setup-inspection";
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

// The stored policy uses UTC timestamps with microsecond precision. Keep
// whole minutes separate so a long allowance does not lose the remainder.
function investigationDeadline(start: Date, minutes: number) {
  const fraction = (minutes % 1) * 60_000_000;
  const lower = Math.floor(fraction);
  const micros =
    fraction - lower === 0.5 && lower % 2 === 0 ? lower : Math.round(fraction);
  const deadline = new Date(
    start.getTime() + Math.trunc(minutes) * 60000 + Math.floor(micros / 1000),
  );
  if (!(deadline.getUTCFullYear() <= 9999))
    throw new Error(
      "The requested investigation deadline is outside the supported date range.",
    );
  return deadline
    .toISOString()
    .replace("Z", String(micros % 1000).padStart(3, "0") + "Z");
}

function budgetMinutes(minutes: number) {
  if (minutes < 0.0001)
    return minutes.toExponential().replace(/e-(\d)$/u, "e-0$1");
  return Number.isInteger(minutes) ? minutes.toFixed(1) : String(minutes);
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
    const thread = optionalText(args.threadId, 512);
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
    const deadline = investigationDeadline(now, maxTimeMinutes);
    if (!row.timed) {
      const template = readFileSync(
        join(
          pluginRoot ?? join(__dirname, ".."),
          "references/investigation-time-budget.md",
        ),
        "utf8",
      );
      const policy = template
        .replaceAll("{{budgetMinutes}}", budgetMinutes(maxTimeMinutes))
        .replaceAll("{{startedAt}}", now.toISOString().replace("Z", "000Z"))
        .replaceAll("{{deadlineAt}}", deadline);
      database
        .prepare("UPDATE scans SET investigation_policy=? WHERE id=?")
        .run(policy, id);
    }
  }
  if (userContext !== undefined) {
    const context = optionalText(userContext);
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
  const thread = optionalText(args.threadId, 512);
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
      // Delivery is durable even if the requested occurrence was removed.
      // Recheck the claim before returning the selected context.
      return async () => {
        authorizeContext(database, id, {
          occurrenceId,
          modelThreadId: thread ?? "",
          contextClaimToken: token,
        });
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
      };
    }
  }
  const workspace = workspaceState(database, String(row.workspace_id));
  if (!scan.active) return workspace;
  const saved = scanResult(
    database,
    scan.active,
    undefined,
    undefined,
    pluginRoot,
  );
  if (!saved || saved.scan.workspace_id !== row.workspace_id)
    throw new Error("Codex Security scan not found.");
  const files = await saved.loadFiles();
  if (!files) return;
  const { reviewerFeedbackPath, coverage, ...artifacts } = files;
  return {
    ...workspace,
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
  const database = await openWorkbenchDatabase(path, { deferred: true });
  try {
    database.exec("BEGIN IMMEDIATE");
    const action = await transition(database, command, payload, pluginRoot);
    if (typeof action === "function") {
      database.exec("COMMIT");
      database.exec("BEGIN");
    }
    const result = typeof action === "function" ? await action() : action;
    if (!result) throw new Error("The saved scan context could not be loaded.");
    requireFiniteNumbers(result);
    database.exec("COMMIT");
    return result;
  } finally {
    database.close();
  }
}
