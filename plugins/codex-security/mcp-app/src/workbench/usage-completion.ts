import type { DatabaseSync } from "node:sqlite";
import { isRecord } from "../record";
import { withScanCompletionLock } from "./completion-lock";
import { databaseDecoder, workbenchDatabasePath } from "./database";
import { getScan } from "./scan-context";
import { requireUuid } from "./scan-owner";
import { saveScanSessions, type SessionLinks } from "./scan-thread";
import { collectScanUsage } from "./scan-usage";
import { encodeScanCost, mergeScanUsageFields } from "./usage-merge";
import { parseUsageJson, UsageError } from "./usage-values";

export async function finalizeScanUsage(
  db: DatabaseSync,
  state: string,
  payload: unknown,
) {
  if (
    !isRecord(payload) ||
    typeof payload.scanId !== "string" ||
    typeof payload.threadId !== "string" ||
    typeof payload.turnId !== "string"
  )
    throw new Error(
      "finalize-scan-usage requires a scanId, threadId and turnId.",
    );
  const scanId = requireUuid(payload.scanId, "scan-id");
  const { threadId, turnId, turnStatus = "completed" } = payload;
  if (
    turnStatus !== "completed" &&
    turnStatus !== "failed" &&
    turnStatus !== "interrupted"
  )
    throw new Error("Invalid completion turn status.");
  return withScanCompletionLock(state, scanId, async () => {
    const row = db
      .prepare(
        "SELECT status, json_quote(completed_at) AS ended, CAST(cost_json AS BLOB) AS cost FROM scans WHERE id=?",
      )
      .get(scanId);
    if (!row) throw new Error("Codex Security scan not found.");
    let stored: unknown;
    if (row.cost !== null) {
      const text = databaseDecoder(db).decode(row.cost as Uint8Array);
      if (text.startsWith("\ufeff")) throw new UsageError();
      try {
        stored = parseUsageJson(text, true);
      } catch {
        throw new UsageError();
      }
    }
    if (
      row.status !== "complete" ||
      !isRecord(stored) ||
      !isRecord(stored.usage) ||
      !isRecord(stored.usage.completion)
    )
      throw new Error("The scan has no pending completion usage.");
    const completion = stored.usage.completion;
    if (completion.threadId !== threadId || completion.turnId !== turnId)
      throw new Error("The scan usage belongs to a different completion turn.");
    if (typeof completion.finalized !== "boolean") throw new UsageError();
    const readContext = () => getScan(workbenchDatabasePath(state), { scanId });
    if (completion.finalized) return readContext();

    const sessionLinks: SessionLinks = new Map();
    const measured = await collectScanUsage(
      db,
      state,
      { scanId, threadId, sessionLinks },
      process.env,
      BigInt(Date.now()) * 1000n,
      JSON.parse(String(row.ended)),
      turnId,
    );
    saveScanSessions(db, scanId, sessionLinks);
    const context = await readContext();
    let usage: Record<string, unknown>;
    if (measured.coverage === "unavailable") {
      if (!measured.accountRateLimits?.length) return context;
      usage = {
        ...stored.usage,
        accountRateLimits: measured.accountRateLimits,
      };
    } else {
      const finalized = !measured.warnings?.includes(
        "completion_turn_unavailable",
      );
      usage = { ...measured, completion: { ...completion, finalized } };
      if (turnStatus !== "completed") {
        usage.coverage = "partial";
        usage.warnings = [
          ...(measured.warnings ?? []),
          `scan_turn_${turnStatus}`,
        ];
      }
    }
    const fields = mergeScanUsageFields(stored, { usage });
    fields.usage.completion = usage.completion;
    const cost = encodeScanCost(fields);
    const write = db
      .prepare(
        `UPDATE scans SET cost_json = ?
      WHERE id = ? AND status = 'complete' AND CAST(cost_json AS BLOB) = ?`,
      )
      .run(cost, scanId, row.cost);
    if (!write.changes)
      throw new Error("Scan usage changed while finalizing this turn.");
    Object.assign(context.scan, { usage: fields.usage });
    Object.assign(context.workspace.results, { usage: fields.usage });
    return context;
  });
}
