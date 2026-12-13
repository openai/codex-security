import type { DatabaseSync } from "node:sqlite";
import { isRecord } from "../record";
import { withScanCompletionLock } from "./completion-lock";
import { databaseEncoding, workbenchDatabasePath } from "./database";
import { getScan } from "./scan-context";
import { scanUuid } from "./scan-thread";
import { collectScanUsage } from "./scan-usage";
import { encodeScanCost, mergeScanUsageFields } from "./usage-merge";
import { parseUsageJson, UsageRequiresPython } from "./usage-values";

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
  const scanId = scanUuid(payload.scanId);
  if (!scanId) throw new Error("scan-id must be a UUID.");
  const { threadId, turnId, turnStatus = "completed" } = payload;
  if (
    turnStatus !== "completed" &&
    turnStatus !== "failed" &&
    turnStatus !== "interrupted"
  )
    throw new Error("Invalid completion turn status.");
  if (process.platform !== "linux") return { requiresPython: true };
  return withScanCompletionLock(state, scanId, async () => {
    const row = db
      .prepare(
        "SELECT status, CAST(cost_json AS BLOB) AS cost FROM scans WHERE id=?",
      )
      .get(scanId);
    if (!row) throw new Error("Codex Security scan not found.");
    let stored: unknown;
    if (row.cost !== null) {
      if (databaseEncoding(db) !== "UTF-8") throw new UsageRequiresPython();
      const bytes = Buffer.from(row.cost as Uint8Array);
      if (bytes.subarray(0, 3).equals(Buffer.from("\ufeff")))
        throw new UsageRequiresPython();
      try {
        stored = parseUsageJson(bytes, true);
      } catch {
        throw new UsageRequiresPython();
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
    if (typeof completion.finalized !== "boolean")
      throw new UsageRequiresPython();
    const context = await getScan(workbenchDatabasePath(state), { scanId });
    // Resolve the response before any mutation. Deferred histories can still
    // run the complete operation in Python, with no earlier writes to replay.
    if ("requiresPython" in context || completion.finalized) return context;

    const measured = await collectScanUsage(
      db,
      state,
      { scanId, threadId },
      process.env,
      BigInt(Date.now()) * 1000n,
      turnId,
    );
    let usage: Record<string, unknown>;
    if (measured.coverage === "unavailable") {
      if (!measured.accountRateLimits?.length) return context;
      usage = {
        ...stored.usage,
        accountRateLimits: measured.accountRateLimits,
      };
    } else {
      usage = { ...measured, completion: { ...completion, finalized: true } };
      if (turnStatus !== "completed") {
        usage.coverage = "partial";
        usage.warnings = [
          ...(measured.warnings ?? []),
          `scan_turn_${turnStatus}`,
        ];
      }
    }
    const fields = mergeScanUsageFields(
      { ...stored, costObservedAt: stored.costObservedAt ?? null },
      { usage },
    );
    fields.usage.completion = usage.completion;
    const cost = encodeScanCost(fields);
    const write = db
      .prepare(
        `UPDATE scans SET cost_json = ?
      WHERE id = ? AND status = 'complete' AND CAST(cost_json AS BLOB) = ?`,
      )
      .run(cost, scanId, row.cost);
    if (!write.changes) throw new UsageRequiresPython();
    Object.assign(context.scan, { usage: fields.usage });
    Object.assign(context.workspace.results, { usage: fields.usage });
    return context;
  }).catch((error: unknown) => {
    if (error instanceof UsageRequiresPython) return { requiresPython: true };
    throw error;
  });
}
