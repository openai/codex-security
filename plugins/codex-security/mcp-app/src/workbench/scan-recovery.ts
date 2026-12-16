import { accessSync, constants } from "node:fs";
import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { withScanCompletionLock } from "./completion-lock";
import { completionScan } from "./completion-binding";
import {
  requireGeneration,
  requireEmptyDrafts,
  DeepRequiresPython,
} from "./deep-coordinator";
import { requireUuid, requireClaim, scanOwner } from "./scan-owner";
import { prepareRetention, stoppedContext } from "./scan-retention";
import { savedWorkers } from "./worker-observation";

const recover = z.strictObject({ scanId: z.string() });
const preserve = recover.extend({
  threadId: z.string().optional(),
  claimToken: z.string().optional(),
  coordinatorGeneration: z.int().positive().optional(),
});
const defer = { requiresPython: true };

function authorize(
  db: DatabaseSync,
  scanId: string,
  request: z.infer<typeof preserve>,
  recovering: boolean,
) {
  const scan = scanOwner(db, scanId);
  if (scan.row.status !== "failed")
    throw new Error(
      `Only a stopped scan can ${recovering ? "recover" : "preserve"} terminal results.`,
    );
  if (recovering) {
    if (scan.row.canceled)
      throw new Error("Canceled scans cannot recover terminal results.");
    return scan;
  }
  // Preservation uses deep ownership when no continuation was attached.
  if (
    request.threadId !== undefined &&
    request.threadId !== (scan.owner || scan.deliveryThread)
  )
    throw new Error(
      "Saved results can only be published from the owning Codex thread.",
    );
  if (request.coordinatorGeneration === undefined) {
    requireClaim(
      scan,
      request.claimToken,
      "Saved results are owned by another continuation.",
    );
  } else {
    if (request.threadId === undefined)
      throw new Error(
        "A coordinator result refresh requires its owning thread.",
      );
    const run = db
      .prepare(
        "SELECT coordinator_generation FROM deep_scan_runs WHERE scan_id=?",
      )
      .get(scanId);
    if (!run)
      throw new Error(
        "Codex Security Deep Scan orchestration state not found.",
      );
    requireGeneration(
      Number(run.coordinator_generation),
      request.coordinatorGeneration,
    );
  }
  // Only the initial stop can select live drafts. If cancellation froze
  // nothing, a worker's first checkpoint may have arrived after the stop.
  if (
    scan.row.canceled &&
    db
      .prepare(
        `SELECT 1 FROM scans WHERE id=? AND retained_source_digests_json IS NULL
          AND seal_manifest_digest IS NULL`,
      )
      .get(scanId)
  )
    throw new Error("Saved scan results could not be published or verified.");
  return scan;
}

export async function recoverResults(
  db: DatabaseSync,
  state: string,
  command: "recover-scan-results" | "preserve-scan-results",
  payload: unknown,
) {
  if (process.platform !== "linux") return defer;
  try {
    accessSync("/usr/bin/flock", constants.X_OK);
  } catch {
    return defer;
  }
  const recovering = command === "recover-scan-results";
  const parsed = (recovering ? recover : preserve).safeParse(payload);
  if (!parsed.success) return defer;
  const scanId = requireUuid(parsed.data.scanId, "scan-id");
  return withScanCompletionLock(state, scanId, async () => {
    const version = () => db.prepare("PRAGMA data_version").get()!.data_version;
    const before = version();
    const owner = authorize(db, scanId, parsed.data, recovering);
    const scan = completionScan(db, scanId);
    try {
      requireEmptyDrafts(
        db,
        scanId,
        String(scan.scan_dir),
        savedWorkers(db, scanId),
      );
      if (recovering)
        throw new Error(
          "No saved stopped-scan results were available to recover.",
        );
      if (owner.row.canceled)
        throw new Error(
          "Saved scan results could not be published or verified.",
        );
      return (await stoppedContext(db, scanId)) ?? defer;
    } catch (error) {
      if (!(error instanceof DeepRequiresPython)) throw error;
    }
    const publish = await prepareRetention(db, scanId, {
      outcome: owner.row.canceled ? "canceled" : "failed",
      completedAt: String(scan.completed_at),
      recover: recovering,
    }).catch(() => undefined);
    if (!publish || version() !== before) return defer;
    authorize(db, scanId, parsed.data, recovering);
    await publish();
    const context = await stoppedContext(db, scanId);
    if (!context) throw new Error("Could not read the stopped scan.");
    return context;
  });
}
