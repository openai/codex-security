import type { DatabaseSync } from "node:sqlite";
import * as z from "zod/v4";
import { withScanCompletionLock } from "./completion-lock";
import { completionScan } from "./completion-binding";
import {
  requireGeneration,
  requireEmptyDrafts,
  DeepStateUnavailable,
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

// The completion lock protects this scan's artifacts throughout inspection,
// publication and replay. A missing draft is distinct from an unverifiable seal.
export async function prepareStoppedResults(
  db: DatabaseSync,
  scanId: string,
  canceled: boolean,
  recover = false,
) {
  const scan = completionScan(db, scanId);
  try {
    requireEmptyDrafts(
      db,
      scanId,
      String(scan.scan_dir),
      savedWorkers(db, scanId),
    );
    return;
  } catch (error) {
    if (!(error instanceof DeepStateUnavailable)) throw error;
  }
  const publish = await prepareRetention(db, scanId, {
    outcome: canceled ? "canceled" : "failed",
    completedAt: String(scan.completed_at),
    recover,
  });
  if (!publish)
    throw new Error("Saved scan results could not be published or verified.");
  return publish;
}

export async function recoverResults(
  db: DatabaseSync,
  state: string,
  command: "recover-scan-results" | "preserve-scan-results",
  payload: unknown,
) {
  const recovering = command === "recover-scan-results";
  const request = (recovering ? recover : preserve).parse(payload);
  const scanId = requireUuid(request.scanId, "scan-id");
  return withScanCompletionLock(state, scanId, async () => {
    const before = authorize(db, scanId, request, recovering);
    const publish = await prepareStoppedResults(
      db,
      scanId,
      Boolean(before.row.canceled),
      recovering,
    );
    const owner = authorize(db, scanId, request, recovering);
    if (publish) await publish();
    else if (recovering)
      throw new Error(
        "No saved stopped-scan results were available to recover.",
      );
    else if (owner.row.canceled)
      throw new Error("Saved scan results could not be published or verified.");
    const context = await stoppedContext(db, scanId);
    if (!context) throw new Error("Could not read the stopped scan.");
    return context;
  });
}
