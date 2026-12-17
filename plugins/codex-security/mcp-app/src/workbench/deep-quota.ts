import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { checkoutSnapshot } from "./registration-target";
import { directoryContentDigest } from "./checkout-digest";
import { checkoutFailure } from "./scan-target";
import { inspectTarget } from "./setup-inspection";
import { requireClaim, requireModelOwner, scanOwner } from "./scan-owner";
import { deepClaimError, requireOrchestrator } from "./deep-coordinator";
import { requireScanDirectory } from "./scan-archive";
import { optionalText } from "./scan-text";
import { canPause } from "./quota-state";

// The completion lock serializes explicit resumes with stops and takeovers.
// Hash outside the SQLite write transaction, then recheck the saved selection
// inside it. A stale receipt is just an observation of the current generation.
export async function verifyPausedCheckout(
  db: DatabaseSync,
  request: {
    scanId: string;
    coordinatorGeneration?: number;
    threadId: string;
    modelThreadId?: string;
    claimToken?: string;
  },
) {
  const { scanId, coordinatorGeneration } = request;
  const query =
    db.prepare(`SELECT target_path, target_revision, target_snapshot_digest,
      target_inode, target_device, source_scopes_json, scan_dir
    FROM scans JOIN deep_scan_runs r ON r.scan_id=scans.id
    WHERE scans.id=? AND ${canPause} AND r.status='interrupted' AND r.coordinator_generation=?`);
  query.setReadBigInts(true);
  const read = () => query.get(scanId, coordinatorGeneration!);
  const scan = read();
  if (!scan) return;
  const owner = scanOwner(db, scanId);
  requireModelOwner(owner, request.modelThreadId);
  requireOrchestrator(optionalText(request.threadId, 512) ?? "", owner.owner);
  requireClaim(owner, request.claimToken, deepClaimError);
  const path = String(scan.target_path);
  const verifyDirectory = () => {
    if (
      checkoutFailure(path, scan.target_inode, scan.target_device, true) !==
      null
    )
      throw new Error(
        "Cannot resume: the original checkout is missing or was replaced.",
      );
  };
  verifyDirectory();
  const inspected = inspectTarget(path, db);
  const checkout = checkoutSnapshot(inspected);
  if (
    !checkout ||
    checkout.revision !== scan.target_revision ||
    !scan.target_snapshot_digest ||
    (await checkout.digest(String(scan.target_snapshot_digest))) !==
      scan.target_snapshot_digest ||
    !checkout.current()
  )
    throw new Error(
      "Cannot resume: the original checkout revision or contents changed.",
    );
  // Compare raw bytes last. Clean filters can hide edits or modify other files.
  if (checkout.root) {
    const inventory = JSON.parse(
      String(scan.source_scopes_json),
    )?.deepScanGitInventory;
    if (!inventory)
      throw new Error(
        "Cannot verify the Git snapshot. Cancel the paused scan before starting a new one.",
      );
    if (
      (await directoryContentDigest(
        path,
        [],
        "checkout",
        inspected.tools.git,
      )) !== inventory
    )
      throw new Error(
        "Checkout contents changed. Restore them or cancel the scan.",
      );
  }
  return () => {
    verifyDirectory();
    requireScanDirectory(String(scan.scan_dir));
    if (!isDeepStrictEqual(read(), scan))
      throw new Error("The paused scan changed. Rejoin before resuming.");
  };
}
