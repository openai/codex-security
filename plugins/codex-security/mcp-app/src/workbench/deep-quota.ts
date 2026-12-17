import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { checkoutSnapshot } from "./registration-target";
import { directoryContentDigest } from "./checkout-digest";
import { checkoutFailure, savedVolume } from "./scan-target";
import { inspectTarget } from "./setup-inspection";
import { requireScanDirectory } from "./scan-archive";

// Hold the completion lock, but release the SQLite writer while hashing.
// Both explicit resume and takeover must use the original checkout.
export async function verifyRecoveryCheckout(db: DatabaseSync, scanId: string) {
  const query =
    db.prepare(`SELECT target_path, target_revision, target_snapshot_digest,
      target_inode, target_device, target_volume_uuid, scan_dir,
      json_extract(source_scopes_json,'$.deepScanGitInventory') AS inventory
    FROM scans WHERE id=?`);
  query.setReadBigInts(true);
  const scan = query.get(scanId)!;
  const path = String(scan.target_path);
  const volume = savedVolume(
    db,
    path,
    scan.target_volume_uuid,
    scan.target_revision,
  );
  const verifyDirectory = () => {
    if (
      checkoutFailure(
        path,
        scan.target_inode,
        scan.target_device,
        volume,
        true,
      ) !== null
    )
      throw new Error(
        "Cannot resume: the original checkout is missing or was replaced.",
      );
  };
  verifyDirectory();
  const inspected = inspectTarget(path, db);
  const checkout = checkoutSnapshot(inspected);
  // Compare raw bytes after Git's diff. Clean filters can hide edits or modify other files.
  if (
    !checkout ||
    checkout.revision !== scan.target_revision ||
    !scan.target_snapshot_digest ||
    (await checkout.digest(String(scan.target_snapshot_digest))) !==
      scan.target_snapshot_digest ||
    (checkout.root &&
      (!scan.inventory ||
        (await directoryContentDigest(
          path,
          [],
          "checkout",
          inspected.tools.git,
        )) !== scan.inventory)) ||
    !checkout.current()
  )
    throw new Error(
      "Cannot resume: the original checkout revision or contents changed. Restore the checkout or cancel the scan.",
    );
  return () => {
    verifyDirectory();
    requireScanDirectory(String(scan.scan_dir));
    if (!isDeepStrictEqual(query.get(scanId), scan))
      throw new Error("The saved scan changed. Rejoin before resuming.");
  };
}
