import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { checkoutSnapshot } from "./registration-target";
import { checkoutFailure, savedVolume } from "./scan-target";
import { inspectTarget } from "./setup-inspection";

// Hold the completion lock, but release the SQLite writer while hashing.
// Both explicit resume and takeover must use the original checkout.
export async function verifyRecoveryCheckout(
  db: DatabaseSync,
  scanId: string,
  verifyRegistration?: () => void,
) {
  const query = db.prepare(`SELECT target_path, target_revision AS revision,
      target_snapshot_digest AS snapshot,target_inode AS inode,target_device AS device,
      target_volume_uuid AS uuid,scan_dir,repository_generation,
      json_extract(source_scopes_json,'$.deepScanGitInventory') AS inventory
    FROM scans WHERE id=?`);
  query.setReadBigInts(true);
  const scan = query.get(scanId)!;
  const path = String(scan.target_path);
  const { revision, snapshot, inode, device, uuid, inventory } = scan;
  const volume = savedVolume(db, path, uuid, revision);
  function verifyDirectory() {
    verifyRegistration?.();
    if (checkoutFailure(path, inode, device, volume, true) !== null)
      throw new Error(
        "Cannot resume: the original checkout is missing or was replaced.",
      );
  }
  verifyDirectory();
  const checkout = checkoutSnapshot(inspectTarget(path, db));
  // Clean filters can hide edits or modify other files. Check raw bytes last.
  if (
    !checkout ||
    checkout.revision !== revision ||
    !snapshot ||
    (await checkout.digest(String(snapshot))) !== snapshot ||
    (checkout.root &&
      (!inventory || (await checkout.inventory()) !== inventory)) ||
    !checkout.current()
  )
    throw new Error(
      "Cannot resume: the original checkout revision or contents changed. Restore the checkout or cancel the scan.",
    );
  return () => {
    verifyDirectory();
    if (!isDeepStrictEqual(query.get(scanId), scan))
      throw new Error("The saved scan changed. Rejoin before resuming.");
  };
}
