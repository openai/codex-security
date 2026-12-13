import type { DatabaseSync } from "node:sqlite";
import { prepareCheckoutSnapshot } from "./remediation-checkout";
import { cleanWorktreeDigest } from "./scan-source";

// Prepare under the same read snapshot as the public scan context, then hash
// outside the transaction. Undefined means Python still needs to verify it.
export function prepareTargetCheck(database: DatabaseSync, scanId: string) {
  const row = database
    .prepare(
      "SELECT diff_target_kind,target_snapshot_digest,diff_content_digest FROM scans WHERE id=?",
    )
    .get(scanId);
  if (!row) throw new Error("Codex Security scan not found.");
  const committed =
    row.diff_target_kind === "commit" || row.diff_target_kind === "range";
  const expected = committed
    ? cleanWorktreeDigest
    : row.diff_target_kind === "working_tree"
      ? row.diff_content_digest
      : row.target_snapshot_digest;
  // Legacy records may bind only a revision and require a separate submodule check.
  if (typeof expected !== "string") return;
  const capture = prepareCheckoutSnapshot(
    database,
    scanId,
    undefined,
    expected,
    {
      headChanged:
        "Repository HEAD changed. Run a new scan before validating its findings.",
      fullCheckout: committed,
    },
  );
  if (!capture) return;
  return async () => {
    const snapshot = await capture();
    if (!snapshot) return;
    if (snapshot.digest !== expected)
      throw new Error(
        "Scan target contents changed since the scan. Run a new scan before validating its findings.",
      );
    return true as const;
  };
}
