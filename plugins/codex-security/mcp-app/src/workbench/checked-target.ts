import type { DatabaseSync } from "node:sqlite";
import { checkoutGit, checkSubmodules } from "./checkout-digest";
import { scanCheckoutScope } from "./repository-scope";
import { checkoutFailure } from "./scan-target";
import { prepareCheckoutSnapshot, readScan } from "./remediation-checkout";
import { cleanWorktreeDigest } from "./scan-source";

// Prepare under the same read snapshot as the public scan context, then hash
// outside the transaction, keeping the original checkout and HEAD binding.
export function prepareTargetCheck(database: DatabaseSync, scanId: string) {
  const row = database
    .prepare(
      "SELECT mode,diff_target_kind,target_snapshot_digest,diff_content_digest FROM scans WHERE id=?",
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
  const headChanged =
    "Repository HEAD changed. Run a new scan before validating its findings.";
  if (typeof expected !== "string") {
    const scan = readScan(database, scanId);
    if (
      committed ||
      row.diff_target_kind === "working_tree" ||
      row.mode === "diff" ||
      scan.revision === "unversioned"
    )
      return;
    const git = scanCheckoutScope(
      database,
      scan.path,
      scan.targetId,
      scan.generation,
      scan.decoder,
    )?.checkout?.git;
    if (!git) return;
    return async () => {
      const failure = checkoutFailure(
        scan.path,
        scan.inode,
        scan.device,
        scan.volume,
      );
      if (failure) throw new Error(failure);
      if (failure !== null) throw new Error(headChanged);
      const head = checkoutGit(git, scan.path, [
        "rev-parse",
        "--verify",
        "HEAD",
      ]);
      if (
        head.status !== 0 ||
        head.stdout.toString().trimEnd() !== scan.revision
      )
        throw new Error(headChanged);
      checkSubmodules(git, scan.path, ".");
      return true as const;
    };
  }
  const capture = prepareCheckoutSnapshot(
    database,
    scanId,
    undefined,
    expected,
    {
      headChanged,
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
