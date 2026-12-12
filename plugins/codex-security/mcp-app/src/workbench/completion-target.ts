import type { DatabaseSync } from "node:sqlite";
import {
  checkoutGit,
  directoryContentDigest,
  worktreeContentDigest,
} from "./checkout-digest";
import type { CompletionScan } from "./completion-binding";
import { databaseDecoder } from "./database";
import { repositoryScope } from "./repository-scope";
import { checkoutFailure } from "./scan-target";

const drift = {
  directory:
    "Directory contents changed while the scan was running; results were saved for the original snapshot.",
  missing:
    "The scanned Git repository became unavailable while the scan was running; results were saved for the original revision.",
  head: "Repository HEAD changed while the scan was running; results were saved for the original revision.",
  worktree:
    "Working-tree contents changed while the scan was running; results were saved for the original snapshot.",
};
const prefix = "Could not verify the scan target after scanning: ";
const unverifiable = (problem: string) =>
  prefix +
  problem +
  "; results were saved for the original revision or snapshot.";
export function targetWarnings(warnings: string[]) {
  return warnings.filter(
    (w) => Object.values(drift).includes(w) || w.startsWith(prefix),
  );
}

export async function targetWarning(db: DatabaseSync, scan: CompletionScan) {
  const working = scan.diff_target_kind === "working_tree";
  if (!working && !scan.target_snapshot_digest) return null;
  const path = String(scan.target_path);
  const problem = checkoutFailure(path, scan.target_inode, scan.target_device);
  if (problem === undefined)
    return unverifiable("Could not inspect the selected checkout.");
  if (problem) return unverifiable(problem);
  if (scan.target_revision === "unversioned") {
    let digest;
    try {
      digest = await directoryContentDigest(path, [String(scan.scan_dir)]);
    } catch (error) {
      return unverifiable(
        error instanceof Error ? error.message : String(error),
      );
    }
    if (
      !digest ||
      checkoutFailure(path, scan.target_inode, scan.target_device) !== null
    )
      return unverifiable("The selected checkout changed during verification.");
    return digest === scan.target_snapshot_digest ? null : drift.directory;
  }
  const scope = repositoryScope(db, path, databaseDecoder(db));
  if (!scope?.checkout || scope.generation !== scan.repository_generation)
    return drift.missing;
  const { git, root } = scope.checkout;
  const head = checkoutGit(git, root, ["rev-parse", "--verify", "HEAD"]);
  if (head.status !== 0) return drift.missing;
  if (
    head.stdout.toString().trim() !==
    (working ? scan.diff_head_revision : scan.target_revision)
  )
    return drift.head;
  const expected = String(
    working ? scan.diff_content_digest : scan.target_snapshot_digest,
  );
  let actual;
  try {
    actual = await worktreeContentDigest(
      git,
      root,
      scope.checkout.relative,
      expected,
    );
  } catch (error) {
    return unverifiable(error instanceof Error ? error.message : String(error));
  }
  if (
    !actual ||
    checkoutFailure(path, scan.target_inode, scan.target_device) !== null
  )
    return unverifiable("The selected checkout changed during verification.");
  return actual === expected ? null : drift.worktree;
}
