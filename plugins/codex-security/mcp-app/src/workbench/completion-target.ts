import { relative } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import {
  checkoutGit,
  directoryContentDigest,
  UnreadableLocalFile,
  worktreeContentDigest,
} from "./checkout-digest";
import type { CompletionScan } from "./completion-binding";
import { databaseEncoding } from "./database";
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
  const problem = checkoutFailure(path, scan.target_inode);
  if (problem === undefined) return;
  if (problem) return unverifiable(problem);
  if (scan.target_revision === "unversioned") {
    let digest;
    try {
      digest = await directoryContentDigest(path, [String(scan.scan_dir)]);
    } catch (error) {
      if (error instanceof UnreadableLocalFile)
        return unverifiable(error.message);
      // Directory traversal errors need the platform-specific reference walk.
      if (typeof (error as NodeJS.ErrnoException)?.errno === "number") return;
      throw error;
    }
    if (!digest || checkoutFailure(path, scan.target_inode) !== null) return;
    return digest === scan.target_snapshot_digest ? null : drift.directory;
  }
  const scope = repositoryScope(
    db,
    path,
    new TextDecoder(databaseEncoding(db), { fatal: true, ignoreBOM: true }),
  );
  if (!scope?.checkout || scope.generation !== scan.repository_generation)
    return;
  const { git, root } = scope.checkout;
  const head = checkoutGit(git, root, ["rev-parse", "--verify", "HEAD"]);
  if (head.status !== 0) return;
  if (
    head.stdout.toString().trim() !==
    (working ? scan.diff_head_revision : scan.target_revision)
  )
    return drift.head;
  const expected = String(
    working ? scan.diff_content_digest : scan.target_snapshot_digest,
  );
  const actual = await worktreeContentDigest(
    git,
    root,
    relative(root, path) || ".",
    expected,
  );
  if (!actual || checkoutFailure(path, scan.target_inode) !== null) return;
  return actual === expected ? null : drift.worktree;
}
