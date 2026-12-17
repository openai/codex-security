import { basename } from "node:path";
import type { SQLOutputValue } from "node:sqlite";
import { publicRecipe } from "./scan-metadata";
import { isRecord } from "../record";
import { cleanWorktreeDigest } from "./scan-source";

type Row = Record<string, SQLOutputValue>;

export function storedDiffTarget(row: Row) {
  if (!row.diff_target_kind) return null;
  return {
    baseRevision: row.diff_base_revision,
    headRevision: row.diff_head_revision,
    kind: row.diff_target_kind,
    ...(row.diff_content_digest
      ? { contentDigest: row.diff_content_digest }
      : {}),
  };
}

function allowedKinds(scan: Row) {
  if (scan.mode === "diff") return ["git_diff"];
  if (scan.target_revision === "unversioned") return ["directory_snapshot"];
  if (scan.target_snapshot_digest === null)
    return ["git_worktree", "git_revision"];
  return scan.target_snapshot_digest === cleanWorktreeDigest
    ? ["git_revision"]
    : ["git_worktree"];
}

export function scanRecipe(scan: Row) {
  return scan.recipe_json === null
    ? undefined
    : publicRecipe(String(scan.recipe_json));
}

export function scanContract(scan: Row, recipe = scanRecipe(scan)) {
  const diff = scan.mode === "diff";
  const target = recipe?.target;
  if (
    recipe &&
    !diff &&
    (!isRecord(target) ||
      !("kind" in target) ||
      (target.kind === "paths" && !("paths" in target)))
  )
    throw new Error("The saved scan recipe is missing its target.");
  const digest = scan.target_snapshot_digest;
  return {
    diffTarget: storedDiffTarget(scan),
    scope: {
      requestedPath: scan.scope,
      requiredExcludePaths: recipe?.excludePaths ?? [],
      filePaths: recipe?.scopeFilePaths ?? [],
      ...(!diff
        ? {
            requiredIncludePaths:
              isRecord(target) && target.kind === "paths"
                ? target.paths
                : [scan.scope],
          }
        : {}),
    },
    target: {
      allowedKinds: allowedKinds(scan),
      displayName: basename(String(scan.target_path)),
      targetId: scan.target_id,
      ...(!diff &&
      digest &&
      (scan.target_revision === "unversioned" || digest !== cleanWorktreeDigest)
        ? { requiredSnapshotDigest: digest }
        : {}),
    },
  };
}
