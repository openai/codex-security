import { parseJson } from "../helpers/json";
import { basename } from "node:path";
import { isDeepStrictEqual } from "node:util";
import type { SQLOutputValue } from "node:sqlite";
import { publicRecipe } from "./scan-metadata";
import type { TargetKind } from "../models";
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

function allowedKinds(scan: Row): TargetKind[] {
  if (scan.mode === "diff") return ["git_diff"];
  if (scan.target_revision === "unversioned") return ["directory_snapshot"];
  if (scan.target_snapshot_digest === null)
    return ["git_worktree", "git_revision"];
  return scan.target_snapshot_digest === cleanWorktreeDigest
    ? ["git_revision"]
    : ["git_worktree"];
}

export function isPathList(value: unknown): value is string[] {
  return (
    Array.isArray(value) && value.every((path) => typeof path === "string")
  );
}

// Registration treats empty segments and "." as aliases, but preserves "..".
export function registeredPathParts(path: string) {
  return path.split("/").filter((part) => part && part !== ".");
}

// Legacy scans lack an inventory. Explicit null means registration could not freeze one.
export function registeredDiffPaths(saved: SQLOutputValue) {
  if (!saved) return;
  const scopes = parseJson(String(saved));
  if (!isRecord(scopes) || !("diffPaths" in scopes)) return;
  const paths = scopes.diffPaths;
  return isPathList(paths) ? new Set(paths) : null;
}

export function registeredPathSelection(
  scope: ReturnType<typeof registeredScope>,
) {
  const paths = scope.requiredIncludePaths ?? [String(scope.requestedPath)];
  const normalize = (path: string) => registeredPathParts(path).join("/");
  const exact = new Set(scope.filePaths.map(normalize));
  return {
    includePaths: paths,
    filePaths: paths.filter((path) => exact.has(normalize(path))),
  };
}

export function scanRecipe(scan: Row) {
  return scan.recipe_json === null
    ? undefined
    : publicRecipe(String(scan.recipe_json));
}

function registeredPaths(value: unknown) {
  if (!isPathList(value)) throw new Error("Invalid registered scan paths.");
  return value;
}

export function registeredScope(scan: Row, recipe = scanRecipe(scan)) {
  const target = recipe?.target;
  return {
    requestedPath: scan.scope,
    requiredExcludePaths: registeredPaths(recipe?.excludePaths ?? []),
    filePaths: registeredPaths(recipe?.scopeFilePaths ?? []),
    ...(scan.mode !== "diff"
      ? {
          requiredIncludePaths: registeredPaths(
            isRecord(target) && target.kind === "paths"
              ? target.paths
              : [scan.scope],
          ),
        }
      : {}),
  };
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
    scope: registeredScope(scan, recipe),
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

export function manifestBound(scan: Row, saved: Record<string, unknown>) {
  const { target, scope } = saved;
  if (saved.id !== scan.id || !isRecord(target) || !isRecord(scope))
    return false;
  const expected = scanContract(scan);
  if (
    target.targetId !== expected.target.targetId ||
    target.displayName !== expected.target.displayName ||
    !expected.target.allowedKinds.some((kind) => kind === target.kind)
  )
    return false;
  if (scan.mode === "diff") {
    if (
      !scan.diff_target_kind ||
      target.baseRevision !== scan.diff_base_revision ||
      target.headRevision !== scan.diff_head_revision ||
      (scan.diff_target_kind === "working_tree" &&
        target.snapshotDigest !== scan.diff_content_digest)
    )
      return false;
  } else {
    if (
      scan.target_revision !== "unversioned" &&
      target.revision !== scan.target_revision
    )
      return false;
    if (
      scan.target_snapshot_digest !== null &&
      target.kind !== "git_revision" &&
      target.snapshotDigest !== scan.target_snapshot_digest
    )
      return false;
    if (
      !isDeepStrictEqual(
        scope.includePaths,
        expected.scope.requiredIncludePaths,
      )
    )
      return false;
  }
  if (
    !isDeepStrictEqual(
      scope.excludePaths,
      expected.scope.requiredExcludePaths,
    ) ||
    !isPathList(scope.includePaths)
  )
    return false;
  const prefix = registeredPathParts(String(scan.scope));
  return (
    !String(scan.scope).startsWith("/") &&
    scope.includePaths.every((path) => {
      const names = registeredPathParts(path);
      return (
        !path.startsWith("/") &&
        !names.includes("..") &&
        prefix.every((part, i) => part === names[i])
      );
    })
  );
}
