import { findingPathMatcher } from "../finding-scope";
import { pathLabel } from "../threat-model-format";
import { formatDiagnostic, parseJson } from "../helpers/json";
import { basename } from "node:path";
import type { SQLOutputValue } from "node:sqlite";
import { publicRecipe } from "./scan-metadata";
import type { TargetKind } from "../models";
import { isRecord, isStringList as isPathList } from "../record";
import { cleanWorktreeDigest } from "./scan-source";

type Row = Record<string, SQLOutputValue>;

export function expectedCoverageMode(
  scan: Pick<Row, "mode" | "diff_target_kind" | "recipe_json" | "scope">,
  recipe?: ReturnType<typeof scanRecipe>,
) {
  if (scan.mode === "diff") {
    const kind = scan.diff_target_kind;
    if (kind === "range") return "branch_diff";
    if (kind === "commit" || kind === "working_tree") return kind;
    throw new Error(
      "This migrated diff scan does not have a validated change set.",
    );
  }
  const target = (recipe ?? scanRecipe(scan))?.target;
  if (scan.scope !== "." || (isRecord(target) && target.kind === "paths"))
    return "scoped_path";
  return scan.mode === "deep" ? "deep_repository" : "repository";
}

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

export { isPathList };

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

/** Describe changed submodules that the registered diff inventory leaves out. */
export function submoduleGap(
  saved: SQLOutputValue,
  excludePaths: readonly string[],
) {
  const scopes = saved ? parseJson(String(saved)) : undefined;
  if (!isRecord(scopes) || !isPathList(scopes.submodules)) return;
  const included = findingPathMatcher({ includePaths: ["."], excludePaths });
  const names = included
    ? scopes.submodules.filter(included)
    : scopes.submodules;
  if (names.length) {
    // A literal quote can mimic an escaped filename in the warning.
    const labels = names.map((name) =>
      /["\p{Cc}\p{Cs}\p{Bidi_Control}]/u.test(name)
        ? formatDiagnostic(name)
        : pathLabel(name),
    );
    return `Changes inside submodules were not reviewed: ${labels.join(", ")}.`;
  }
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
