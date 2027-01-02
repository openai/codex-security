import { visitScopedPaths } from "../helpers/generate-inventory";
import { findingPathMatcher } from "../finding-scope";
import { lstatSync } from "node:fs";
import { dirname, extname, isAbsolute, join, relative, sep } from "node:path";
import { compareCodePoints } from "../helpers/json";
import { fsPath, resolvedPathText } from "../helpers/helper-files";
import {
  decodeGitPath,
  diffArgs,
  diffEntries,
  worktreeDiff,
} from "../helpers/inventory-git";
import { isSourceMetadata } from "../helpers/inventory-paths";
import {
  checkoutGit,
  gitSelection,
  directoryContentDigest,
  worktreeContentDigest,
  untrackedNames,
} from "./checkout-digest";
import { cleanWorktreeDigest } from "./scan-source";
import { captureSourceScopes, type SourceScopes } from "./source-scopes";
import {
  inspectTarget,
  commitResolver,
  requireDiffHead,
} from "./setup-inspection";

export const targetChanged =
  "The selected scan target changed while the scan was starting. Try again.";

type Inspection = ReturnType<typeof inspectTarget>;
type Diff = {
  kind: "range" | "commit" | "working_tree";
  baseRevision: string;
  headRevision: string;
  contentDigest?: string;
};
const objectId = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function selectedDiff(
  inspected: Inspection,
  target: Record<string, unknown>,
): Diff | undefined {
  if (target.kind !== "working_tree" && target.kind !== "refs") return;
  const current = requireDiffHead(inspected.target.targetMetadata);
  const commit = commitResolver(inspected.git);
  const baseRevision = commit(target.base as string, "Base revision");
  const headRevision = commit(target.head as string, "Head revision");
  const kind = target.kind === "refs" ? "range" : "working_tree";
  if (kind === "working_tree" && headRevision !== current)
    throw new Error("Working-tree HEAD changed before the scan started.");
  return { kind, baseRevision, headRevision };
}

function changes(git: string, root: string, args: string[]) {
  const result = checkoutGit(git, root, diffArgs(args));
  if (result.status !== 0) return;
  const fields = (
    process.platform === "win32"
      ? utf8.decode(result.stdout)
      : decodeGitPath(result.stdout)
  ).split("\0");
  if (fields.at(-1) === "") fields.pop();
  for (const name of fields)
    if (!name || name.startsWith("/") || name.split("/").includes("..")) return;
  return diffEntries(fields);
}

export function diffPaths(git: string, root: string, diff: Diff) {
  const { baseRevision, headRevision } = diff;
  if (diff.kind !== "working_tree")
    return changes(git, root, [baseRevision + ".." + headRevision])?.map(
      ([name]) => name,
    );
  const staged = changes(git, root, ["--cached", baseRevision]);
  const current = changes(git, root, [baseRevision]);
  if (!staged || !current) return;
  // A deletion and an untracked replacement can share a name. Filter them
  // independently so skipping a symlink cannot erase the deleted file.
  const files = [...worktreeDiff(staged, current)];
  const untracked = untrackedNames(git, root);
  if (!untracked) return;
  for (const name of untracked) files.push([name.replace(/\/$/u, ""), "A"]);
  const selected = new Set<string>();
  for (const [name, status] of files) {
    if (isSourceMetadata(name)) continue;
    if (status !== "D") {
      const file = join(root, name);
      const parent = dirname(file);
      let entry;
      try {
        if (resolvedPathText(parent) !== parent) return;
        entry = lstatSync(fsPath(file));
      } catch (error) {
        // A staged file or one of its parent directories can be gone.
        const code = (error as NodeJS.ErrnoException).code;
        if (code === "ENOENT" || code === "ENOTDIR") continue;
        throw error;
      }
      // Git reports an untracked repository as a single directory. Expand it
      // using its own index and exclusions, including any nested repositories.
      if (entry.isDirectory() && status === "A") {
        for (const child of gitSelection(git, file).names)
          files.push([name + "/" + child, "A"]);
        continue;
      }
      if (!entry.isFile()) continue;
    }
    selected.add(name);
  }
  // Sort path components individually so a directory precedes a sibling
  // with the same prefix even if the next character sorts before '/'.
  return [...selected].sort((a, b) =>
    compareCodePoints(a.replaceAll("/", "\0"), b.replaceAll("/", "\0")),
  );
}

// Git for Windows reports POSIX separators. Open untracked files under
// the native absolute root, but pass Git a repository-relative POSIX path.
export function worktreeLocation(inspected: Inspection) {
  const root = inspected
    .git("rev-parse", "--show-toplevel")
    ?.replaceAll("/", sep);
  if (!root || !isAbsolute(root)) return;
  const prefix =
    relative(root, inspected.target.targetPath).split(sep).join("/") || ".";
  if (isAbsolute(prefix) || prefix === ".." || prefix.startsWith("../")) return;
  return { root, prefix };
}

// Resume must use the original registration rules, including Git exclusions
// in a worktree that has an index but no commit yet.
export function checkoutSnapshot(inspected: Inspection, order?: "component") {
  const { targetMetadata: metadata, targetPath } = inspected.target;
  const { git } = inspected.tools;
  const revision = (metadata.isGit && metadata.revision) || "unversioned";
  const location =
    revision === "unversioned" ? undefined : worktreeLocation(inspected);
  if (revision !== "unversioned" && (!location || !objectId.test(revision)))
    return;
  return {
    revision,
    root: location?.root,
    current: () =>
      (inspected.git("rev-parse", "--verify", "HEAD") ?? "unversioned") ===
      revision,
    digest: (expected?: string) =>
      location
        ? worktreeContentDigest(
            git,
            location.root,
            location.prefix,
            expected,
            undefined,
            order,
          )
        : directoryContentDigest(targetPath, [], "checkout", git, {
            expected,
            order,
          }),
  };
}

// Select once between snapshot checks. Context reads and workers must never
// run repository commands or reselect a method from a later checkout.
export async function selectReviewMethod(
  repo: string,
  paths: string[],
  exclusions: string[],
  diffPaths?: string[],
): Promise<SourceScopes["reviewMethod"]> {
  const rust = (path: string) => extname(path).toLowerCase() === ".rs";
  try {
    if (diffPaths) {
      const included = findingPathMatcher({
        includePaths: ["."],
        excludePaths: exclusions,
      });
      if (diffPaths.some((path) => rust(path) && (!included || included(path))))
        return "rust";
    } else if (
      await visitScopedPaths(
        repo,
        paths.length ? paths : ["."],
        exclusions,
        rust,
        rust,
      )
    ) {
      return "rust";
    }
  } catch {
    // Supplemental guidance must not prevent the ordinary audit.
    return "unavailable";
  }
}

export async function captureTarget(
  inspected: Inspection,
  paths: string[],
  diff?: Diff,
) {
  const checkout = checkoutSnapshot(inspected);
  if (!checkout) return;
  const { root } = checkout;
  const { git } = inspected.tools;
  const revision = diff?.headRevision ?? checkout.revision;
  const live = !diff || diff.kind === "working_tree";
  if (diff && (!root || !objectId.test(revision))) return;
  const digest = live
    ? (diff?.contentDigest ?? (await checkout.digest()))
    : null;
  if (live && !digest) return;
  if (diff && digest) diff = { ...diff, contentDigest: digest };
  const scopes: SourceScopes = { version: 1, revision, scopes: [] };
  if (root) {
    try {
      if (diff) {
        scopes.diffPaths = diffPaths(git, root, diff);
        if (!scopes.diffPaths) return;
      }
      if (!live || (!diff && digest === cleanWorktreeDigest)) {
        Object.assign(
          scopes,
          captureSourceScopes(
            git,
            root,
            inspected.target.targetPath,
            revision,
            paths.length ? paths : ["."],
          ),
        );
      }
    } catch {
      return;
    }
  }
  if (
    live &&
    ((diff && (await checkout.digest(diff.contentDigest)) !== digest) ||
      !checkout.current())
  )
    throw new Error(targetChanged);
  return { diff, revision, snapshot: diff ? null : (digest ?? null), scopes };
}
