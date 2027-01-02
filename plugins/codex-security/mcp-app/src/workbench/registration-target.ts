import { isAbsolute, relative, sep } from "node:path";
import { compareCodePoints } from "../helpers/json";
import { changedPaths } from "../helpers/inventory-git";
import {
  directoryContentDigest,
  worktreeContentDigest,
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

// Registration and inventory must agree even when Git hides a working-tree edit.
export async function diffPaths(git: string, root: string, diff: Diff) {
  const local = diff.kind === "working_tree";
  const changes = await changedPaths(
    root,
    diff.baseRevision,
    diff.headRevision,
    local ? "working_tree" : "revisions",
    git,
  );
  const names = changes.map(([name]) => name);
  if (!local) return names;
  // Sort path components individually so directories precede sibling names.
  return names.sort((a, b) =>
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
        ? worktreeContentDigest(git, location.root, location.prefix, expected, {
            order,
          })
        : directoryContentDigest(targetPath, [], "checkout", git, {
            expected,
            order,
          }),
  };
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
        scopes.diffPaths = await diffPaths(git, root, diff);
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
