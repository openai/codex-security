import { lstatSync } from "node:fs";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { compareCodePoints } from "../helpers/json";
import { fsPath, resolvedPathText } from "../helpers/helper-files";
import { decodeGitPath } from "../helpers/inventory-git";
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

type Inspection = ReturnType<typeof inspectTarget>;
type Diff = {
  kind: "range" | "commit" | "working_tree";
  base: string;
  head: string;
  digest?: string;
};
const objectId = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function selectedDiff(
  inspected: Inspection,
  target: Record<string, unknown>,
): Diff | undefined {
  if (target.kind !== "working_tree" && target.kind !== "refs") return;
  const current = requireDiffHead(inspected.target.targetMetadata);
  const commit = commitResolver(inspected.git);
  const base = commit(target.base as string, "Base revision");
  const head = commit(target.head as string, "Head revision");
  if (target.kind === "refs") return { kind: "range", base, head };
  if (head !== current)
    throw new Error("Working-tree HEAD changed before the scan started.");
  return { kind: "working_tree", base, head };
}

function changes(git: string, root: string, args: string[]) {
  const result = checkoutGit(git, root, [
    "diff",
    "--ignore-submodules=all",
    "--raw",
    "-z",
    "--diff-filter=ACMRDT",
    ...args,
    "--",
  ]);
  if (result.status !== 0) return;
  const fields = (
    process.platform === "win32"
      ? utf8.decode(result.stdout)
      : decodeGitPath(result.stdout)
  ).split("\0");
  if (fields.at(-1) === "") fields.pop();
  for (const name of fields)
    if (!name || name.startsWith("/") || name.split("/").includes("..")) return;
  const entries: [string, string][] = [];
  for (let index = 0; index < fields.length;) {
    const [before, after, , , operation] = fields[index++].split(" ");
    const status = operation[0];
    const regular = before.startsWith(":100");
    if (status === "R" && regular) entries.push([fields[index], "D"]);
    if (status === "R" || status === "C") index++;
    const name = fields[index++];
    if (!name) return;
    if (after.startsWith("100")) entries.push([name, status]);
    else if (regular && (status === "D" || status === "T"))
      entries.push([name, "D"]);
  }
  return entries;
}

export function diffPaths(git: string, root: string, diff: Diff) {
  if (diff.kind !== "working_tree")
    return changes(git, root, [diff.base + ".." + diff.head])?.map(
      ([name]) => name,
    );
  const staged = changes(git, root, ["--cached", diff.base]);
  const current = changes(git, root, [diff.base]);
  if (!staged || !current) return;
  // A staged deletion can be undone. Keep removals from the worktree view.
  const changesByPath = new Map([
    ...staged.filter(([, status]) => status !== "D"),
    ...current,
  ]);
  // A deletion and an untracked replacement can share a name. Filter them
  // independently so skipping a symlink cannot erase the deleted file.
  const files = [...changesByPath];
  const untracked = untrackedNames(git, root);
  if (!untracked) return;
  for (const name of untracked) files.push([name.replace(/\/$/u, ""), "A"]);
  const selected = new Set<string>();
  for (const [name, status] of files) {
    if (name.split("/").some((part) => part === ".git" || part === ".svn"))
      continue;
    if (status !== "D") {
      const file = join(root, name);
      const parent = dirname(file);
      if (resolvedPathText(parent, false) !== parent) return;
      const entry = lstatSync(fsPath(file), { throwIfNoEntry: false });
      if (!entry || entry.isSymbolicLink()) continue;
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

export async function registrationTarget(
  inspected: Inspection,
  target: Record<string, unknown>,
  paths: string[],
) {
  return captureTarget(inspected, paths, selectedDiff(inspected, target));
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
export function checkoutSnapshot(inspected: Inspection) {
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
        ? worktreeContentDigest(git, location.root, location.prefix, expected)
        : directoryContentDigest(targetPath, [], "checkout", git, { expected }),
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
  const revision = diff?.head ?? checkout.revision;
  const live = !diff || diff.kind === "working_tree";
  if (diff && (!root || !objectId.test(revision))) return;
  const digest = live ? (diff?.digest ?? (await checkout.digest())) : null;
  if (live && !digest) return;
  if (diff && digest) diff.digest = digest;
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
    ((diff && (await checkout.digest(diff.digest)) !== digest) ||
      !checkout.current())
  )
    throw new Error(
      "The selected scan target changed while the scan was starting. Try again.",
    );
  return { diff, revision, snapshot: diff ? null : (digest ?? null), scopes };
}
