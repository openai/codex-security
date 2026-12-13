import { lstatSync } from "node:fs";
import { join, relative } from "node:path";
import { compareCodePoints } from "../helpers/json";
import { resolvedPathText } from "../helpers/helper-files";
import {
  checkoutGit,
  directoryContentDigest,
  worktreeContentDigest,
  untrackedNames,
} from "./checkout-digest";
import { cleanWorktreeDigest, gitTreeReader } from "./scan-source";
import { inspectTarget, commitResolver } from "./setup-inspection";

type Inspection = NonNullable<ReturnType<typeof inspectTarget>>;
type Diff = {
  kind: "range" | "commit" | "working_tree";
  base: string;
  head: string;
  digest?: string;
};
type SourceScope = {
  path: string;
  canonicalPath: string;
  kind: string;
  objectId: string;
};
type Scopes = {
  version: number;
  revision: string;
  scopes: SourceScope[];
  targetTree?: string;
  diffPaths?: string[];
};
const objectId = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function selectedDiff(
  inspected: Inspection,
  target: Record<string, unknown>,
): Diff | undefined {
  if (target.kind !== "working_tree" && target.kind !== "refs") return;
  const metadata = inspected.target.targetMetadata;
  if (!metadata.isGit || !metadata.hasHead || !metadata.isWorktree)
    throw new Error(
      "Review changes requires a non-bare Git worktree with a resolvable HEAD.",
    );
  if (!metadata.reviewChangesSupported)
    throw new Error(
      "Review changes requires the checked-out Git repository root as the target.",
    );
  const commit = commitResolver(inspected.git);
  const base = commit(target.base as string, "Base revision");
  const head = commit(target.head as string, "Head revision");
  if (target.kind === "refs") return { kind: "range", base, head };
  if (head !== metadata.revision)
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
  const fields = utf8.decode(result.stdout).split("\0");
  const entries: [string, string][] = [];
  for (let index = 0; index < fields.length - 1;) {
    const [before, after, , , operation] = fields[index++].split(" ");
    const status = operation[0];
    const regular = before.startsWith(":100");
    if (status === "R" && regular) entries.push([fields[index], "D"]);
    if (status === "R" || status === "C") index++;
    const name = fields[index++];
    if (!name || name.startsWith("/") || name.split("/").includes("..")) return;
    if (after.startsWith("100")) entries.push([name, status]);
    else if (regular && (status === "D" || status === "T"))
      entries.push([name, "D"]);
  }
  return entries;
}

function diffPaths(git: string, root: string, diff: Diff) {
  if (diff.kind !== "working_tree")
    return changes(git, root, [diff.base + ".." + diff.head])?.map(
      ([name]) => name,
    );
  const staged = changes(git, root, ["--cached", diff.base]);
  const current = changes(git, root, [diff.base]);
  if (!staged || !current) return;
  // A staged deletion can be undone. Keep removals from the worktree view.
  const files = new Map([
    ...staged.filter(([, status]) => status !== "D"),
    ...current,
  ]);
  const untracked = untrackedNames(git, root);
  if (!untracked) return;
  for (const name of untracked) files.set(name, "A");
  const selected: string[] = [];
  for (const [name, status] of files) {
    if (name.split("/").some((part) => part === ".git" || part === ".svn"))
      continue;
    if (status !== "D") {
      const file = join(root, name);
      if (resolvedPathText(file, false) !== file) return;
      if (!lstatSync(file, { throwIfNoEntry: false })?.isFile()) continue;
    }
    selected.push(name);
  }
  // Python sorts pathlib components, so a directory sorts before a sibling
  // with the same prefix even if the next character sorts before '/'.
  return selected.sort((a, b) =>
    compareCodePoints(a.replaceAll("/", "\0"), b.replaceAll("/", "\0")),
  );
}

// Bind only exact, ordinary filesystem paths and unambiguous Git entries.
// Python handles filesystem aliases, case-fold collisions and raw byte names.
function captureTree(
  git: string,
  root: string,
  prefix: string,
  paths: string[],
  scopes: Scopes,
) {
  const { read, folded, tree: entries } = gitTreeReader(git, root);
  if (read("replace", "--list").length) return true;
  const tree = read("rev-parse", "--verify", scopes.revision + "^{tree}")
    .toString("utf8")
    .trim();
  if (!objectId.test(tree)) return false;
  function select(id: string, base: string, path: string) {
    const parts = path.split("/").filter((p) => p && p !== ".");
    const canonicalPath = parts.join("/") || ".";
    let kind = "directory";
    for (const name of parts) {
      if (kind !== "directory") return;
      const key = folded(name);
      if (key === undefined) return;
      const entry = entries(id)?.get(key);
      if (!entry || entry.name !== name) return;
      base = join(base, name);
      const info = lstatSync(base);
      if (entry.mode === "040000 tree" && info.isDirectory())
        kind = "directory";
      else if (/^(100644|100755) blob$/u.test(entry.mode) && info.isFile())
        kind = "file";
      else return;
      id = entry.id;
    }
    return { path: canonicalPath, canonicalPath, kind, objectId: id };
  }
  const selected = select(tree, root, prefix);
  if (selected?.kind !== "directory") return false;
  scopes.targetTree = selected.objectId;
  for (const path of paths.length ? paths : ["."]) {
    const entry = select(selected.objectId, join(root, prefix), path);
    if (!entry) return false;
    scopes.scopes.push(entry);
  }
  return true;
}

export async function registrationTarget(
  inspected: Inspection,
  target: Record<string, unknown>,
  paths: string[],
) {
  return captureTarget(inspected, paths, selectedDiff(inspected, target));
}

export async function captureTarget(
  inspected: Inspection,
  paths: string[],
  diff?: Diff,
) {
  const { targetPath: path, targetMetadata: metadata } = inspected.target;
  const revision =
    diff?.head ??
    (metadata.isGit ? metadata.revision : undefined) ??
    "unversioned";
  const scopes: Scopes = { version: 1, revision, scopes: [] };
  let snapshot: string | null = null;
  if (revision === "unversioned") {
    const digest = await directoryContentDigest(path);
    if (!digest) return;
    snapshot = digest;
  } else {
    const git = inspected.tools.git;
    const root = inspected.git("rev-parse", "--show-toplevel");
    if (!root || !objectId.test(revision)) return;
    const prefix = relative(root, path) || ".";
    if (prefix === ".." || prefix.startsWith("../")) return;
    if (!diff || diff.kind === "working_tree") {
      const digest =
        diff?.digest ?? (await worktreeContentDigest(git, root, prefix));
      if (!digest) return;
      if (diff) diff.digest = digest;
      else snapshot = digest;
    }
    try {
      if (diff) {
        scopes.diffPaths = diffPaths(git, root, diff);
        if (!scopes.diffPaths) return;
      }
      if (
        ((diff && diff.kind !== "working_tree") ||
          snapshot === cleanWorktreeDigest) &&
        !captureTree(git, root, prefix, paths, scopes)
      )
        return;
    } catch {
      // Let the original reader resolve partial clones and ambiguous names.
      return;
    }
    if (
      diff?.kind === "working_tree" &&
      (inspected.git("rev-parse", "HEAD") !== revision ||
        (await worktreeContentDigest(git, root, prefix, diff.digest)) !==
          diff.digest)
    )
      throw new Error(
        "The selected scan target changed while the scan was starting. Try again.",
      );
  }
  return { diff, revision, snapshot, scopes };
}
