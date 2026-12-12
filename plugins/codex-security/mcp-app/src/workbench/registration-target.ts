import { lstatSync } from "node:fs";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { compareCodePoints } from "../helpers/json";
import { resolvedPathText } from "../helpers/helper-files";
import {
  checkoutGit,
  gitSelection,
  directoryContentDigest,
  worktreeContentDigest,
  untrackedNames,
} from "./checkout-digest";
import { cleanWorktreeDigest } from "./scan-source";
import { captureSourceScopes, type SourceScopes } from "./source-scopes";
import { inspectTarget, commitResolver } from "./setup-inspection";

type Inspection = NonNullable<ReturnType<typeof inspectTarget>>;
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

export function diffPaths(git: string, root: string, diff: Diff) {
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
  for (const name of untracked) files.set(name.replace(/\/$/u, ""), "A");
  const selected: string[] = [];
  for (const [name, status] of files) {
    if (name.split("/").some((part) => part === ".git" || part === ".svn"))
      continue;
    if (status !== "D") {
      const file = join(root, name);
      const parent = dirname(file);
      if (resolvedPathText(parent, false) !== parent) return;
      const entry = lstatSync(file, { throwIfNoEntry: false });
      if (!entry || entry.isSymbolicLink()) continue;
      // Git reports an untracked repository as a single directory. Expand it
      // using its own index and exclusions, including any nested repositories.
      if (entry.isDirectory() && status === "A") {
        for (const child of gitSelection(git, file).names)
          files.set(name + "/" + child, "A");
        continue;
      }
      if (!entry.isFile()) continue;
    }
    selected.push(name);
  }
  // Sort path components individually so a directory precedes a sibling
  // with the same prefix even if the next character sorts before '/'.
  return selected.sort((a, b) =>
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
  const scopes: SourceScopes = { version: 1, revision, scopes: [] };
  let snapshot: string | null = null;
  if (revision === "unversioned") {
    const digest = await directoryContentDigest(
      path,
      [],
      "checkout",
      inspected.tools.git,
    );
    if (!digest) return;
    snapshot = digest;
  } else {
    const git = inspected.tools.git;
    const location = worktreeLocation(inspected);
    if (!location || !objectId.test(revision)) return;
    const { root, prefix } = location;
    const live = !diff || diff.kind === "working_tree";
    if (live) {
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
      if (!live || snapshot === cleanWorktreeDigest) {
        Object.assign(
          scopes,
          captureSourceScopes(
            git,
            root,
            path,
            revision,
            paths.length ? paths : ["."],
          ),
        );
      }
    } catch {
      return;
    }
    if (
      live &&
      ((diff &&
        (await worktreeContentDigest(git, root, prefix, diff.digest)) !==
          diff.digest) ||
        inspected.git("rev-parse", "--verify", "HEAD") !== revision)
    )
      throw new Error(
        "The selected scan target changed while the scan was starting. Try again.",
      );
  }
  return { diff, revision, snapshot, scopes };
}
