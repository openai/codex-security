import { lstatSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fsPath } from "../helpers/helper-files.js";
import { ancestors, sameFile } from "../helpers/inventory-paths.js";
import { decodeGitPath } from "../helpers/inventory-git.js";
import { checkoutGit, gitSelection } from "../workbench/checkout-digest.js";

export type Inventory = {
  root: string;
  files: ReturnType<typeof gitSelection>;
};

// Empty .git placeholders occur in directory fixtures. A gitfile, dangling
// marker or partial checkout, on the other hand, can hide real exclusions.
function hasMetadata(path: string) {
  const marker = join(path, ".git");
  const info = lstatSync(fsPath(marker), { throwIfNoEntry: false });
  if (!info) return false;
  if (!info.isDirectory()) return true;
  return ["HEAD", "config", "objects"].some((name) =>
    lstatSync(fsPath(join(marker, name)), { throwIfNoEntry: false }),
  );
}

export function inventoryFor(
  git: string,
  path: string,
  report: (error: Error) => void,
  parent?: Inventory,
  initial = false,
): Inventory | undefined {
  const marked = hasMetadata(path);
  if (!initial && !marked) {
    if (!parent) return;
    const local = relative(parent.root, path).split(sep).join("/");
    if (!parent.files.names.has(local)) return parent;
    // A directory replacing a tracked file is still filtered by the outer
    // listing. A deinitialized gitlink hides all children from that listing.
    const staged = checkoutGit(git, parent.root, [
      "ls-files",
      "--stage",
      "-z",
      "--",
      local.isWellFormed() ? local : ".",
    ]);
    if (staged.status !== 0)
      throw new Error("Could not inspect the indexed directory.");
    const gitlink = decodeGitPath(staged.stdout)
      .split("\0")
      .some(
        (record) =>
          record.startsWith("160000 ") &&
          record.slice(record.indexOf("\t") + 1) === local,
      );
    return gitlink ? undefined : parent;
  }

  const probe = (directory: string, args: string[]) => {
    if (!git)
      throw new Error(
        "Could not inspect the selected Git working tree without trusted Git.",
      );
    const result = checkoutGit(
      git,
      directory,
      args,
      undefined,
      Buffer.alloc(0),
    );
    if (result.error) throw result.error;
    return result;
  };
  const result = git && probe(path, ["rev-parse", "--show-toplevel"]);
  const root =
    result && result.status === 0
      ? decodeGitPath(result.stdout).replace(
          process.platform === "win32" ? /\r?\n$/u : /\n$/u,
          "",
        )
      : undefined;
  if (
    !root &&
    git &&
    probe(path, ["rev-parse", "--is-bare-repository"])
      .stdout.toString()
      .trim() === "true"
  )
    return;

  // Git may skip damaged metadata and choose a higher worktree instead.
  // Verify each intervening marker before accepting the inherited listing.
  const device = statSync(fsPath(path)).dev;
  for (const directory of ancestors(path)) {
    if (root && sameFile(directory, root)) break;
    if (statSync(fsPath(directory)).dev !== device) break;
    if (directory === path ? !marked : !hasMetadata(directory)) continue;
    if (!root)
      throw new Error(
        (result && result.stderr.toString().trim()) ||
          "Could not inspect the selected Git working tree.",
      );
    const marker = probe(directory, [
      "--git-dir=.git",
      "--work-tree=.",
      "rev-parse",
      "--show-toplevel",
    ]);
    if (marker.status !== 0)
      throw new Error(
        marker.stderr.toString().trim() ||
          "Could not inspect the nested Git working tree.",
      );
  }
  if (!root) return;
  const files = gitSelection(
    git,
    path,
    { LC_ALL: "C", LANGUAGE: "C" },
    [],
    report,
  );
  // As when reached through its parent, enumerate a deinitialized gitlink
  // directly because the enclosing index cannot list its children.
  if (!marked && files.nested.has(".")) return;
  return { root: path, files };
}
