import { statSync } from "node:fs";
import { relative, sep } from "node:path";
import { fsPath } from "../helpers/helper-files.js";
import { ancestors, inside, sameFile } from "../helpers/inventory-paths.js";
import { decodeGitPath, hasMetadata } from "../helpers/inventory-git.js";
import {
  checkoutGit,
  gitSelection,
  inGitlink,
} from "../workbench/checkout-digest.js";

export type Inventory = {
  root: string;
  repository: string;
  files: ReturnType<typeof gitSelection>;
};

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
    // Use the known checkout even when Git discovery would stop at a mount.
    return inGitlink(
      git,
      parent.repository,
      inside(parent.repository, path),
      report,
    )
      ? undefined
      : parent;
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
  // The enclosing index cannot list a deinitialized gitlink's children.
  if (!marked && files.nested.has(".")) return;
  return { root: path, repository: root, files };
}
