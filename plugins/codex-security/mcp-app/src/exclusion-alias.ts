import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import { isUtf8 } from "node:buffer";

export const foldExclusion = (name: string) =>
  name.normalize().toLowerCase().toUpperCase();

// POSIX resolves links before "..". Retain the selected alias only while its
// parent still names the directory reached by the actual traversal.
export function selectedSpelling(
  absolute: string,
  fsPath: (path: string) => string | Buffer = (path) => path,
) {
  if (sep !== "/" || !absolute.split("/").includes(".."))
    return resolve(absolute);
  const canonical = (path: string) =>
    realpathSync.native(fsPath(path), { encoding: "buffer" });
  let current = isAbsolute(absolute) ? "/" : process.cwd();
  for (const part of absolute.split("/")) {
    if (part !== "..") {
      current = join(current, part);
      continue;
    }
    const actual = canonical(current + "/..");
    current = dirname(current);
    if (!actual.equals(canonical(current))) {
      if (!isUtf8(actual)) return;
      current = actual.toString();
    }
  }
  return current;
}

// Compare siblings only under the selected spelling. An alternate link must
// never redirect a lookup into a different tree.
export function sameExclusionAlias(
  root: string,
  selected: string,
  excluded: string,
  fsPath: (path: string) => string | Buffer = (path) => path,
): boolean {
  const other = excluded.split("/");
  const parts = selected.split("/");
  if (parts.length !== other.length) return false;
  const options = { bigint: true, throwIfNoEntry: false } as const;
  const bytes = { encoding: "buffer" } as const;
  let parent = root;
  for (const [index, part] of parts.entries()) {
    const path = join(parent, part);
    if (part !== other[index]) {
      // A selected link may leave the repository and another link lead back.
      // Its siblings are only in scope when their actual parent is inside.
      if (parent !== root) {
        const directory = realpathSync.native(fsPath(parent), bytes);
        const prefix = Buffer.from(
          fsPath(root.endsWith(sep) ? root : root + sep),
        );
        if (
          !directory.equals(Buffer.from(fsPath(root))) &&
          !directory.subarray(0, prefix.length).equals(prefix)
        )
          throw new Error(
            "Cannot compare exclusion aliases outside the repository.",
          );
      }
      const left = fsPath(path);
      const right = fsPath(join(parent, other[index]!));
      const a = lstatSync(left, options);
      const b = lstatSync(right, options);
      if (!a || !b) return false;
      if (a.dev !== b.dev || a.ino !== b.ino) {
        if (!a.isSymbolicLink() || !b.isSymbolicLink()) return false;
        if (!readlinkSync(left, bytes).equals(readlinkSync(right, bytes)))
          return false;
      } else if (a.isFile() && a.nlink > 1n) {
        // Independent hard links share an inode but have different names.
        if (
          !realpathSync
            .native(left, bytes)
            .equals(realpathSync.native(right, bytes))
        )
          return false;
      }
    }
    parent = path;
  }
  return true;
}
