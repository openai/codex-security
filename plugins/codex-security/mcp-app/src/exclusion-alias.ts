import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { join } from "node:path";

export const foldExclusion = (name: string) =>
  name.normalize().toLowerCase().toUpperCase();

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
