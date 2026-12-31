import { hash } from "node:crypto";
import { basename, dirname, join, sep } from "node:path";
import { relativeWithin } from "./windows-path.ts";

export function shortArchivePrefix(originalName: string): string {
  return `.previous-${hash("sha256", originalName)}-`;
}

export function previousSibling(dir: string, sibling: string) {
  return (
    dirname(sibling) === dirname(dir) &&
    (sibling.startsWith(dir + ".previous-") ||
      basename(sibling).startsWith(shortArchivePrefix(basename(dir))))
  );
}

// A rollout retains its original cwd after its scan has been archived.
// Only a bound session can supply the original name of a hashed archive.
export function archiveSource(archive: string, cwd: string) {
  const parent = dirname(archive);
  const name = relativeWithin(parent, cwd)?.split(sep, 1)[0];
  if (!name) return;
  const original = join(parent, name);
  if (
    previousSibling(original, archive) ||
    (process.platform === "win32" &&
      previousSibling(original.toLowerCase(), archive.toLowerCase()))
  )
    return original;
}
