import { lstatSync, readdirSync, readlinkSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { isUtf8 } from "node:buffer";
import { hash } from "node:crypto";
import { relativeWithin } from "./trusted-executable.js";

// cmd.exe drops inherited variables longer than 8191 characters. Stay
// below that and the POSIX per-string limit without limiting scan scope.
export function inlineExclusions(paths: readonly string[]) {
  const value = JSON.stringify(paths);
  if (Buffer.byteLength(value) < 8000) return value;
}

export function exclusionReference(file: string, contents: string) {
  return JSON.stringify({
    file,
    bytes: Buffer.byteLength(contents),
    sha256: hash("sha256", contents),
  });
}

export const foldExclusion = (name: string) =>
  name.normalize().toLowerCase().toUpperCase().normalize();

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

// Resolve only the repository prefix. Canonicalizing the entire selection
// loses links inside the checkout that carry the caller's exclusions.
export function relativeSelection(
  root: string,
  supplied: string | undefined,
  candidate: string,
  fsPath: (path: string) => string | Buffer = (path) => path,
) {
  const spelling = selectedSpelling(candidate, fsPath);
  if (!spelling) return;
  const direct = relativeWithin(supplied ?? root, spelling);
  if (direct !== undefined) return direct;
  const parents = [];
  for (let dir = dirname(spelling); dir !== dirname(dir); dir = dirname(dir))
    parents.push(dir);
  const canonical = Buffer.from(fsPath(root));
  const isRoot = (dir: string) =>
    realpathSync.native(fsPath(dir), { encoding: "buffer" }).equals(canonical);
  // A supplied root may itself be a link inside the checkout. Prefer that
  // prefix, then the outermost checkout prefix to retain any links below it.
  const prefix =
    supplied &&
    parents.find(
      (dir) => foldExclusion(dir) === foldExclusion(supplied) && isRoot(dir),
    );
  if (prefix) return relative(prefix, spelling);
  const local = relativeWithin(root, spelling);
  if (local !== undefined) return local;
  const outer = parents.reverse().find(isRoot);
  if (outer) return relative(outer, spelling);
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
        // On casefolded Linux realpath can echo both input spellings.
        // A single matching entry proves they are not independent links.
        if (
          !realpathSync
            .native(left, bytes)
            .equals(realpathSync.native(right, bytes))
        ) {
          const folded = foldExclusion(part);
          const entries = readdirSync(fsPath(parent), bytes).filter(
            (name) => isUtf8(name) && foldExclusion(name.toString()) === folded,
          );
          if (entries.length !== 1) return false;
        }
      }
    }
    parent = path;
  }
  return true;
}
