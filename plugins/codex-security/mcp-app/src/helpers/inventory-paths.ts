import {
  accessSync,
  constants,
  lstatSync,
  readdirSync,
  statSync,
} from "node:fs";
import { dirname, parse, relative, sep } from "node:path";
import { relativeWithin } from "../windows-path.ts";
import { decodePosixBytes } from "./posix-path.ts";
import { append, fsPath, isMissingPathError } from "./helper-files.ts";

export const windows = process.platform === "win32";
export { append, fsPath };
export const stat = (path: string) => statSync(fsPath(path));
export const lstat = (path: string) => lstatSync(fsPath(path));
export function exists(path: string): boolean {
  try {
    lstat(path);
    return true;
  } catch {
    return false;
  }
}
export function regular(path: string, inspect = lstat): boolean {
  try {
    return inspect(path).isFile();
  } catch (error) {
    if (isMissingPathError(error)) return false;
    throw error;
  }
}
export function directory(path: string): boolean {
  try {
    return stat(path).isDirectory();
  } catch {
    return false;
  }
}
export function inside(root: string, path: string): string {
  const result = relativeWithin(root, path);
  if (result === undefined)
    throw new Error(`Scope must be inside repo: ${path}`);
  return result.split(sep).join("/") || ".";
}
export function rejectStreams(path: string): void {
  if (!windows) return;
  const root = parse(path).root;
  const stream = path
    .slice(root.length)
    .split(/[\\/]/u)
    .find((part) => part.includes(":"));
  if (stream)
    throw new Error(
      `Scope must not use an NTFS alternate data stream: ${stream}`,
    );
}
export function* ancestors(path: string): Iterable<string> {
  for (let current = path; ; current = dirname(current)) {
    yield current;
    if (dirname(current) === current) return;
  }
}
// Missing spellings can be distinct on a case-sensitive volume. Other lookup
// failures cannot establish that a requested exclusion is safe to ignore.
export function sameExistingFile(left: string, right: string): boolean {
  const options = { bigint: true, throwIfNoEntry: false } as const;
  const a = statSync(fsPath(left), options);
  const b = statSync(fsPath(right), options);
  return !!a && !!b && a.dev === b.dev && a.ino === b.ino;
}

export function sameFile(left: string, right: string): boolean {
  try {
    return sameExistingFile(left, right);
  } catch {
    return false;
  }
}
export function linkedParent(scope: string, path: string): boolean {
  const parts = relative(scope, path).split(sep);
  let parent = scope;
  for (const part of parts.slice(0, -1)) {
    parent = append(parent, part);
    const info = lstat(parent);
    if (info.isSymbolicLink()) return true;
  }
  return false;
}
export const sourceMetadata = new Set([".git", ".svn"]);

// Git can keep the spelling from the index after a case-only rename. Walk
// components, never links, so both the inventory and its consumers use the
// actual names. An exact entry always wins on a case-sensitive filesystem.
export function gitPathResolver(
  root: string,
  ignoreCase?: Buffer,
  selected?: (prefix: string[]) => boolean,
  key = (name: string) => name.normalize().toLowerCase(),
) {
  type Entry = { name: string; directory: boolean };
  const cache = new Map<string, Map<string, Entry[]>>();
  const fold = ignoreCase?.toString().trim() === "true";
  const info = (path: string) =>
    lstatSync(fsPath(path), { bigint: true, throwIfNoEntry: false });
  return (raw: string) => {
    const parts = raw.replace(/\/$/u, "").split("/");
    if (
      parts.some(
        (part) =>
          !part ||
          part === ".." ||
          part === "." ||
          (windows && part.includes("\\")),
      )
    )
      throw new Error("Invalid file path in Git index.");
    if (!fold) return parts;
    let parent = root;
    for (const [index, part] of parts.entries()) {
      let entries = cache.get(parent);
      if (!entries) {
        // A distinct case variant can be outside the selected scope.
        // Reject it before trying to read an unrelated directory.
        if (index && selected && !selected(parts.slice(0, index))) return [];
        const children = readdirSync(fsPath(parent), {
          encoding: "buffer",
          withFileTypes: true,
        });
        entries = Map.groupBy(
          children.map((entry) => ({
            name: windows
              ? entry.name.toString()
              : decodePosixBytes(entry.name),
            directory: entry.isDirectory(),
          })),
          (entry) => key(entry.name),
        );
        cache.set(parent, entries);
      }
      const matches = entries.get(key(part));
      if (!matches) break;
      let entry = matches.find(({ name }) => name === part);
      if (!entry) {
        const expected = info(append(parent, part));
        const aliases = matches.filter(({ name }) => {
          // Git can suppress the untracked spelling even on a case-sensitive
          // volume. Accept a unique case match when the index path is gone.
          if (!expected) return name.toLowerCase() === part.toLowerCase();
          const actual = info(append(parent, name));
          return actual?.dev === expected.dev && actual.ino === expected.ino;
        });
        if (aliases.length > 1) {
          // Never guess between aliases. An unrelated collision can be
          // skipped only when none of its spellings can enter the inventory.
          if (
            selected &&
            !aliases.some(({ name }) =>
              selected([...parts.slice(0, index), name]),
            )
          )
            return [];
          throw new Error("Ambiguous Git working tree path: " + part);
        }
        entry = aliases[0];
      }
      if (!entry) break;
      parts[index] = entry.name;
      if (!entry.directory || sourceMetadata.has(entry.name)) break;
      parent = append(parent, entry.name);
    }
    return parts;
  };
}

export function isSourceMetadata(path: string): boolean {
  return path.split("/").some((part) => sourceMetadata.has(part));
}
export function* walk(path: string, skipMetadata: boolean): Iterable<string> {
  let names: Buffer[];
  try {
    names = readdirSync(fsPath(path), { encoding: "buffer" });
  } catch {
    return;
  }
  const children = names
    .map((name) => (windows ? name.toString() : decodePosixBytes(name)))
    .filter((name) => !skipMetadata || !sourceMetadata.has(name))
    .map((name) => append(path, name));
  yield* children;
  for (const child of children) {
    const info = lstat(child);
    if (info.isDirectory()) yield* walk(child, skipMetadata);
  }
}
export function executable(path: string): boolean {
  try {
    if (!windows) accessSync(fsPath(path), constants.X_OK);
    return stat(path).isFile();
  } catch {
    return false;
  }
}
