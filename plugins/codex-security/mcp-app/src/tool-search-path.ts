import { lstat, realpath } from "node:fs/promises";
import { isUtf8 } from "node:buffer";
import { delimiter, isAbsolute, relative, resolve, sep } from "node:path";

export function searchPath(
  environment: Readonly<NodeJS.ProcessEnv>,
): string | undefined {
  return (
    environment["PATH"] ??
    Object.entries(environment).find(
      ([name, value]) => value !== undefined && name.toUpperCase() === "PATH",
    )?.[1]
  );
}

type AliasResolver = (path: string) => Promise<string | null>;

// Missing tools don't invalidate a PATH entry. An unrepresentable target
// does: replacing its bytes with U+FFFD could inspect a different executable.
export async function toolRealpath(path: string, resolveAlias?: AliasResolver) {
  if (!path.isWellFormed()) return null;
  const bytes = await realpath(path, { encoding: "buffer" }).catch(
    () => undefined,
  );
  if (!bytes) {
    // A checkout can supply the missing target of an inherited launcher link.
    if (
      resolveAlias &&
      (await lstat(path).catch(() => undefined))?.isSymbolicLink()
    )
      return (await resolveAlias(path)) === null ? null : undefined;
    return undefined;
  }
  return isUtf8(bytes) ? bytes.toString("utf8") : null;
}

export async function toolDirectories(
  path: string | undefined,
  isProtected: (directory: string) => boolean,
  resolveAlias: AliasResolver,
) {
  const entries = new Map<string, string>();
  for (let entry of path?.split(delimiter) ?? []) {
    if (
      process.platform === "win32" &&
      entry.startsWith('"') &&
      entry.endsWith('"')
    ) {
      entry = entry.slice(1, -1);
    }
    if (entry.length === 0) continue;
    const canonical = await toolRealpath(entry);
    if (!canonical || isProtected(canonical)) continue;
    // A directory containing the separator can be on PATH through a safe alias.
    // Keep that absolute spelling so joining the entries cannot split its name.
    let directory = canonical;
    if (canonical.includes(delimiter)) {
      directory =
        process.platform === "win32"
          ? resolve(entry)
          : isAbsolute(entry)
            ? entry
            : `${process.cwd()}${sep}${entry}`;
      // No retained spelling may depend on an intermediate checkout link.
      if (
        directory.includes(delimiter) ||
        isProtected(directory) ||
        (await resolveAlias(directory)) === null
      )
        continue;
    }
    entries.set(directory, canonical);
  }
  return entries;
}

/** @internal A different volume produces an absolute path. The root itself is "". */
export function relativeWithin(root: string, candidate: string) {
  const path = relative(root, candidate);
  if (path !== ".." && !path.startsWith(`..${sep}`) && !isAbsolute(path))
    return path;
}

/** @internal */
export function isWithin(root: string, candidate: string): boolean {
  return relativeWithin(root, candidate) !== undefined;
}
