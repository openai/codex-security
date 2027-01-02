import { accessSync, constants, statSync } from "node:fs";
import { access, realpath, stat } from "node:fs/promises";
import {
  basename,
  delimiter,
  dirname,
  extname,
  isAbsolute,
  join,
  resolve,
  sep,
  win32,
} from "node:path";

export function executablePathForSpawn(command: string): string {
  if (process.platform !== "win32" || !win32.isAbsolute(command))
    return command;
  // Root-relative paths still depend on the child's drive and working directory.
  const root = win32.parse(command).root;
  return root === "\\" || root === "/"
    ? command
    : win32.toNamespacedPath(command);
}

export function isExecutableFile(value: string): boolean {
  try {
    if (!statSync(value).isFile()) return false;
    accessSync(value, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function isExplicitPathWithTrailingWhitespace(
  value: string,
  platform: NodeJS.Platform,
): boolean {
  // Bare names keep their usual PATH precedence. Leading padding can change the path's root.
  return (
    platform !== "win32" &&
    value.includes("/") &&
    value.trimStart() === value &&
    value.trimEnd() !== value
  );
}

export function configuredExecutableValue(
  value: string | undefined,
  platform: NodeJS.Platform,
  literalIsExecutable: (value: string) => boolean,
): string | undefined {
  return value &&
    isExplicitPathWithTrailingWhitespace(value, platform) &&
    literalIsExecutable(value)
    ? value
    : value?.trim();
}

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

export function windowsToolPaths(searchPath: string): string[] {
  const paths: string[] = [];
  for (let start = 0; start < searchPath.length;) {
    let end = start;
    const quote = searchPath[start];
    if (quote === '"' || quote === "'") {
      end = searchPath.indexOf(quote, start + 1);
      if (end < 0) end = searchPath.length;
    }
    end = searchPath.indexOf(";", end);
    if (end < 0) end = searchPath.length;
    const entry = searchPath.slice(start, end).replace(/^["']|["']$/gu, "");
    if (entry) paths.push(entry);
    start = end + 1;
  }
  return paths;
}

export function searchEntries(path = "") {
  // Callers rebuild PATH without quotes. Never turn part of a quoted
  // directory into a separate search location.
  const entries =
    delimiter === ";"
      ? windowsToolPaths(path).filter((entry) => !entry.includes(delimiter))
      : path.split(delimiter).filter(Boolean);
  return [...new Set(entries)];
}

export async function trustedDirectories(
  path: string | undefined,
  isProtected: (path: string) => boolean,
) {
  const entries = new Set<string>();
  for (const entry of searchEntries(path)) {
    const canonical = await realpath(entry).catch(() => null);
    if (canonical === null || isProtected(canonical)) continue;
    // A directory containing the separator can be on PATH through a safe alias.
    // Keep that absolute spelling so joining the entries cannot split its name.
    const directory = canonical.includes(delimiter)
      ? isAbsolute(entry)
        ? entry
        : `${process.cwd()}${sep}${entry}`
      : canonical;
    if (!directory.includes(delimiter) && !isProtected(directory))
      entries.add(directory);
  }
  return [...entries];
}

// Check every search directory, even after selecting an executable. A later
// link into the checkout can still make the PATH inherited by children unsafe.
export async function findExecutable(
  candidate: string,
  entries: readonly string[],
  isProtected: (path: string) => boolean,
  allows?: (path: string) => boolean,
  alsoCheck: readonly string[] = [],
) {
  const pathLike = candidate.includes("/") || candidate.includes("\\");
  // execFile cannot launch batch files, but their symlink targets still affect PATH trust.
  // CreateProcess appends .exe to an extensionless explicit path, so inspect the file that
  // will actually run instead of rejecting an otherwise valid Windows configuration.
  const windows = process.platform === "win32";
  const suffixes =
    !windows || /\.(?:exe|com)$/iu.test(candidate)
      ? [""]
      : pathLike
        ? [extname(candidate) === "" ? ".exe" : ""]
        : [".exe", ".com", ".bat", ".cmd", ""];
  const primary = suffixes.map((suffix) => candidate + suffix);
  const names = [...primary, ...alsoCheck];
  let executable: string | null = null;
  const safe = new Set(entries);
  for (const entry of pathLike ? [""] : entries) {
    // PATH lookup traverses links before "..". join() would collapse it first.
    const prefix = entry && !entry.endsWith(sep) ? entry + sep : entry;
    for (const name of names) {
      const file = pathLike && windows ? resolve(name) : prefix + name;
      const blocked = allows?.(file) === false;
      if (blocked && !pathLike) {
        safe.delete(entry);
        continue;
      }
      const canonical = await realpath(file).catch(() => null);
      if (!canonical) continue;
      if (
        isProtected(canonical) ||
        (blocked && allows?.(canonical) === false)
      ) {
        safe.delete(entry);
        continue;
      }
      if (executable || !primary.includes(name)) continue;
      if (
        windows &&
        (!/\.(exe|com)$/iu.test(name) || /\.(bat|cmd)$/iu.test(canonical))
      )
        continue;
      try {
        await access(canonical, windows ? constants.F_OK : constants.X_OK);
        if (!(await stat(canonical)).isFile()) continue;
        // Preserve virtualenv launchers unless the alias is inside a checkout.
        const invocation = pathLike
          ? join(await realpath(dirname(file)), basename(file))
          : file;
        executable =
          pathLike && (blocked || isProtected(file) || isProtected(invocation))
            ? canonical
            : invocation;
      } catch {
        continue;
      }
    }
  }
  return { executable, path: [...safe].join(delimiter) };
}
