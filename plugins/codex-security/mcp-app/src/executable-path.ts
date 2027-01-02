import { accessSync, constants, statSync } from "node:fs";
import { isUtf8 } from "node:buffer";
import { access, lstat, realpath, stat } from "node:fs/promises";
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

type ResolveAlias = (file: string) => Promise<string | null>;

// A missing tool is fine. A lossy path could name a different executable.
async function toolRealpath(file: string, resolveAlias?: ResolveAlias) {
  if (!file.isWellFormed()) return null;
  const bytes = await realpath(file, { encoding: "buffer" }).catch(
    () => undefined,
  );
  if (bytes) return isUtf8(bytes) ? bytes.toString() : null;
  // A checkout can supply the target of a dangling launcher link later.
  if (
    resolveAlias &&
    (await lstat(file).catch(() => undefined))?.isSymbolicLink() &&
    (await resolveAlias(file)) === null
  )
    return null;
  return undefined;
}

export async function trustedDirectories(
  path: string | undefined,
  isProtected: (path: string) => boolean,
  resolveAlias: ResolveAlias,
) {
  const entries = new Map<string, string>();
  for (const entry of searchEntries(path)) {
    const canonical = await toolRealpath(entry);
    if (!canonical || isProtected(canonical)) continue;
    // A directory containing the separator can be on PATH through a safe alias.
    // Keep that absolute spelling so joining the entries cannot split its name.
    const directory = canonical.includes(delimiter)
      ? isAbsolute(entry)
        ? entry
        : `${process.cwd()}${sep}${entry}`
      : canonical;
    if (directory.includes(delimiter) || isProtected(directory)) continue;
    if (directory !== canonical && (await resolveAlias(directory)) === null)
      continue;
    entries.set(directory, canonical);
  }
  return entries;
}

// Check every search directory, even after selecting an executable. A later
// link into the checkout can still make the PATH inherited by children unsafe.
export async function findExecutable(
  candidate: string,
  entries: ReadonlyMap<string, string>,
  isProtected: (path: string) => boolean,
  resolveAlias: ResolveAlias,
  options: {
    allows?: (path: string) => boolean;
    launcher?: "local" | "hosted";
    campaign?: boolean;
  } = {},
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
  const { allows, launcher, campaign } = options;
  const names = [...primary];
  if (launcher) {
    for (const suffix of suffixes) names.push("node" + suffix);
    if (launcher === "hosted" && !windows) names.push("dirname");
  }
  if (campaign && windows && candidate === "git") {
    if (!launcher) names.push("node.exe");
    names.push("rg.exe", "rg.com");
  }
  let executable: string | null = null;
  const safe = new Set(entries.keys());
  for (const entry of pathLike ? [""] : entries.keys()) {
    let selected: string | undefined;
    // PATH lookup traverses links before "..". join() would collapse it first.
    const prefix = entry && !entry.endsWith(sep) ? entry + sep : entry;
    for (const name of names) {
      const file = pathLike && windows ? resolve(name) : prefix + name;
      const blocked = allows?.(file) === false;
      if (blocked && !pathLike) {
        safe.delete(entry);
        continue;
      }
      const canonical = await toolRealpath(
        file,
        allows ? undefined : resolveAlias,
      );
      if (canonical === undefined) continue;
      const parent = pathLike ? await toolRealpath(dirname(file)) : undefined;
      if (pathLike && !parent) continue;
      const invocation = parent ? join(parent, basename(file)) : file;
      const unsafe =
        canonical === null ||
        isProtected(canonical) ||
        (blocked && allows?.(canonical) === false);
      const unsafeAlias =
        !allows &&
        invocation !== canonical &&
        (await resolveAlias(invocation)) === null;
      if (unsafe || unsafeAlias) {
        if (parent) {
          for (const [alias, target] of entries)
            if (target === parent) safe.delete(alias);
        } else safe.delete(entry);
        if (unsafe || !pathLike) continue;
      }
      if (selected || executable || !primary.includes(name)) continue;
      if (
        windows &&
        (!/\.(exe|com)$/iu.test(name) || /\.(bat|cmd)$/iu.test(canonical))
      )
        continue;
      try {
        await access(canonical, windows ? constants.F_OK : constants.X_OK);
        if (!(await stat(canonical)).isFile()) continue;
        // Preserve virtualenv launchers unless the alias is inside a checkout.
        selected =
          pathLike &&
          (blocked ||
            unsafeAlias ||
            isProtected(file) ||
            isProtected(invocation))
            ? canonical
            : invocation;
      } catch {
        continue;
      }
    }
    // Hosted helpers use PATH, so all sibling names must pass before
    // selecting Git. Local launches can pin a trusted executable directly.
    if (selected && (launcher !== "hosted" || safe.has(entry)))
      executable = selected;
  }
  return { executable, path: [...safe].join(delimiter) };
}
