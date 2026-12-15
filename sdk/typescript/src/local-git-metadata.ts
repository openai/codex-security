import { isUtf8 } from "node:buffer";
import { lstat, realpath, stat } from "node:fs/promises";
import { isAbsolute, join, resolve, sep } from "node:path";
import { environmentEntry } from "./auth.js";
import { abortReason } from "./errors.js";
import { canonicalConfigPath } from "./runtime.js";
import {
  abortable,
  gitMarkerRoot,
  gitProtectionRoots,
  isGitHead,
  nullIfMissingPath,
  pathAncestors,
  readGitPointer,
} from "./targets.js";

function readIfPresent<T>(read: () => Promise<T>, signal?: AbortSignal) {
  return abortable(() => read().catch(nullIfMissingPath), signal);
}

async function bareMetadataRoots(
  repository: string,
  signal?: AbortSignal,
): Promise<string[]> {
  const roots: string[] = [];
  for (const directory of pathAncestors(repository)) {
    signal?.throwIfAborted();
    const entry = (name: string) =>
      readIfPresent(() => lstat(join(directory, name)), signal);
    // Git also discovers bare repositories and linked metadata without .git.
    const head = await entry("HEAD");
    if (!head?.isFile() && !head?.isSymbolicLink()) continue;
    const common = await entry("commondir");
    if (
      common &&
      !common.isFile() &&
      !(await isGitHead(directory, head, signal))
    )
      continue;
    if (common || ((await entry("objects")) && (await entry("refs"))))
      roots.push(directory);
  }
  return roots;
}

// Keep raw POSIX bytes through both the gitdir and commondir lookups.
// A moved worktree may retain a non-UTF-8 administrative directory even
// when its current checkout and shared repository have UTF-8 paths.
type MetadataPath = string | Buffer;

async function metadataRealpath(path: MetadataPath) {
  if (process.platform === "win32") return realpath(path);
  return realpath(path, { encoding: "buffer" });
}

export function metadataChild(directory: MetadataPath, name: MetadataPath) {
  return process.platform === "win32"
    ? join(directory.toString(), name.toString())
    : Buffer.concat([
        Buffer.from(directory),
        Buffer.from("/"),
        Buffer.from(name),
      ]);
}

async function metadataPointer(
  directory: MetadataPath,
  pointer: ".git" | "commondir",
  context: { directory: string; environment: NodeJS.ProcessEnv },
  signal?: AbortSignal,
): Promise<MetadataPath | null> {
  const path = metadataChild(directory, pointer);
  const prefix = pointer === ".git" ? "gitdir: " : "";
  const windows = process.platform === "win32";
  const text = await readIfPresent(
    () => readGitPointer(path, signal, windows ? "utf8" : "latin1"),
    signal,
  );
  if (!text || !text.startsWith(prefix)) return null;
  const payload = text.slice(prefix.length).replace(/[\r\n]+$/u, "");
  if (prefix !== "" && payload.length === 0) return null;
  // Git checks emptiness before consuming the path as a NUL-terminated string.
  const value = payload.split("\0", 1)[0]!;
  // Preserve filesystem traversal through links before '..'.
  if (!windows) {
    const bytes = Buffer.from(value, "latin1");
    const target = isAbsolute(value) ? bytes : metadataChild(directory, bytes);
    return readIfPresent(() => metadataRealpath(target), signal);
  }
  let target = `${directory}${sep}${value}`;
  const drive = /^[A-Za-z]:(?![\\/])/u.exec(value)?.[0].toUpperCase();
  if (drive !== undefined) {
    const base =
      context.directory.slice(0, 2).toUpperCase() === drive
        ? context.directory
        : environmentEntry(context.environment, `=${drive}`) || `${drive}\\`;
    target = resolve(base, value.slice(2));
  } else if (isAbsolute(value)) target = resolve(context.directory, value);
  return await readIfPresent(() => metadataRealpath(target), signal);
}

async function metadataStorage(
  directory: MetadataPath,
  context: { directory: string; environment: NodeJS.ProcessEnv },
  signal?: AbortSignal,
): Promise<MetadataPath | null> {
  const head = await readIfPresent(
    () => lstat(metadataChild(directory, "HEAD")),
    signal,
  );
  if (!head || (!head.isFile() && !head.isSymbolicLink())) return null;
  const commonMarker = metadataChild(directory, "commondir");
  const hasCommon = await readIfPresent(() => lstat(commonMarker), signal);
  if (hasCommon?.isDirectory()) return null;
  const storage = hasCommon
    ? await metadataPointer(directory, "commondir", context, signal)
    : directory;
  if (storage === null) return null;
  for (const name of ["objects", "refs"]) {
    const metadata = await readIfPresent(
      () => stat(metadataChild(storage, name)),
      signal,
    );
    if (!metadata?.isDirectory()) return null;
  }
  return storage;
}

export async function localGitProtectionRoots(
  repository: string,
  environment: NodeJS.ProcessEnv,
  signal?: AbortSignal,
  requestedPaths: readonly string[] = [],
): Promise<string[]> {
  const roots = new Set(
    await abortable(() => gitProtectionRoots(repository, signal), signal),
  );
  const canonical = (path: string) =>
    abortable(() => canonicalConfigPath(path), signal);
  const context = { directory: await canonical(repository), environment };
  function addMetadata(path: MetadataPath) {
    if (typeof path === "string" || isUtf8(path)) roots.add(path.toString());
  }
  async function protectStorage(directory: MetadataPath, root: string) {
    const storage = await metadataStorage(directory, context, signal);
    if (storage === null) return;
    addMetadata(directory);
    addMetadata(storage);
    if (process.platform === "win32" && root !== context.directory) {
      // Git rereads commondir after changing to the discovered repository root.
      const config = { directory: await canonical(root), environment };
      const selected = await metadataStorage(directory, config, signal);
      if (selected !== null) addMetadata(selected);
    }
  }
  const paths = new Set([
    resolve(repository),
    context.directory,
    ...requestedPaths,
  ]);
  for (const path of paths) {
    for (const root of await bareMetadataRoots(path, signal)) {
      roots.add(root);
      await protectStorage(root, root);
    }
    for (const directory of pathAncestors(path)) {
      signal?.throwIfAborted();
      const marker = join(directory, ".git");
      const metadata = await readIfPresent(() => stat(marker), signal);
      if (metadata !== null) {
        roots.add(directory);
        const gitDirectory = metadata.isDirectory()
          ? await abortable(() => metadataRealpath(marker), signal)
          : await metadataPointer(directory, ".git", context, signal);
        if (gitDirectory !== null)
          await protectStorage(gitDirectory, directory);
      }
    }
  }
  for (const root of [...roots]) roots.add(await canonical(root));
  return [...roots];
}

/** Discover Git metadata for the selection, then for the current working directory. */
export async function commandGitProtectionRoots(
  repository: string,
  environment: NodeJS.ProcessEnv,
  signal?: AbortSignal,
  {
    cwd = process.cwd(),
    requestedPaths,
  }: {
    cwd?: string;
    requestedPaths?: readonly string[];
  } = {},
): Promise<string[]> {
  const roots = await localGitProtectionRoots(
    repository,
    environment,
    signal,
    requestedPaths,
  );
  if (signal?.aborted) throw abortReason(signal);
  if (cwd !== repository)
    roots.push(...(await localGitProtectionRoots(cwd, environment, signal)));
  return roots;
}

export async function hasGitMetadata(
  repository: string,
  signal?: AbortSignal,
): Promise<boolean> {
  return (
    (await abortable(
      () => gitMarkerRoot(repository, signal, "nearest"),
      signal,
    )) !== null || (await bareMetadataRoots(repository, signal)).length !== 0
  );
}
