import { constants } from "node:fs";
import { lstat, open, realpath, stat } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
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

// Fall back to Git for large, special or changing metadata.
async function readStartupMetadata(path: string, size: number) {
  if (size > 1024 * 1024) return null;
  const file = await open(
    path,
    constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
  );
  try {
    if (!(await file.stat()).isFile()) return null;
    const buffer = Buffer.alloc(size + 1);
    const { bytesRead } = await file.read(buffer, 0, buffer.length, 0);
    return bytesRead === size ? buffer.subarray(0, size) : null;
  } finally {
    await file.close();
  }
}

interface MetadataContext {
  directory: string;
  environment: NodeJS.ProcessEnv;
  startup?: boolean;
}

async function metadataPointer(
  path: string,
  prefix: string,
  context: MetadataContext,
  signal?: AbortSignal,
): Promise<string | null> {
  let text: string | null | undefined;
  if (context.startup) {
    const metadata = await readIfPresent(() => lstat(path), signal);
    if (!metadata?.isFile()) return null;
    text = (await readStartupMetadata(path, metadata.size))?.toString("utf8");
  } else {
    text = await readIfPresent(() => readGitPointer(path, signal), signal);
  }
  if (!text || !text.startsWith(prefix)) return null;
  const payload = text.slice(prefix.length).replace(/[\r\n]+$/u, "");
  if (prefix !== "" && payload.length === 0) return null;
  if (
    context.startup &&
    (/[\u0000\ufffd]/u.test(payload) ||
      (process.platform === "win32" &&
        /^(?:[a-z]:(?![\\/])|[\\/](?![\\/]))/iu.test(payload)))
  )
    return null;
  // Git checks emptiness before consuming the path as a NUL-terminated string.
  const value = payload.split("\0", 1)[0]!;
  // Preserve filesystem traversal through links before '..'.
  let target = isAbsolute(value) ? value : `${dirname(path)}${sep}${value}`;
  if (process.platform === "win32") {
    const drive = /^[A-Za-z]:(?![\\/])/u.exec(value)?.[0].toUpperCase();
    if (drive !== undefined) {
      const directory =
        context.directory.slice(0, 2).toUpperCase() === drive
          ? context.directory
          : environmentEntry(context.environment, `=${drive}`) || `${drive}\\`;
      target = resolve(directory, value.slice(2));
    } else if (isAbsolute(value)) target = resolve(context.directory, value);
  }
  return await readIfPresent(() => realpath(target), signal);
}

async function metadataStorage(
  directory: string,
  context: MetadataContext,
  signal?: AbortSignal,
): Promise<string | null> {
  const head = await readIfPresent(
    () => lstat(join(directory, "HEAD")),
    signal,
  );
  if (!head || (!head.isFile() && !head.isSymbolicLink())) return null;
  const commonMarker = join(directory, "commondir");
  const hasCommon = await readIfPresent(() => lstat(commonMarker), signal);
  if (hasCommon?.isDirectory()) return null;
  const storage = hasCommon
    ? await metadataPointer(commonMarker, "", context, signal)
    : directory;
  if (storage === null) return null;
  for (const name of ["objects", "refs"]) {
    const metadata = await readIfPresent(
      () => stat(join(storage, name)),
      signal,
    );
    if (!metadata?.isDirectory()) return null;
  }
  return storage;
}

// Before running a PATH-selected Git launcher, establish whether normal
// marker discovery is sufficient. Git setup reads core.worktree directly
// from the common config and optional per-worktree config without includes.
export async function needsNativeWorktreeDiscovery(
  directory: string,
  environment: NodeJS.ProcessEnv,
): Promise<boolean> {
  for (const key of ["GIT_DIR", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"])
    if (environmentEntry(environment, key) !== undefined) return true;
  try {
    const cwd = await realpath(directory);
    if ((await bareMetadataRoots(cwd)).length) return true;
    const root = await gitMarkerRoot(cwd, undefined, "nearest");
    if (!root) return false;
    if (root !== (await gitMarkerRoot(cwd, undefined, "outermost")))
      return true;
    const context = { directory: cwd, environment, startup: true };
    const marker = join(root, ".git");
    const gitdir = (await stat(marker)).isDirectory()
      ? await realpath(marker)
      : await metadataPointer(marker, "gitdir: ", context);
    if (!gitdir) return true;
    const common = await metadataStorage(gitdir, context);
    if (!common) return true;
    for (const file of [
      join(common, "config"),
      join(gitdir, "config.worktree"),
    ]) {
      const metadata = await readIfPresent(() => stat(file));
      if (!metadata) continue;
      if (!metadata.isFile()) return true;
      // A Git key is an unescaped ASCII token. Leave its value grammar to Git.
      const content = await readStartupMetadata(file, metadata.size);
      if (
        !content ||
        content.includes(0) ||
        /\bworktree\s*=/i.test(content.toString("latin1"))
      )
        return true;
    }
    return false;
  } catch {
    return true;
  }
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
  async function protectStorage(directory: string, root: string) {
    const storage = await metadataStorage(directory, context, signal);
    if (storage === null) return;
    roots.add(directory).add(storage);
    if (process.platform === "win32" && root !== context.directory) {
      // Git rereads commondir after changing to the discovered repository root.
      const config = { directory: await canonical(root), environment };
      const selected = await metadataStorage(directory, config, signal);
      if (selected !== null) roots.add(selected);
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
          ? await abortable(() => realpath(marker), signal)
          : await metadataPointer(marker, "gitdir: ", context, signal);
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
