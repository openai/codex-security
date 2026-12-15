import { isUtf8 } from "node:buffer";
import { lstat, readdir, readFile, realpath, stat } from "node:fs/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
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
  readTrustedGit,
} from "./targets.js";
import type { TrustedExecutable } from "./trusted-executable.js";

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

function metadataChild(directory: MetadataPath, name: MetadataPath) {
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

// Opening a named pipe for reading can block both Node and Git.
async function hasConfig(path: MetadataPath) {
  const entry = await stat(path).catch(nullIfMissingPath);
  if (!entry) return false;
  if (!entry.isFile())
    throw new Error(`Expected a regular Git configuration file: ${path}`);
  return true;
}

/** Find checkouts redirected away from their .git markers, including offline markers. */
export async function configuredWorktrees(
  git: TrustedExecutable,
  repository: string,
  common: string,
) {
  // Git reads these settings directly, without following includes.
  // An explicit file also prevents GIT_CONFIG from redirecting the lookup.
  async function getConfig(
    path: MetadataPath,
    key: string,
    fallback = "",
    ...options: string[]
  ) {
    if (!(await hasConfig(path))) return fallback;
    // Only an admin name that cannot be passed in argv needs stdin.
    const input =
      Buffer.isBuffer(path) && !isUtf8(path) ? await readFile(path) : undefined;
    const file = input ? "-" : path.toString();
    const source = ["config", "--no-includes", "--file", file];
    return readTrustedGit(
      git,
      repository,
      [...source, ...options, "--default", fallback, "--get", key],
      { input },
    );
  }
  const config = join(common, "config");
  const shared = await getConfig(config, "core.worktree");
  const separate =
    (await getConfig(
      config,
      "extensions.worktreeConfig",
      "false",
      "--bool",
    )) === "true";
  const paths: string[] = [];
  async function add(admin: MetadataPath) {
    const value = separate
      ? await getConfig(
          metadataChild(admin, "config.worktree"),
          "core.worktree",
          shared,
        )
      : shared;
    if (!value) return;
    const path = isAbsolute(value) ? value : metadataChild(admin, value);
    const root = await realpath(path).catch(nullIfMissingPath);
    if (root) paths.push(root);
  }
  await add(common);
  if (separate) {
    const linked = join(common, "worktrees");
    const names = await readdir(linked, { encoding: "buffer" }).catch(
      nullIfMissingPath,
    );
    for (const name of names ?? []) {
      const admin = metadataChild(linked, name);
      // Backups may contain a config without being a usable worktree.
      const storage = await metadataStorage(admin, {
        directory: admin.toString(),
        environment: git.environment,
      });
      if (storage && relative(common, storage.toString()) === "")
        await add(admin);
    }
  }
  return paths;
}

interface GitSelection {
  requestedPaths?: readonly string[];
  checkConfig?: boolean;
}

export async function localGitProtectionRoots(
  repository: string,
  environment: NodeJS.ProcessEnv,
  signal?: AbortSignal,
  { requestedPaths = [], checkConfig }: GitSelection = {},
): Promise<string[]> {
  const roots = new Set(
    await abortable(() => gitProtectionRoots(repository, signal), signal),
  );
  const canonical = (path: string) =>
    abortable(() => canonicalConfigPath(path), signal);
  const context = { directory: await canonical(repository), environment };
  async function protectStorage(directory: MetadataPath, root: string) {
    const storage = await metadataStorage(directory, context, signal);
    if (storage === null) return;
    // Git opens the selected checkout's config on the first rev-parse.
    if (checkConfig) {
      await hasConfig(metadataChild(storage, "config"));
      await hasConfig(metadataChild(directory, "config.worktree"));
    }
    // PATH lookup compares decoded realpaths. Keep that spelling protected
    // even when the native directory name contains invalid UTF-8.
    roots.add(directory.toString()).add(storage.toString());
    if (process.platform === "win32" && root !== context.directory) {
      // Git rereads commondir after changing to the discovered repository root.
      const config = { directory: await canonical(root), environment };
      const selected = await metadataStorage(directory, config, signal);
      if (selected !== null) roots.add(selected.toString());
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
  { cwd = process.cwd(), ...selection }: GitSelection & { cwd?: string } = {},
): Promise<string[]> {
  const roots = await localGitProtectionRoots(
    repository,
    environment,
    signal,
    selection,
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
