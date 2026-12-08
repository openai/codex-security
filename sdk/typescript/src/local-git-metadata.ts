import { constants } from "node:fs";
import {
  access,
  lstat,
  open,
  readFile,
  readlink,
  realpath,
  stat,
} from "node:fs/promises";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import { environmentEntry } from "./auth.js";
import { abortReason } from "./errors.js";
import { canonicalConfigPath } from "./runtime.js";
import {
  abortable,
  gitMarkerRoot,
  gitProtectionRoots,
  nullIfMissingPath,
  pathAncestors,
  unavailableGitMarkerPath,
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
    if (
      (head?.isFile() || head?.isSymbolicLink()) &&
      ((await entry("commondir")) ||
        ((await entry("objects")) && (await entry("refs"))))
    )
      roots.push(directory);
  }
  return roots;
}

async function metadataPointer(
  path: string,
  prefix: string,
  context: { directory: string; environment: NodeJS.ProcessEnv },
  signal?: AbortSignal,
  fetchSources?: Set<string>,
): Promise<string | null> {
  const metadata = await readIfPresent(() => stat(path), signal);
  if (!metadata?.isFile()) return null;
  // On POSIX, Git follows pointer bytes before resolving links. Keep one
  // character per byte through dirname and NUL handling until realpath.
  const encoding =
    fetchSources && process.platform !== "win32" ? "latin1" : "utf8";
  const text = await abortable(() => readFile(path, encoding), signal);
  if (!text.startsWith(prefix) || (prefix === "" && text.length === 0))
    return null;
  const payload = text.slice(prefix.length).replace(/[\r\n]+$/u, "");
  if (prefix !== "" && payload.length === 0) return null;
  // Git checks emptiness before consuming the path as a NUL-terminated string.
  const value = payload.split("\0", 1)[0]!;
  // Preserve filesystem traversal through links before '..'.
  const encode = (name: string) => Buffer.from(name).toString(encoding);
  const base = encode(dirname(path));
  let target = isAbsolute(value) ? value : `${base}${sep}${value}`;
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
  const lookup = fetchSources ? fetchRealpath : realpath;
  const canonical = (name: string) =>
    readIfPresent(() => lookup(Buffer.from(name, encoding)), signal);
  const resolved = await canonical(target);
  if (fetchSources && resolved && encode(resolved) !== target) {
    // A linked .git marker can name a worktree outside the canonical storage.
    const parent = await canonical(dirname(target));
    const root = parent && (await gitMarkerRoot(parent, signal, "outermost"));
    if (root) fetchSources.add(root);
  }
  return resolved;
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

async function fetchRealpath(path: string | Buffer): Promise<string> {
  return utf8.decode(await realpath(path, { encoding: "buffer" }));
}

async function metadataStorage(
  directory: string,
  context: { directory: string; environment: NodeJS.ProcessEnv },
  signal?: AbortSignal,
  fetchSources?: Set<string>,
): Promise<string | null> {
  const head = await readIfPresent(
    () => lstat(join(directory, "HEAD")),
    signal,
  );
  if (!head || (!head.isFile() && !head.isSymbolicLink())) return null;
  const commonMarker = join(directory, "commondir");
  const hasCommon = await readIfPresent(() => lstat(commonMarker), signal);
  const storage = hasCommon
    ? await metadataPointer(commonMarker, "", context, signal, fetchSources)
    : directory;
  if (storage === null) return null;
  for (const name of ["objects", "refs"]) {
    if (fetchSources) {
      // Git checks search access here, including repositories with packed refs.
      await abortable(
        () => access(join(storage, name), constants.X_OK),
        signal,
      );
      continue;
    }
    const metadata = await readIfPresent(
      () => stat(join(storage, name)),
      signal,
    );
    if (!metadata?.isDirectory()) return null;
  }
  return storage;
}

/** Confirm Git will select this directory before ignoring later fetch candidates. */
async function hasFetchHead(directory: string) {
  const head = join(directory, "HEAD");
  if ((await lstat(head)).isSymbolicLink())
    return (await readlink(head)).startsWith("refs/");
  const file = await open(head, "r");
  try {
    // Git's validate_headref inspects the first 255 bytes.
    const header = Buffer.alloc(255);
    await file.read(header);
    return /^(?:ref:[ \t\r\n]*refs\/|[0-9a-fA-F]{40})/u.test(header.toString());
  } finally {
    await file.close();
  }
}

/** Find the worktrees a local fetch can select before choosing a host Git. */
export async function localFetchProtectionRoots(
  repository: string,
  signal?: AbortSignal,
): Promise<string[]> {
  const sources = new Set([repository]);
  const context = { directory: process.cwd(), environment: process.env };
  // Git's enter_repo tries each spelling with and without a worktree marker.
  const candidates = [repository, `${repository}.git`].flatMap((source) => [
    { source, path: `${source}${sep}.git` },
    { source, path: source },
  ]);
  for (const { source, path } of candidates) {
    try {
      const entry = await abortable(() => stat(path), signal);
      if (path !== source) sources.add(source);
      // Match Git's gitfile size bound, including for a local bundle source.
      if (entry.isFile() && entry.size > 1024 * 1024) break;
      const directory = entry.isDirectory()
        ? await abortable(() => fetchRealpath(path), signal)
        : await metadataPointer(path, "gitdir: ", context, signal, sources);
      const storage =
        directory &&
        (await metadataStorage(directory, context, signal, sources));
      if (!directory || !storage) {
        // A regular file stops Git's search even if it is an invalid gitfile.
        if (entry.isFile()) break;
        continue;
      }
      sources.add(source);
      if (directory !== path) sources.add(directory);
      if (storage !== directory) {
        sources.add(storage);
        const marker = await metadataPointer(
          join(directory, "gitdir"),
          "",
          context,
          signal,
          sources,
        );
        if (marker !== null) sources.add(dirname(marker));
      }
      if (
        entry.isFile() ||
        (await abortable(() => hasFetchHead(directory), signal))
      )
        break;
    } catch (error) {
      signal?.throwIfAborted();
      if (!unavailableGitMarkerPath(error, "outermost")) throw error;
    }
  }
  const roots = await Promise.all(
    [...sources].map((source) => gitProtectionRoots(source, signal)),
  );
  return [...sources, ...roots.flat()];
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
