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
  walkGitMarkers,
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

// Git metadata paths use raw POSIX filename bytes. Use one code unit per byte
// for path operations until every pointer (including commondir and gitdir) resolves.
const encoding = process.platform === "win32" ? "utf8" : "latin1";
const gitPath = (path: string) => Buffer.from(path).toString(encoding);
const pathBytes = (path: string) => Buffer.from(path, encoding);
const realGitPath = (path: string) => realpath(pathBytes(path), encoding);

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const sourcePath = (path: string) => utf8.decode(pathBytes(path));

interface MetadataContext {
  directory: string;
  environment: NodeJS.ProcessEnv;
  signal?: AbortSignal;
  fetchSources?: Set<string>;
}

async function metadataPointer(
  path: string,
  prefix: string,
  context: MetadataContext,
): Promise<string | null> {
  const { signal, fetchSources } = context;
  const file = pathBytes(path);
  const metadata = await readIfPresent(() => stat(file), signal);
  if (!metadata?.isFile()) return null;
  const text = await abortable(() => readFile(file, encoding), signal);
  if (!text.startsWith(prefix) || (prefix === "" && text.length === 0))
    return null;
  const payload = text.slice(prefix.length).replace(/[\r\n]+$/u, "");
  if (prefix !== "" && payload.length === 0) return null;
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
  const resolved = await readIfPresent(() => realGitPath(target), signal);
  if (fetchSources && resolved && resolved !== target) {
    // A linked .git marker can name a worktree outside the canonical storage.
    const parent = await readIfPresent(
      () => realGitPath(dirname(target)),
      signal,
    );
    const root =
      parent && (await walkGitMarkers(parent, signal, "outermost", encoding));
    if (root) fetchSources.add(root);
  }
  return resolved;
}

async function metadataStorage(
  directory: string,
  context: MetadataContext,
): Promise<string | null> {
  const { signal, fetchSources } = context;
  if (!(await readIfPresent(() => hasHead(directory, !!fetchSources), signal)))
    return null;
  const commonMarker = join(directory, "commondir");
  const hasCommon = await readIfPresent(
    () => lstat(pathBytes(commonMarker)),
    signal,
  );
  const storage = hasCommon
    ? await metadataPointer(commonMarker, "", context)
    : directory;
  if (storage === null) return null;
  for (const name of ["objects", "refs"]) {
    const path = pathBytes(join(storage, name));
    if (fetchSources) {
      // Git checks search access here, including repositories with packed refs.
      await abortable(() => access(path, constants.X_OK), signal);
    } else if (
      !(await readIfPresent(() => stat(path), signal))?.isDirectory()
    ) {
      return null;
    }
  }
  return storage;
}

async function hasHead(directory: string, validate: boolean) {
  const head = pathBytes(join(directory, "HEAD"));
  const entry = await lstat(head);
  if (!entry.isFile() && !entry.isSymbolicLink()) return false;
  if (!validate) return true;
  // Local fetch validates HEAD before following the commondir pointer.
  if (entry.isSymbolicLink()) {
    const target = await readlink(head);
    return target.startsWith("refs/") || target.startsWith(`refs${sep}`);
  }
  // Git's validate_headref inspects the first 255 bytes.
  const header = Buffer.alloc(255);
  const file = await open(head, "r");
  await file.read(header).finally(() => file.close());
  return /^(?:ref:[ \t\r\n]*refs\/|[0-9a-fA-F]{40})/u.test(header.toString());
}

/** Find the worktrees a local fetch can select before choosing a host Git. */
export async function localFetchProtectionRoots(
  repository: string,
  signal?: AbortSignal,
): Promise<string[]> {
  const requested = gitPath(repository);
  const sources = new Set([requested]);
  const context = {
    directory: process.cwd(),
    environment: process.env,
    signal,
    fetchSources: sources,
  };
  // Git's enter_repo tries each spelling with and without a worktree marker.
  const candidates = [requested, `${requested}.git`].flatMap((source) => [
    { source, path: `${source}${sep}.git` },
    { source, path: source },
  ]);
  for (const { source, path } of candidates) {
    try {
      const entry = await abortable(() => stat(pathBytes(path)), signal);
      if (path !== source) sources.add(source);
      // Match Git's gitfile size bound, including for a local bundle source.
      if (entry.isFile() && entry.size > 1024 * 1024) break;
      const directory = entry.isDirectory()
        ? await abortable(() => realGitPath(path), signal)
        : await metadataPointer(path, "gitdir: ", context);
      const storage = directory && (await metadataStorage(directory, context));
      if (!directory || !storage) {
        // A regular file stops Git's search even if it is an invalid gitfile.
        if (entry.isFile()) break;
        continue;
      }
      sources.add(source);
      // Standard worktree administration lives inside the protected common
      // directory and can itself have a non-UTF-8 filename.
      if (directory !== path && !directory.startsWith(`${storage}${sep}`))
        sources.add(directory);
      if (storage !== directory) {
        sources.add(storage);
        const gitdir = join(directory, "gitdir");
        const marker = await metadataPointer(gitdir, "", context);
        if (marker !== null) sources.add(dirname(marker));
      }
      break;
    } catch (error) {
      signal?.throwIfAborted();
      if (!unavailableGitMarkerPath(error, "outermost")) throw error;
    }
  }
  const paths = [...sources].map(sourcePath);
  const roots = await Promise.all(
    paths.map((path) => gitProtectionRoots(path, signal)),
  );
  return [...new Set([...paths, ...roots.flat()])];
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
  const context = {
    directory: await canonical(repository),
    environment,
    signal,
  };
  async function protectStorage(directory: string, root: string) {
    const storage = await metadataStorage(directory, context);
    if (storage === null) return;
    roots
      .add(pathBytes(directory).toString())
      .add(pathBytes(storage).toString());
    if (process.platform === "win32" && root !== context.directory) {
      // Git rereads commondir after changing to the discovered repository root.
      const config = { ...context, directory: await canonical(root) };
      const selected = await metadataStorage(directory, config);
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
      await protectStorage(gitPath(root), root);
    }
    for (const directory of pathAncestors(path)) {
      signal?.throwIfAborted();
      const marker = join(directory, ".git");
      const metadata = await readIfPresent(() => stat(marker), signal);
      if (metadata !== null) {
        roots.add(directory);
        const gitDirectory = metadata.isDirectory()
          ? await abortable(() => realpath(marker, encoding), signal)
          : await metadataPointer(gitPath(marker), "gitdir: ", context);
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
