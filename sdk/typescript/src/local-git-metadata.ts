import { isUtf8 } from "node:buffer";
import { constants } from "node:fs";
import {
  access,
  lstat,
  readdir,
  readFile,
  realpath,
  stat,
} from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { environmentEntry } from "./auth.js";
import { throwIfAborted } from "./errors.js";
import { canonicalConfigPath } from "./runtime.js";
import {
  abortable,
  gitMarkerRoot,
  gitProtectionRoots,
  isGitHead,
  nullIfMissingPath,
  pathAncestors,
  readGitPointer,
  resolveTargetPath,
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
    if (!head?.isFile() && !head?.isSymbolicLink()) continue;
    const common = await entry("commondir");
    if (
      common &&
      !common.isFile() &&
      !(await isGitHead(join(directory, "HEAD"), head, signal))
    )
      continue;
    if (common || ((await entry("objects")) && (await entry("refs"))))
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

const markerPaths = { encode: pathBytes, resolve: realGitPath };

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
  const text = await readIfPresent(
    () => readGitPointer(pathBytes(path), signal, encoding),
    signal,
  );
  if (!text || !text.startsWith(prefix)) return null;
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
  // read_gitfile_gently validates the literal target before resolving it.
  if (fetchSources && prefix) return target;
  const resolved = await readIfPresent(() => realGitPath(target), signal);
  if (resolved !== null && resolved !== target) fetchSources?.add(target);
  return resolved;
}

async function metadataStorage(
  directory: string,
  context: MetadataContext,
): Promise<string | null> {
  const { signal, fetchSources } = context;
  const path = pathBytes(`${directory}${sep}HEAD`);
  const head = await readIfPresent(() => lstat(path), signal);
  if (!head?.isFile() && !head?.isSymbolicLink()) return null;
  if (fetchSources && !(await isGitHead(path, head, signal))) return null;
  const commonMarker = `${directory}${sep}commondir`;
  const hasCommon = await readIfPresent(
    () => lstat(pathBytes(commonMarker)),
    signal,
  );
  if (hasCommon?.isDirectory()) return null;
  const storage = hasCommon
    ? await metadataPointer(commonMarker, "", context)
    : directory;
  if (storage === null) return null;
  for (const name of ["objects", "refs"]) {
    const child = `${storage}${sep}${name}`;
    const path = pathBytes(child);
    if (fetchSources) {
      // Git checks search access here, including repositories with packed refs.
      await abortable(() => access(path, constants.X_OK), signal);
      // The shared Git directory may link to storage outside its own tree.
      if ((await abortable(() => lstat(path), signal)).isSymbolicLink())
        fetchSources.add(await abortable(() => realGitPath(child), signal));
    } else if (
      !(await readIfPresent(() => stat(path), signal))?.isDirectory()
    ) {
      return null;
    }
  }
  return storage;
}

/** Find the worktrees a local fetch can select before choosing a host Git. */
export async function localFetchProtectionRoots(
  repository: string,
  signal?: AbortSignal,
) {
  const requested = gitPath(repository);
  let sources = new Set([requested]);
  // Git's enter_repo tries each spelling with and without a worktree marker.
  const candidates = [requested, `${requested}.git`].flatMap((source) => [
    { source, path: `${source}${sep}.git` },
    { source, path: source },
  ]);
  for (const { source, path } of candidates) {
    try {
      const entry = await abortable(() => stat(pathBytes(path)), signal);
      if (!entry.isDirectory() && !entry.isFile()) continue;
      if (path !== source) sources.add(source);
      // Match Git's gitfile size bound, including for a local bundle source.
      if (entry.isFile() && entry.size > 1024 * 1024) break;
      // Discard aliases from rejected candidates. A stale commondir may point
      // to an unrelated host directory containing the real Git executable.
      const context = {
        directory: process.cwd(),
        environment: process.env,
        signal,
        fetchSources: new Set([requested, source]),
      };
      const directory = entry.isDirectory()
        ? path
        : await metadataPointer(path, "gitdir: ", context);
      const storage = directory && (await metadataStorage(directory, context));
      if (!directory || !storage) {
        // A regular file stops Git's search even if it is an invalid gitfile.
        if (entry.isFile()) break;
        continue;
      }
      // Bare repositories can have an alias and no enclosing .git marker.
      const admin = await abortable(() => realGitPath(directory), signal);
      sources = context.fetchSources.add(directory).add(admin).add(storage);
      if (storage !== directory) {
        const marker = await metadataPointer(
          join(admin, "gitdir"),
          "",
          context,
        );
        if (marker !== null) sources.add(dirname(marker));
      }
      break;
    } catch (error) {
      signal?.throwIfAborted();
      if (!unavailableGitMarkerPath(error, "outermost")) throw error;
    }
  }
  const roots = await Promise.all(
    [...sources].map((source) =>
      gitProtectionRoots(source, signal, false, markerPaths),
    ),
  );
  return [...new Set([...sources, ...roots.flat()])].map(pathBytes);
}

// Git can block opening a named pipe before even the first rev-parse.
async function hasConfig(path: Buffer) {
  const entry = await stat(path).catch(nullIfMissingPath);
  if (!entry) return false;
  if (!entry.isFile())
    throw new Error(`Expected a regular Git configuration file: ${path}`);
  return true;
}

/** core.worktree can place a checkout outside the directory containing its .git marker. */
export async function configuredWorktrees(
  commonDirectory: string,
  environment: NodeJS.ProcessEnv,
  git: (args: string[], input?: Buffer) => Promise<string>,
) {
  // Repository discovery reads these settings directly, without includes.
  // Preserve the file context unless the name cannot be passed in argv.
  async function config(path: string, fallback: string, ...args: string[]) {
    const file = pathBytes(path);
    if (!(await hasConfig(file))) return fallback;
    const input = isUtf8(file) ? undefined : await readFile(file);
    const source = [
      "config",
      "--no-includes",
      "--file",
      input ? "-" : file.toString(),
    ];
    return git([...source, "--default", fallback, ...args], input);
  }
  const common = gitPath(commonDirectory);
  const file = join(common, "config");
  const shared = await config(file, "", "core.worktree");
  const separate =
    (await config(file, "false", "--bool", "extensions.worktreeConfig")) ===
    "true";
  const roots: string[] = [];
  async function add(admin: string) {
    const value = separate
      ? await config(join(admin, "config.worktree"), shared, "core.worktree")
      : shared;
    if (!value) return;
    const root = await realpath(
      pathBytes(resolveTargetPath(gitPath(value), admin)),
    ).catch(nullIfMissingPath);
    if (root) roots.push(root);
  }
  await add(common);
  if (separate) {
    const linked = join(common, "worktrees");
    const names = await readdir(pathBytes(linked), { encoding }).catch(
      nullIfMissingPath,
    );
    for (const name of names ?? []) {
      const admin = join(linked, name);
      // Ignore archived configuration without a worktree registration.
      const storage = await metadataStorage(admin, {
        directory: admin,
        environment,
      });
      if (storage && relative(common, storage) === "") await add(admin);
    }
  }
  return roots;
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
  const context = {
    directory: await canonical(repository),
    environment,
    signal,
  };
  async function protectStorage(directory: string, root: string) {
    const storage = await metadataStorage(directory, context);
    if (storage === null) return;
    if (checkConfig) {
      await hasConfig(pathBytes(join(storage, "config")));
      await hasConfig(pathBytes(join(directory, "config.worktree")));
    }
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
  { cwd = process.cwd(), ...selection }: GitSelection & { cwd?: string } = {},
): Promise<string[]> {
  const roots = await localGitProtectionRoots(
    repository,
    environment,
    signal,
    selection,
  );
  throwIfAborted(signal);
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
