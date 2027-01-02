import { nodeErrorCode } from "./record.js";
import {
  foldExclusion,
  relativeSelection,
  sameExclusionAlias,
  selectedSpelling,
} from "./exclusion-alias.js";
import type { ResolvedTarget } from "./target-schema.js";
import { localToolEnvironment } from "./codex-sdk-environment.js";
import { worktreeConfig } from "./git-worktree.js";
import { normalizedScanRelativePath } from "./contract-values.js";
import { isNonEmptyString } from "./value.js";
import { isUtf8 } from "node:buffer";
import { execFile as execFileCallback } from "node:child_process";
import { constants, realpathSync, type Stats } from "node:fs";
import {
  lstat,
  mkdtemp,
  open,
  readdir,
  readFile,
  readlink,
  realpath,
  rm,
  stat,
} from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  posix,
  relative,
  resolve,
  sep,
} from "node:path";
import { promisify } from "node:util";
import {
  InvalidTargetError,
  abortReason,
  errorMessage,
  throwIfAborted,
} from "./errors.js";
import {
  isWithin,
  relativeWithin,
  resolveTrustedExecutable,
  type TrustedExecutable,
} from "./trusted-executable.js";
import { windowsUnsafePathComponent } from "./windows-path.js";

import type { ScanMode } from "./scan-modes.js";
export type { ScanMode } from "./scan-modes.js";

const execFile = promisify(execFileCallback);

// Keep raw filenames until the caller decides which entries need valid UTF-8.
// Bun drops Dirent metadata in buffer mode, so use lossless Latin-1 on POSIX.
const direntEncoding = process.platform === "win32" ? "utf8" : "latin1";
export function readTargetDirectory(path: string) {
  return process.versions["bun"]
    ? readdir(path, { withFileTypes: true, encoding: direntEncoding })
    : readdir(path, { withFileTypes: true, encoding: "buffer" });
}

export function targetNameBytes(name: string | Buffer): Buffer {
  return typeof name === "string" ? Buffer.from(name, direntEncoding) : name;
}

export const UNSUPPORTED_GIT_ENVIRONMENT: ReadonlySet<string> = new Set([
  "GIT_DIR",
  "GIT_WORK_TREE",
  "GIT_INDEX_FILE",
  "GIT_OBJECT_DIRECTORY",
  "GIT_ALTERNATE_OBJECT_DIRECTORIES",
  "GIT_COMMON_DIR",
  "GIT_REPLACE_REF_BASE",
]);
const GIT_REPOSITORY_ENVIRONMENT = new Set([
  ...UNSUPPORTED_GIT_ENVIRONMENT,
  "GIT_CEILING_DIRECTORIES",
  "GIT_DISCOVERY_ACROSS_FILESYSTEM",
  "GIT_GRAFT_FILE",
  "GIT_IMPLICIT_WORK_TREE",
  "GIT_NAMESPACE",
  "GIT_NO_REPLACE_OBJECTS",
  "GIT_PREFIX",
  "GIT_SHALLOW_FILE",
]);

export type DiffTargetOptions =
  | { kind: "refs"; base: string; head: string }
  | { kind: "working_tree"; base: string; head?: never };

export type DiffTargetKind = DiffTargetOptions["kind"];

/** Git changes selected for a scan. */
export class DiffTarget {
  readonly #brand = "DiffTarget";
  public readonly kind: DiffTargetKind;
  public readonly base: string;
  public readonly head?: string;

  public constructor(options: DiffTargetOptions) {
    void this.#brand;
    this.kind = options.kind;
    this.base = options.base;
    this.head = options.head;
    requireValidDiffTarget(this);
    Object.freeze(this);
  }

  /** Select committed changes between `base` and `head` (default: `HEAD`). */
  public static refs({
    base,
    head = "HEAD",
  }: {
    base: string;
    head?: string;
  }): DiffTarget {
    return new DiffTarget({ kind: "refs", base, head });
  }

  /** Select staged, unstaged, and untracked changes relative to `base` (default: `HEAD`). */
  public static workingTree({
    base = "HEAD",
  }: { base?: string } = {}): DiffTarget {
    return new DiffTarget({ kind: "working_tree", base });
  }
}

function requireValidDiffTarget(target: DiffTarget): void {
  if (target.kind !== "refs" && target.kind !== "working_tree") {
    throw new InvalidTargetError(
      `Unsupported diff target kind: ${String(target.kind)}`,
    );
  }
  if (typeof target.base !== "string" || target.base.length === 0) {
    throw new InvalidTargetError("The diff base ref must be non-empty.");
  }
  if (
    target.kind === "refs" &&
    (typeof target.head !== "string" || target.head.length === 0)
  ) {
    throw new InvalidTargetError(
      "Git diff refs must include a non-empty head ref.",
    );
  }
  if (target.kind === "working_tree" && target.head !== undefined) {
    throw new InvalidTargetError(
      "Working-tree targets cannot specify a head ref.",
    );
  }
}

export type ScanTarget = "repository" | DiffTarget | readonly string[];
export function isPathTarget(
  target: ScanTarget | undefined,
): target is readonly string[] {
  return Array.isArray(target);
}
export type NormalizedTargetKind =
  "repository" | "paths" | "refs" | "working_tree";

export interface NormalizedTarget {
  kind: NormalizedTargetKind;
  paths: readonly string[];
  base?: string;
  head?: string;
  baseRef?: string;
  headRef?: string;
}

/** Exclusions are literal repository-relative names and may be absent in a checkout. */
export function normalizeExcludedPaths(
  values: readonly string[] | undefined,
): string[] {
  if (values === undefined) return [];
  if (!Array.isArray(values))
    throw new InvalidTargetError("Excluded paths must be an array of paths.");
  const paths = new Set<string>();
  for (const value of values) {
    if (
      typeof value !== "string" ||
      !value ||
      !value.isWellFormed() ||
      /[\u0000-\u001f]/u.test(value)
    )
      throw new InvalidTargetError(
        "Excluded paths must be non-empty UTF-8 paths.",
      );
    const path =
      process.platform === "win32" ? value.replaceAll("\\", "/") : value;
    const normalized = normalizedScanRelativePath(path, true);
    // Exclusions also reject Unicode case variants of drive letters.
    if (!normalized || /^[a-z]:/iu.test(normalized))
      throw new InvalidTargetError(
        `Excluded path must be relative to the repository: ${value}`,
      );
    paths.add(normalized);
  }
  return [...paths];
}

export async function normalizeRepository(
  repository: string,
  signal?: AbortSignal,
): Promise<string> {
  const candidate = resolveRepositoryPath(repository);
  requirePortableWindowsRepositoryPath(candidate);
  let resolved: Buffer;
  try {
    resolved = await abortable(
      () => realpath(candidate, { encoding: "buffer" }),
      signal,
    );
    if (!(await abortable(() => lstat(resolved), signal)).isDirectory()) {
      throw new Error("not a directory");
    }
  } catch (error) {
    throwIfAborted(signal);
    throw new InvalidTargetError(
      `Repository is not a directory: ${candidate}`,
      {
        cause: error,
      },
    );
  }
  requireUtf8Path("Repository path", candidate, resolved);
  const canonical = resolved.toString();
  requirePortableWindowsRepositoryPath(canonical);
  return canonical;
}

export function resolveRepositoryPath(
  repository: string,
  directory = process.cwd(),
): string {
  requireUtf8Path("Repository path", repository);
  return resolveTargetPath(expandHome(repository), directory);
}

/** Preserve filesystem resolution of symlink/.. paths on POSIX. */
export function resolveTargetPath(
  value: string,
  directory = process.cwd(),
): string {
  if (sep === "\\") return resolve(directory, value);
  const base = isAbsolute(directory)
    ? directory
    : `${process.cwd()}/${directory}`;
  const absolute = isAbsolute(value) ? value : `${base}/${value}`;
  const parts = absolute
    .split("/")
    .filter((part) => part !== "" && part !== ".");
  return `/${parts.join("/")}`;
}

function requireUtf8Path(
  label: "Repository path" | "Path target",
  value: string,
  resolved?: Buffer,
): void {
  if (resolved === undefined ? !value.isWellFormed() : !isUtf8(resolved)) {
    throw new InvalidTargetError(
      `${label} cannot be represented as UTF-8: ${value}`,
    );
  }
}

function requirePortableWindowsRepositoryPath(path: string): void {
  if (process.platform !== "win32") return;
  const ambiguous = windowsUnsafePathComponent(path);
  if (ambiguous !== undefined) {
    throw new InvalidTargetError(
      `Repository paths must not contain Windows-ambiguous components: ${ambiguous}`,
    );
  }
}

type ReadWorktreeGit = (
  repository: string,
  args: readonly string[],
  signal?: AbortSignal,
) => Promise<string>;

export async function enclosingGitWorktreeRoot(
  ...args: Parameters<typeof inspectGitWorktree>
) {
  return (await inspectGitWorktree(...args))?.root ?? null;
}

/** Strict inspection returns the metadata paths that passed the binding checks. */
export async function inspectGitWorktree(
  repository: string,
  signal?: AbortSignal,
  options: {
    requireIfPresent?: boolean;
    readGit?: ReadWorktreeGit;
    ancestor?: boolean;
  } = {},
) {
  const strict = options.requireIfPresent === true;
  const readGit = options.readGit ?? gitOutput;
  const markerRoot = strict
    ? await gitMarkerRoot(repository, signal, "nearest", options.ancestor)
    : null;
  let canonicalRoot: string;
  try {
    if (strict) {
      if (
        (await readGit(
          repository,
          ["rev-parse", "--is-inside-git-dir"],
          signal,
        )) === "true"
      ) {
        throw new InvalidTargetError(
          "The selected path is inside Git metadata. Select a worktree directory instead.",
        );
      }
      if (markerRoot === null) return null;
    }
    const root = await readGit(
      repository,
      ["rev-parse", "--show-toplevel"],
      signal,
    );
    canonicalRoot = await abortable(() => realpath(root), signal);
  } catch (error) {
    throwIfAborted(signal);
    if (strict && error instanceof InvalidTargetError) throw error;
    if (markerRoot !== null) {
      throw new InvalidTargetError(
        `Could not determine the Git worktree root. Check that Git is installed and the checkout is accessible. ${errorMessage(error)}`,
        { cause: error },
      );
    }
    return null;
  }
  if (
    markerRoot !== null &&
    relative(
      await abortable(() => realpath(markerRoot), signal),
      canonicalRoot,
    ) !== ""
  ) {
    throw new InvalidTargetError(
      "Git's worktree root does not match the selected checkout's .git marker. Select the intended checkout explicitly or fix its Git configuration.",
    );
  }
  return {
    root: canonicalRoot,
    metadata:
      markerRoot === null
        ? null
        : await requireGitWorktreeBinding(canonicalRoot, signal, readGit),
  };
}

export async function enclosingGitWorktreeRoots(
  repository: string,
  signal?: AbortSignal,
): Promise<string[]> {
  const roots: string[] = [];
  let directory = repository;
  for (;;) {
    const root = await enclosingGitWorktreeRoot(directory, signal, {
      requireIfPresent: true,
      ancestor: roots.length > 0,
    });
    if (root === null) return roots;
    roots.push(root);
    const parent = dirname(root);
    if (parent === root) return roots;
    directory = parent;
  }
}

/** @internal Yield the path and each parent through the root. */
export function* pathAncestors(path: string) {
  for (;;) {
    yield path;
    const parent = dirname(path);
    if (parent === path) return;
    path = parent;
  }
}

function requireDirectGitEntry(path: string, entry: Stats) {
  if (entry.isSymbolicLink())
    throw new InvalidTargetError(
      `Unexpected symbolic link in Git metadata: ${path}`,
    );
}

function requireGitPointer(path: string, entry: Stats) {
  requireDirectGitEntry(path, entry);
  if (!entry.isFile())
    throw new InvalidTargetError(`Git pointer must be a regular file: ${path}`);
}

/** @internal Git pointers may name relocated storage, but must be regular files. */
export async function readGitPointer(
  path: string | Buffer,
  signal?: AbortSignal,
  encoding: "utf8" | "latin1" = "utf8",
) {
  requireGitPointer(path.toString(), await lstat(path));
  return readFile(path, {
    encoding,
    flag: constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0),
    signal,
  });
}

/** @internal Git checks HEAD before consulting a common directory pointer. */
export async function isGitHead(
  path: string | Buffer,
  head: Stats,
  signal?: AbortSignal,
) {
  if (head.isSymbolicLink()) {
    const target = await readlink(path);
    return target.startsWith("refs/") || target.startsWith(`refs${sep}`);
  }
  // Git's validate_headref inspects at most 255 bytes.
  const header = Buffer.alloc(255);
  const file = await open(
    path,
    constants.O_RDONLY |
      (constants.O_NONBLOCK ?? 0) |
      (constants.O_NOFOLLOW ?? 0),
  );
  try {
    await abortable(() => file.read(header), signal);
  } finally {
    await file.close();
  }
  return /^(?:ref:[ \t\r\n]*refs\/|[0-9a-fA-F]{40})/u.test(header.toString());
}

export async function isGitMetadataDirectory(
  repository: string,
  signal?: AbortSignal,
): Promise<boolean> {
  const metadata = async (name: string, followLinks = false) =>
    await (followLinks ? stat : lstat)(join(repository, name)).catch(
      nullIfMissingPath,
    );
  const head = await metadata("HEAD");
  if (head === null) {
    // A common directory can outlive its main worktree's HEAD. Require both
    // Git storage directories and its format declaration, not names alone.
    const config = await metadata("config");
    if (!config?.isFile() && !config?.isSymbolicLink()) return false;
    const [objects, refs] = await Promise.all([
      metadata("objects", true),
      metadata("refs", true),
    ]);
    if (!objects?.isDirectory() || !refs?.isDirectory()) return false;
    // A linked config cannot establish the Git format. Look for storage
    // initialized by Git before rejecting the link, without opening it.
    if (
      config.isSymbolicLink() &&
      !(await metadata("refs/heads")) &&
      !(await metadata("objects/pack"))?.isDirectory()
    )
      return false;
    requireDirectGitEntry(join(repository, "config"), config);
    try {
      const version = await gitOutput(
        repository,
        [
          "config",
          "--no-includes",
          "--file",
          join(repository, "config"),
          "--type=int",
          "--get",
          "core.repositoryformatversion",
        ],
        signal,
        { overrides: { LC_ALL: "C" } },
      );
      return /^\d+$/u.test(version);
    } catch (error) {
      throwIfAborted(signal);
      // Application folders can share these filenames without using Git's
      // config format. Missing or invalid declarations do not identify metadata.
      if (
        (error instanceof Error && "code" in error && error.code === 1) ||
        /fatal: bad (?:config line|numeric config value)/u.test(
          gitFatalMessage(error),
        )
      )
        return false;
      throw error;
    }
  }
  if (!head.isFile() && !head.isSymbolicLink()) return false;
  const common = await metadata("commondir");
  if (common && !common.isFile()) {
    if (!(await isGitHead(join(repository, "HEAD"), head, signal)))
      return false;
    requireGitPointer(join(repository, "commondir"), common);
  }
  try {
    // Resolve from outside the candidate so Git does not load its configuration.
    const directory = await gitOutput(
      repository,
      ["rev-parse", "--resolve-git-dir", repository],
      signal,
      { overrides: { LC_ALL: "C" }, workingDirectory: dirname(repository) },
    );
    return (
      relative(await realpath(directory), await realpath(repository)) === ""
    );
  } catch (error) {
    throwIfAborted(signal);
    if (
      gitFatalMessage(error).trimEnd() === `fatal: not a gitdir '${repository}'`
    )
      return false;
    throw error;
  }
}

export async function gitMetadataDirectories(
  repository: string,
  signal?: AbortSignal,
  options: { includeLocalObjects?: boolean; readGit?: ReadWorktreeGit } = {},
): Promise<[string, string, ...string[]]> {
  const readGit = options.readGit ?? gitOutput;
  const [directory, commonDirectory] = await Promise.all([
    readGit(repository, ["rev-parse", "--absolute-git-dir"], signal),
    readGit(repository, ["rev-parse", "--git-common-dir"], signal),
  ]);
  const roots = await Promise.all([
    abortable(() => realpath(resolve(repository, directory)), signal),
    abortable(() => realpath(resolve(repository, commonDirectory)), signal),
  ]);
  return [...roots, ...(await gitObjectDirectories(roots, signal, options))];
}

function gitAlternatePaths(contents: string): string[] {
  const text = contents.split("\0", 1)[0]!;
  const paths: string[] = [];
  const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  for (let offset = 0; offset < text.length;) {
    const newline = text.indexOf("\n", offset);
    let end = newline === -1 ? text.length : newline;
    let path = text.slice(offset, end);
    if (path.startsWith("#")) path = "";
    const quoted = /^"(?:[^"\\]|\\[\s\S])*"/u.exec(text.slice(offset))?.[0];
    if (quoted !== undefined) {
      try {
        // Git uses C-quoted bytes; JSON handles the shared escapes after conversion.
        path = JSON.parse(
          quoted.replace(
            /\\(?:[0-3][0-7]{2}|[\s\S])|[\u0000-\u001f]/gu,
            (escape) => {
              if (/^\\[btnfr\\"]$/u.test(escape)) return escape;
              const byte =
                escape[0] !== "\\"
                  ? escape.charCodeAt(0)
                  : escape === "\\a"
                    ? 7
                    : escape === "\\v"
                      ? 11
                      : /^\\[0-3][0-7]{2}$/u.test(escape)
                        ? Number.parseInt(escape.slice(1), 8)
                        : undefined;
              if (byte === undefined)
                throw new SyntaxError("Invalid Git path escape.");
              return `\\u${byte.toString(16).padStart(4, "0")}`;
            },
          ),
        ) as string;
        end = offset + quoted.length;
      } catch (error) {
        if (!(error instanceof SyntaxError)) throw error;
        // Git treats malformed quoting as an unquoted pathname.
      }
    }
    if (path !== "") {
      try {
        paths.push(utf8.decode(Buffer.from(path, "latin1")));
      } catch (error) {
        throw new InvalidTargetError("Git object-store paths must use UTF-8.", {
          cause: error,
        });
      }
    }
    offset = end + 1;
  }
  return paths;
}

export async function gitObjectDirectories(
  metadataDirectories: readonly string[],
  signal?: AbortSignal,
  options: { includeLocalObjects?: boolean } = {},
): Promise<string[]> {
  const pending = metadataDirectories.map((path) => join(path, "objects"));
  const visited = new Set<string>();
  const canonical = (path: string): string | null => {
    try {
      return realpathSync.native(path);
    } catch (error) {
      return nullIfMissingPath(error);
    }
  };
  while (pending.length > 0) {
    throwIfAborted(signal);
    const directory = canonical(pending.pop()!);
    if (directory === null || visited.has(directory)) continue;
    if (!(await stat(directory)).isDirectory()) continue;
    visited.add(directory);
    const info = join(directory, "info");
    const entry = await lstat(info).catch(nullIfMissingPath);
    if (!entry) continue;
    requireDirectGitEntry(info, entry);
    const contents = await readGitPointer(
      join(info, "alternates"),
      signal,
      "latin1",
    ).catch(nullIfMissingPath);
    if (contents === null) continue;
    for (const path of gitAlternatePaths(contents)) {
      throwIfAborted(signal);
      pending.push(resolve(directory, path));
    }
  }
  return [...visited].filter(
    (path) =>
      options.includeLocalObjects ||
      metadataDirectories.every((root) => !isWithin(root, path)),
  );
}

async function requireGitWorktreeBinding(
  repository: string,
  signal: AbortSignal | undefined,
  readGit: ReadWorktreeGit,
) {
  let cause: unknown;
  try {
    const [directory, commonDirectory] = await gitMetadataDirectories(
      repository,
      signal,
      { readGit },
    );
    const binding = { directory, commonDirectory };
    if (
      [directory, commonDirectory].every((path) => isWithin(repository, path))
    )
      return binding;
    if (relative(directory, commonDirectory) === "") {
      // The toplevel check already verified the configured worktree path.
      if (
        await readGit(repository, ["config", "--get", "core.worktree"], signal)
      )
        return binding;
    } else {
      // A copied backlink is not registration in the common Git directory.
      const worktreesDirectory = await abortable(
        () => realpath(join(commonDirectory, "worktrees")),
        signal,
      );
      if (relative(worktreesDirectory, dirname(directory)) === "") {
        const contents = await abortable(
          () => readGitPointer(join(directory, "gitdir"), signal),
          signal,
        );
        const backlink = resolve(directory, contents.trimEnd());
        if (
          basename(backlink) === ".git" &&
          relative(
            repository,
            await abortable(() => realpath(dirname(backlink)), signal),
          ) === ""
        )
          return binding;
      }
    }
  } catch (error) {
    throwIfAborted(signal);
    cause = error;
  }
  throw new InvalidTargetError(
    "Git metadata is not bound to the selected checkout. Select the intended checkout, repair a moved worktree with git worktree repair, or set core.worktree for a separate Git directory you own.",
    { cause },
  );
}

export function validatedGitEnvironment(
  environment: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const unsupported = Object.entries(environment).find(
    ([name, value]) =>
      UNSUPPORTED_GIT_ENVIRONMENT.has(name.toUpperCase()) &&
      value !== undefined &&
      value.trim() !== "",
  );
  if (unsupported !== undefined) {
    throw new InvalidTargetError(
      `${unsupported[0]} is not supported for Codex Security scans.`,
    );
  }
}

export async function normalizeTarget(
  repository: string,
  target: ScanTarget,
  signal?: AbortSignal,
): Promise<ResolvedTarget> {
  return (await normalizeScanScope(repository, target, undefined, signal))
    .normalized;
}

// Find candidate ancestors and descendants without comparing unrelated
// selections and exclusions. Filesystem identity still decides each match.
function overlapIndex(paths: readonly string[]) {
  const exact = Map.groupBy(paths, foldExclusion);
  const below = new Map<string, string[]>();
  for (const path of paths) {
    for (const parent of pathAncestors(posix.dirname(foldExclusion(path)))) {
      if (parent === ".") break;
      const names = below.get(parent);
      if (names) names.push(path);
      else below.set(parent, [path]);
    }
  }
  return function* (path: string) {
    if (path === ".") {
      yield* paths;
      return;
    }
    const key = foldExclusion(path);
    for (const parent of pathAncestors(key)) yield* exact.get(parent) ?? [];
    yield* below.get(key) ?? [];
  };
}

export async function normalizeScanScope(
  repository: string,
  target: ScanTarget,
  rawExclusions: readonly string[] | undefined,
  signal?: AbortSignal,
  repositorySpelling = repository,
) {
  const root = await normalizeRepository(repository, signal);
  const literal = normalizeExcludedPaths(rawExclusions);
  const supplied = literal.length
    ? selectedSpelling(resolveRepositoryPath(repositorySpelling))
    : undefined;
  const exclusions = new Set(literal);
  // A folded prefix is only a candidate. Distinct entries on case-sensitive
  // volumes must never cause a lookup below an unrelated directory.
  function excludedSuffix(scope: string, path: string) {
    if (scope === ".") return path;
    const parts = scope.split("/");
    const excluded = path.split("/");
    const depth = Math.min(parts.length, excluded.length);
    const left = parts.slice(0, depth).join("/");
    const right = excluded.slice(0, depth).join("/");
    if (
      left === right ||
      (foldExclusion(left) === foldExclusion(right) &&
        sameExclusionAlias(root, left, right))
    )
      return excluded.slice(depth).join("/");
  }
  // Only the requested spelling tells us which alias the user selected.
  // Preserve its exclusions when the SDK saves canonical paths for a retry.
  let projectable: ReturnType<typeof overlapIndex> | undefined;
  function project(candidate: string, selected: string, absolute: boolean) {
    const requested = relativeSelection(
      root,
      absolute ? supplied : undefined,
      candidate,
    )
      ?.split(sep)
      .join("/");
    if (!requested || requested === selected) return;
    projectable ??= overlapIndex(literal);
    for (const path of projectable(requested)) {
      const suffix = excludedSuffix(requested, path);
      if (suffix !== undefined) exclusions.add(posix.join(selected, suffix));
    }
  }
  const resolved = await resolveSourceTarget(
    root,
    target,
    signal,
    literal.length ? project : undefined,
  );
  for (const normalized of resolved.paths) {
    if (normalizedScanRelativePath(normalized, true) === undefined)
      throw new InvalidTargetError(
        `Path target cannot be stored in a scan manifest: ${JSON.stringify(normalized)}`,
      );
  }
  const covered = (path: string) =>
    path !== "." &&
    pathAncestors(posix.dirname(path)).some((parent) => exclusions.has(parent));
  // Findings are matched against the saved names without reading the checkout.
  // Keep missing paths literal and never follow links supplied as exclusions.
  if (exclusions.size && !exclusions.has(".") && resolved.kind !== "refs") {
    const variants = Map.groupBy(exclusions, foldExclusion);
    const selections = overlapIndex(resolved.paths);
    // Only ask Git for names on permission errors. Keep an exclusion literal
    // if no tracked file or non-ignored addition could match it.
    const relevant = new Set<string>();
    const pending = new Set([""]);
    let overlaps: ReturnType<typeof overlapIndex> | undefined;
    async function gitOmits(path: string) {
      if (resolved.kind !== "working_tree") return false;
      overlaps ??= overlapIndex([...exclusions]);
      // Git lists an untracked repository as a directory. Consult its own
      // index and ignore rules only for an exclusion under that repository.
      for (const prefix of pending) {
        if (prefix && excludedSuffix(prefix.slice(0, -1), path) === undefined)
          continue;
        pending.delete(prefix);
        const checkout = prefix ? await directGitChild(root, prefix) : root;
        if (!checkout) continue;
        const names = await gitOutput(
          checkout,
          ["ls-files", "--cached", "--others", "--exclude-standard", "-z"],
          signal,
        );
        for (const name of names.split("\0")) {
          if (!name) continue;
          if (name.endsWith("/")) pending.add(prefix + name);
          else for (const match of overlaps(prefix + name)) relevant.add(match);
        }
      }
      return !relevant.has(path);
    }
    const directories = new Map<string, Map<string, string[]>>();
    async function directoryNames(parent: string) {
      let names = directories.get(parent);
      if (!names) {
        const entries = await abortable(
          () => readdir(parent, { encoding: "buffer" }),
          signal,
        );
        names = Map.groupBy(
          entries.filter(isUtf8).map((name) => name.toString()),
          foldExclusion,
        );
        directories.set(parent, names);
      }
      return names;
    }
    function storedName(parent: string, part: string) {
      const siblings = directories.get(parent)?.get(foldExclusion(part));
      return siblings?.includes(part)
        ? part
        : siblings?.find((name) => sameExclusionAlias(parent, part, name));
    }
    paths: for (const path of [...exclusions]) {
      if (covered(path)) continue;
      if (process.platform === "win32" && windowsUnsafePathComponent(path))
        continue;
      if (
        resolved.paths.length &&
        !selections(path).some(
          (scope) => excludedSuffix(scope, path) !== undefined,
        )
      )
        continue;
      let current = root;
      const parts = path.split("/");
      for (const [index, part] of parts.entries()) {
        const parent = relative(root, current).split(sep).join("/");
        if (
          parent &&
          variants
            .get(foldExclusion(parent))
            ?.some(
              (name) =>
                name === parent || sameExclusionAlias(root, parent, name),
            )
        )
          continue paths;
        const child = join(current, part);
        const info = await abortable(
          () =>
            lstat(child).catch(async (error) => {
              if (nodeErrorCode(error) === "EACCES" && (await gitOmits(path)))
                return null;
              // The component may be too long for this volume. A long
              // checkout prefix can also cause this error, so verify absence.
              if (
                nodeErrorCode(error) === "ENAMETOOLONG" &&
                !(await directoryNames(current)).has(foldExclusion(part))
              )
                return null;
              return nullIfMissingPath(error);
            }),
          signal,
        );
        if (!info || (info.isSymbolicLink() && index < parts.length - 1))
          continue paths;
        current = child;
      }
      // Missing exclusions don't require listing search-only parents. Once
      // the walk succeeds, use stored names: realpath can echo the input case.
      current = root;
      for (const [index, part] of parts.entries()) {
        try {
          await directoryNames(current);
        } catch (error) {
          if (nodeErrorCode(error) !== "EACCES") throw error;
          if (await gitOmits(path)) continue paths;
          // Reuse a verified selection spelling under a search-only parent.
          // Broader scopes and conflicting spellings still need the listing.
          const prefix = parts.slice(0, index + 1).join("/");
          let spelling: string | undefined;
          for (const scope of selections(prefix)) {
            const suffix = excludedSuffix(scope, prefix);
            if (suffix === undefined) continue;
            const name = scope.split("/")[index];
            if (suffix || (spelling && spelling !== name)) throw error;
            spelling = name;
          }
          if (!spelling) throw error;
          current = join(current, spelling);
          continue;
        }
        const stored = storedName(current, part);
        if (!stored) continue paths;
        current = join(current, stored);
      }
      exclusions.add(relative(root, current).split(sep).join("/"));
    }
    // Register selections with the same spelling as their exclusions. Only
    // use directory listings already needed to resolve those exclusions.
    if (resolved.kind === "paths" && directories.size) {
      const paths = new Set<string>();
      for (const path of resolved.paths) {
        const parts = path.split("/");
        let parent = root;
        for (const [index, part] of parts.entries()) {
          const stored = storedName(parent, part) ?? part;
          parts[index] = stored;
          parent = join(parent, stored);
        }
        paths.add(parts.join("/"));
      }
      const [first, ...rest] = paths;
      resolved.paths = [first!, ...rest];
    }
  }
  return {
    repository: root,
    normalized: resolved,
    // Keep all literal names. A later selection or stored spelling can
    // cover earlier projections, which needn't inflate the worker environment.
    excludePaths: [...exclusions].filter(
      (path, index) => index < literal.length || !covered(path),
    ),
  };
}

// Policy drafts share checkout safeguards but do not store scan path targets.
export async function normalizeSourceTarget(
  repository: string,
  target: ScanTarget,
  signal?: AbortSignal,
): Promise<ResolvedTarget> {
  return resolveSourceTarget(
    await normalizeRepository(repository, signal),
    target,
    signal,
  );
}

async function resolveSourceTarget(
  root: string,
  target: ScanTarget,
  signal?: AbortSignal,
  project?: (candidate: string, selected: string, absolute: boolean) => void,
): Promise<ResolvedTarget> {
  throwIfAborted(signal);
  if (target === "repository") {
    return { kind: "repository", paths: [] };
  }

  if (target instanceof DiffTarget) {
    requireValidDiffTarget(target);
    await requireGitRepository(root, signal);
    const base = await resolveGitRef(root, target.base, signal);
    const kind = target.kind === "refs" ? "refs" : "working_tree";
    const head = kind === "refs" ? target.head : "HEAD";
    if (!isNonEmptyString(head)) {
      throw new InvalidTargetError(
        "Git diff refs must include a non-empty head ref.",
      );
    }
    return {
      kind,
      paths: [],
      base,
      head: await resolveGitRef(root, head, signal),
      baseRef: target.base,
      headRef: head,
    };
  }

  if (!Array.isArray(target)) {
    throw new InvalidTargetError(
      "Scan target must be 'repository', a DiffTarget, or an array of paths.",
    );
  }

  const paths = new Set<string>();
  for (const value of target) {
    throwIfAborted(signal);
    if (typeof value !== "string") {
      throw new InvalidTargetError(
        "Path scan targets must contain only strings.",
      );
    }
    if (value.length === 0) {
      throw new InvalidTargetError(
        "Path scan targets must not contain an empty path.",
      );
    }
    requireUtf8Path("Path target", value);
    const expanded = expandHome(value);
    const candidate = resolveTargetPath(expanded, root);
    let canonical: string;
    try {
      // Some runtimes cannot canonicalize special files to filesystem paths.
      requireScanPathType(
        value,
        await abortable(() => stat(candidate), signal),
      );
      const resolved = await abortable(
        () => realpath(candidate, { encoding: "buffer" }),
        signal,
      );
      canonical = resolved.toString();
      if (!isAbsolute(canonical)) {
        throw new InvalidTargetError(`Could not resolve path target: ${value}`);
      }
      requireScanPathType(
        value,
        await abortable(() => lstat(resolved), signal),
      );
      requireUtf8Path("Path target", value, resolved);
    } catch (error) {
      throwIfAborted(signal);
      if (error instanceof InvalidTargetError) throw error;
      throw new InvalidTargetError(`Path target does not exist: ${value}`, {
        cause: error,
      });
    }
    const relativePath = relativeWithin(root, canonical);
    if (relativePath === undefined) {
      throw new InvalidTargetError(
        `Path target is outside the repository: ${value}`,
      );
    }
    if (
      process.platform === "win32" &&
      relativePath.split(sep).some((part) => part.includes(":"))
    ) {
      throw new InvalidTargetError(
        `Path target contains an unsupported colon component: ${value}`,
      );
    }
    const normalized = relativePath.split(sep).join("/") || ".";
    project?.(candidate, normalized, isAbsolute(expanded));
    paths.add(normalized);
  }
  const [first, ...rest] = paths;
  if (first === undefined) {
    throw new InvalidTargetError(
      "A path scan target must contain at least one path.",
    );
  }
  return { kind: "paths", paths: [first, ...rest] };
}

function requireScanPathType(value: string, metadata: Stats): void {
  if (!metadata.isFile() && !metadata.isDirectory()) {
    throw new InvalidTargetError(
      `Path target is not a regular file or directory: ${value}`,
    );
  }
}

export async function validateCommittedDiffCheckout(
  repository: string,
  target: Pick<NormalizedTarget, "kind" | "head">,
  signal?: AbortSignal,
): Promise<void> {
  if (target.kind !== "refs") return;

  const checkoutHead = await resolveGitRef(repository, "HEAD", signal);
  if (checkoutHead !== target.head) {
    throw new InvalidTargetError(
      `Committed-diff scans require the repository checkout to match the requested head revision. Checkout HEAD is ${checkoutHead}; requested head is ${target.head}. Check out the requested head and retry.`,
    );
  }

  await requireCleanWorktree(repository, signal);
}

async function requireCleanWorktree(
  repository: string,
  signal?: AbortSignal,
  publishedRevision?: string,
): Promise<void> {
  // Inspect each populated checkout with its own filter settings. Git still
  // checks the recorded submodule revision in the parent.
  const status = await gitOutput(
    repository,
    [
      "status",
      "--porcelain=v1",
      "--untracked-files=all",
      "--ignore-submodules=dirty",
      ...(publishedRevision ? ["--ignored"] : []),
    ],
    signal,
    publishedRevision
      ? { overrides: { GIT_NO_REPLACE_OBJECTS: "1", GIT_OPTIONAL_LOCKS: "0" } }
      : {},
  );
  if (status.length !== 0) {
    throw new InvalidTargetError(
      publishedRevision
        ? dirtyPublishedSubmodule
        : "Committed-diff scans require a clean repository checkout. Commit, stash, or remove local changes and retry. Use `git stash --include-untracked` to stash untracked files.",
    );
  }

  const tracked = (
    await gitOutput(repository, ["ls-files", "-v", "--stage", "-z"], signal, {
      encoding: "buffer",
    })
  )
    .toString("latin1")
    .split("\0");
  if (tracked.some((entry) => /^[Ss] /u.test(entry))) {
    throw new InvalidTargetError(
      publishedRevision
        ? "Exporting a multi-pass patch requires full submodule checkouts. Materialize skipped tracked files and retry."
        : "Committed-diff scans require a full repository checkout. Sparse checkouts are not supported; materialize skipped tracked files and retry.",
    );
  }
  if (publishedRevision || tracked.some((entry) => entry.startsWith("h "))) {
    await verifyTrackedFiles(
      repository,
      publishedRevision ?? "HEAD",
      publishedRevision
        ? dirtyPublishedSubmodule
        : "Committed-diff scans require a clean repository checkout. A tracked file marked assume-unchanged has changed on disk.",
      signal,
    );
  }
  const paths: string[] = [];
  for (const entry of tracked) {
    if (!/^\S 160000 /u.test(entry)) continue;
    const path = Buffer.from(entry.slice(entry.indexOf("\t") + 1), "latin1");
    if (!isUtf8(path))
      throw new InvalidTargetError("Could not inspect the Git submodule path.");
    paths.push(path.toString());
  }
  await requireCleanSubmodules(repository, paths, publishedRevision, signal);
}

const dirtyPublishedSubmodule =
  "Exporting a multi-pass patch requires clean submodules at their pinned commits. Check for local changes, including ignored files.";

// An indexed gitlink can outlive its parent directory being replaced by a link.
// Check the whole path before inspecting the nested checkout's Git metadata.
export async function directGitChild(repository: string, name: string) {
  const child = resolve(repository, name);
  if (!relativeWithin(repository, child))
    throw new InvalidTargetError("Could not inspect the Git submodule path.");
  const canonical = await realpath(child).catch(nullIfMissingPath);
  if (!canonical) return;
  if (relative(child, canonical))
    throw new InvalidTargetError("The Git submodule path is linked.");
  return child;
}

// Multi-pass workers copy even ignored files inside populated submodules.
// A published patch retains the parent's gitlinks, so require those exact
// revisions and inspect nested files with each checkout's Git settings.
export async function requireCleanSubmodules(
  repository: string,
  paths: readonly string[],
  publishedParent: string | undefined,
  signal?: AbortSignal,
) {
  for (const name of paths) {
    const child = await directGitChild(repository, name);
    if (!child) continue;
    const marker = join(child, ".git");
    const metadata = await lstat(marker).catch(nullIfMissingPath);
    if (!metadata) {
      if (publishedParent && (await readdir(child)).length)
        throw new InvalidTargetError(dirtyPublishedSubmodule);
      continue;
    }
    requireDirectGitEntry(marker, metadata);
    await requireGitRepository(child, signal);
    let commit: string | undefined;
    if (publishedParent) {
      const link = await gitOutput(
        repository,
        [
          "--no-replace-objects",
          "--literal-pathspecs",
          "ls-tree",
          "-z",
          publishedParent,
          "--",
          name,
        ],
        signal,
      );
      commit = await resolveGitRef(child, "HEAD", signal);
      if (link !== `160000 commit ${commit}\t${name}\0`)
        throw new InvalidTargetError(dirtyPublishedSubmodule);
    }
    await requireCleanWorktree(child, signal, commit);
  }
}

export async function verifyTrackedFiles(
  repository: string,
  source: string | Buffer,
  message: string,
  signal?: AbortSignal,
): Promise<void> {
  // Git changes to the repository before resolving GIT_INDEX_FILE, even when TMPDIR is relative.
  const directory = await mkdtemp(
    join(await realpath(tmpdir()), "codex-security-git-index-"),
  );
  try {
    // Copying the index also copies its stat cache. Even --really-refresh
    // can then miss an equal-sized edit with a preserved timestamp.
    const run = (args: string[], input?: Buffer) =>
      gitOutput(
        repository,
        [
          "--no-replace-objects",
          "-c",
          `core.hooksPath=${directory}`,
          "-c",
          "core.splitIndex=false",
          "-c",
          "core.ignoreStat=false",
          ...args,
        ],
        signal,
        { input, overrides: { GIT_INDEX_FILE: join(directory, "index") } },
      );
    if (typeof source === "string")
      await run(["read-tree", "--no-sparse-checkout", source]);
    else await run(["update-index", "-z", "--index-info"], source);
    await run(["update-index", "--really-refresh"]);
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === 1) {
      throw new InvalidTargetError(message, { cause: error });
    }
    throw error;
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

export function validateMode(target: NormalizedTarget, mode: ScanMode): void {
  if (mode !== "standard" && mode !== "deep") {
    throw new InvalidTargetError(`Unsupported scan mode: ${String(mode)}`);
  }
  if (
    mode === "deep" &&
    (target.kind === "refs" || target.kind === "working_tree")
  ) {
    throw new InvalidTargetError(
      "Deep mode supports repository and path targets only.",
    );
  }
}

export async function repositoryRevision(
  repository: string,
  signal?: AbortSignal,
): Promise<string | null> {
  try {
    return await gitOutput(
      repository,
      ["rev-parse", "--verify", "HEAD^{commit}"],
      signal,
    );
  } catch {
    throwIfAborted(signal);
    return null;
  }
}

async function requireGitRepository(
  repository: string,
  signal?: AbortSignal,
): Promise<void> {
  let root: string;
  try {
    root = await gitOutput(
      repository,
      ["rev-parse", "--show-toplevel"],
      signal,
    );
  } catch (error) {
    throwIfAborted(signal);
    throw new InvalidTargetError(
      `Diff targets require a Git repository: ${repository}. ${errorMessage(error)}`,
      {
        cause: error,
      },
    );
  }
  const canonicalRoot = await abortable(() => realpath(root), signal);
  if (canonicalRoot !== repository) {
    throw new InvalidTargetError(
      `Diff target repository must be the Git worktree root: ${canonicalRoot}`,
    );
  }
}

export async function resolveGitRef(
  repository: string,
  ref: string,
  signal?: AbortSignal,
): Promise<string> {
  try {
    return await gitOutput(
      repository,
      ["rev-parse", "--verify", "--end-of-options", `${ref}^{commit}`],
      signal,
    );
  } catch (error) {
    throwIfAborted(signal);
    throw new InvalidTargetError(
      `unknown Git ref: ${ref}. ${errorMessage(error)}`,
      { cause: error },
    );
  }
}

/** Git reports fatal errors with exit status 128. */
export function gitFatalMessage(error: unknown): string {
  return error instanceof Error &&
    "code" in error &&
    error.code === 128 &&
    "stderr" in error &&
    typeof error.stderr === "string"
    ? error.stderr
    : "";
}

/** Read-only identity for matching saved history with an already selected host Git. */
export async function gitHistoryIdentity(
  repository: string,
  git: TrustedExecutable,
  signal?: AbortSignal,
): Promise<{
  commonDirectory: string | null;
  origin: string | null;
  relativePath: string | null;
}> {
  const read = async (
    args: readonly string[],
    allowEmpty = false,
  ): Promise<string | null> => {
    try {
      const { stdout } = await execFile(
        git.executable,
        ["-c", "core.fsmonitor=false", "-C", repository, ...args],
        {
          encoding: "buffer",
          signal,
          env: isolatedGitEnvironment(true, git.environment),
          maxBuffer: Infinity,
        },
      );
      // Lossy decoding can make distinct checkouts appear identical.
      if (!isUtf8(stdout)) return null;
      const newline =
        process.platform === "win32" && args[0] !== "remote"
          ? /\r?\n$/u
          : /\n$/u;
      const value = stdout.toString().replace(newline, "");
      return value || (allowEmpty ? "" : null);
    } catch {
      throwIfAborted(signal);
      return null;
    }
  };
  const [commonDirectory, origin, relativePath] = await Promise.all([
    read(["rev-parse", "--path-format=absolute", "--git-common-dir"]),
    read(["remote", "get-url", "origin"]),
    read(["rev-parse", "--show-prefix"], true),
  ]);
  return { commonDirectory, origin, relativePath };
}

/** Resolve Git and its sanitized executable search path for a single selected checkout. */
export async function trustedGitCommand(
  repository: string,
  preserveConfiguration: boolean,
  sourceEnvironment: NodeJS.ProcessEnv,
  protectedRoots: string | readonly string[],
  signal?: AbortSignal,
) {
  const command = await resolveTrustedExecutable(
    "git",
    isolatedGitEnvironment(preserveConfiguration, sourceEnvironment),
    [
      (await gitMarkerRoot(repository, signal, "outermost")) ?? repository,
      ...(typeof protectedRoots === "string"
        ? [protectedRoots]
        : protectedRoots),
    ],
  );
  if (!command) throw new Error("Git is not available on a trusted PATH.");
  return command;
}

type GitOptions = {
  input?: Buffer;
  overrides?: NodeJS.ProcessEnv;
  workingDirectory?: string;
  protectedRoots?: string | readonly string[];
  sourceEnvironment?: NodeJS.ProcessEnv;
};

export function gitOutput(
  repository: string,
  args: readonly string[],
  signal?: AbortSignal,
  options?: GitOptions & { encoding?: "utf8" },
): Promise<string>;
export function gitOutput(
  repository: string,
  args: readonly string[],
  signal: AbortSignal | undefined,
  options: GitOptions & { encoding: "buffer" },
): Promise<Buffer>;
export async function gitOutput(
  repository: string,
  args: readonly string[],
  signal?: AbortSignal,
  {
    input,
    overrides = {},
    workingDirectory = repository,
    encoding = "utf8",
    protectedRoots = [],
    sourceEnvironment = process.env,
  }: GitOptions & { encoding?: "utf8" | "buffer" } = {},
): Promise<string | Buffer> {
  throwIfAborted(signal);
  const command = await trustedGitCommand(
    repository,
    args[0] === "rev-parse" ||
      (args[0] === "symbolic-ref" &&
        args[1] === "--quiet" &&
        args[2] === "HEAD" &&
        args.length === 3) ||
      (args[0] === "--exec-path" && args.length === 1) ||
      args[0] === "config" ||
      (args[0] === "fetch-pack" &&
        args[1] === "--diag-url" &&
        args.length === 3) ||
      (args[0] === "ls-remote" &&
        args[1] === "--get-url" &&
        (args.length === 2 || (args[2] === "--" && args.length === 4))) ||
      args[0] === "ls-files" ||
      (args[0] === "remote" &&
        (args.length === 1 ||
          (args[1] === "get-url" &&
            (args[2] === "--all" || args[2] === "--")))),
    sourceEnvironment,
    protectedRoots,
    signal,
  );
  throwIfAborted(signal);
  const remoteUrl = args[0] === "remote" && args[1] === "get-url";
  const base = ["-c", "core.fsmonitor=false", "-C", workingDirectory];
  const env = localToolEnvironment({ ...command.environment, ...overrides });
  const config = worktreeConfig(args);
  if (config) {
    const cfg = await execFile(command.executable, [...base, ...config.query], {
      encoding: "buffer",
      signal,
      env,
      maxBuffer: Infinity,
    });
    args = config.command(cfg.stdout);
  }
  const result = execFile(command.executable, [...base, ...args], {
    encoding: remoteUrl ? "buffer" : encoding,
    signal,
    env,
    maxBuffer: Infinity,
  });
  if (input) {
    result.child.stdin?.on("error", () => {}); // Git may close the pipe on failure.
    result.child.stdin?.end(input);
  }
  const { stdout } = await result;
  if (encoding === "buffer") return stdout;
  if (Buffer.isBuffer(stdout) && !isUtf8(stdout))
    throw new Error(
      "Configure a valid UTF-8 Git fetch URL before binding this checkout.",
    );
  // Git writes remote URLs to binary stdout even on Windows. Only the final LF
  // is a delimiter; a preceding CR belongs to the configured URL.
  return stdout
    .toString()
    .replace(
      process.platform === "win32" && !remoteUrl ? /\r?\n$/u : /\n$/u,
      "",
    );
}

export function unavailableGitMarkerPath(
  error: unknown,
  search: "nearest" | "outermost" | "all",
): boolean {
  const code = nodeErrorCode(error);
  return (
    code === "ENOENT" ||
    code === "ENOTDIR" ||
    (search === "outermost" &&
      ["EACCES", "EPERM", "ELOOP", "ENAMETOOLONG"].includes(code ?? ""))
  );
}

/** Bound repository-supplied document links to the selected checkout or directory. */
export async function documentSourceRoot(
  repository: string,
  signal?: AbortSignal,
): Promise<string> {
  return (
    (await gitMarkerRoot(repository, signal, "nearest")) ??
    (await realpath(repository))
  );
}

// Latin-1 keeps one character per byte through path operations on raw POSIX names.
interface GitMarkerPaths {
  encode(path: string): string | Buffer;
  resolve(path: string): Promise<string>;
}

const nativeSourcePaths: GitMarkerPaths = {
  encode: (path) => path,
  resolve: realpath,
};

/** A link can belong to the selected directory or any enclosing checkout. */
export async function inputFileRoots(directory: string): Promise<string[]> {
  const enclosing = await walkGitMarkers(
    dirname(directory),
    undefined,
    "all",
    nativeSourcePaths,
  );
  return [directory, ...enclosing];
}

export async function gitMarkerRoot(
  repository: string,
  signal: AbortSignal | undefined,
  search: "nearest" | "outermost",
  skipEmptyAncestor = false,
  paths = nativeSourcePaths,
): Promise<string | null> {
  let candidate = resolveTargetPath(repository);
  let current: string;
  while (true) {
    try {
      const canonical = await abortable(() => paths.resolve(candidate), signal);
      current = (
        await abortable(() => lstat(paths.encode(canonical)), signal)
      ).isDirectory()
        ? canonical
        : dirname(canonical);
      break;
    } catch (error) {
      // Stale or inaccessible descendants still belong to their accessible checkout ancestors.
      throwIfAborted(signal);
      if (search !== "outermost" || !unavailableGitMarkerPath(error, search))
        throw error;
      const parent = dirname(candidate);
      if (parent === candidate) throw error;
      candidate = parent;
    }
  }
  return (
    (
      await walkGitMarkers(current, signal, search, paths, skipEmptyAncestor)
    ).at(-1) ?? null
  );
}

/** Protect both the stored path's checkout and its resolved destination. */
export async function gitProtectionRoots(
  repository: string,
  signal?: AbortSignal,
  skipEmptyAncestor = false,
  paths = nativeSourcePaths,
): Promise<string[]> {
  const spellings = new Set([resolve(repository)]);
  if (paths !== nativeSourcePaths) spellings.add(repository);
  const roots = await Promise.all([
    gitMarkerRoot(repository, signal, "outermost", skipEmptyAncestor, paths),
    ...[...spellings].map((source) =>
      walkGitMarkers(source, signal, "outermost", paths, skipEmptyAncestor),
    ),
  ]);
  return [
    ...new Set(roots.flat().filter((root): root is string => root !== null)),
  ];
}

async function walkGitMarkers(
  path: string,
  signal: AbortSignal | undefined,
  search: "nearest" | "outermost" | "all",
  paths: GitMarkerPaths,
  skipEmptyAncestor = false,
): Promise<string[]> {
  const roots: string[] = [];
  for (const current of pathAncestors(path)) {
    try {
      const marker = paths.encode(`${current}${sep}.git`);
      const entry = await abortable(() => lstat(marker), signal);
      // Git ignores empty directories. After verifying the selected
      // checkout, keep looking past placeholders for real enclosing roots.
      if (
        skipEmptyAncestor &&
        entry.isDirectory() &&
        (await abortable(() => readdir(marker), signal)).length === 0
      )
        continue;
      roots.push(current);
      if (search === "nearest") break;
    } catch (error) {
      throwIfAborted(signal);
      if (!unavailableGitMarkerPath(error, search)) throw error;
    }
  }
  return search === "outermost" && paths === nativeSourcePaths
    ? roots.slice(-1)
    : roots;
}

function isolatedGitEnvironment(
  preserveGitConfiguration: boolean,
  source: Readonly<Record<string, string | undefined>> = process.env,
): NodeJS.ProcessEnv {
  const environment = { ...source };
  for (const name of Object.keys(environment)) {
    const normalized = name.toUpperCase();
    if (
      GIT_REPOSITORY_ENVIRONMENT.has(normalized) ||
      normalized === "GIT_ALLOW_PROTOCOL" ||
      (!preserveGitConfiguration && normalized.startsWith("GIT_"))
    ) {
      delete environment[name];
    }
  }
  environment["GIT_ALLOW_PROTOCOL"] = "";
  return environment;
}

export async function abortable<T>(
  operation: () => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  if (signal === undefined) return await operation();
  throwIfAborted(signal);
  return await new Promise<T>((resolvePromise, reject) => {
    const onAbort = (): void => reject(abortReason(signal));
    signal.addEventListener("abort", onAbort, { once: true });
    const finish =
      <U>(settle: (value: U) => void) =>
      (value: U): void => {
        signal.removeEventListener("abort", onAbort);
        settle(value);
      };
    void Promise.resolve()
      .then(() => {
        throwIfAborted(signal);
        return operation();
      })
      .then(finish(resolvePromise), finish(reject));
  });
}

function expandHome(value: string): string {
  if (value === "~") {
    return homedir();
  }
  if (value.startsWith("~/") || value.startsWith("~\\")) {
    const separators =
      sep === "/" && value.startsWith("~/") ? /^\/+/ : /^[/\\]+/;
    const suffix = value.slice(2).replace(separators, "");
    const home = homedir();
    if (process.platform === "win32") return resolve(home, suffix);
    return home === "" ? resolveTargetPath(suffix) : `${home}${sep}${suffix}`;
  }
  return value;
}

/** @internal */
export function nullIfMissingFile(error: unknown): null {
  if (nodeErrorCode(error) === "ENOENT") return null;
  throw error;
}

/** @internal */
export function nullIfMissingPath(error: unknown): null {
  const code = nodeErrorCode(error);
  if (code === "ENOENT" || code === "ENOTDIR") return null;
  throw error;
}
