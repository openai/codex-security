import { unicodeEscape } from "./json.ts";
import { isWithin } from "../trusted-executable.ts";
import {
  changedVersionFields,
  sameFileMetadata,
  sameVersion,
} from "../scan-read-root.ts";
import {
  flaggedEntries,
  replaceEntries,
  trackedEntries,
  worktreeConfig,
} from "../git-worktree.ts";
import {
  environmentValue,
  isMissingPathError,
  readChunks,
  resolvedPathText as canonical,
} from "./helper-files.ts";
import {
  spawn,
  spawnSync,
  type SpawnOptions,
  type ChildProcessWithoutNullStreams,
} from "node:child_process";
import { randomUUID } from "node:crypto";
import { readdir } from "node:fs/promises";
import { once } from "node:events";
import { AsyncLocalStorage } from "node:async_hooks";
import {
  type BigIntStats,
  copyFileSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readlinkSync,
  rmSync,
  symlinkSync,
} from "node:fs";
import type { Writable } from "node:stream";
import {
  basename,
  dirname,
  delimiter,
  isAbsolute,
  join,
  parse,
  resolve,
  sep,
} from "node:path";
import { createRequire } from "node:module";
import { constants, release, tmpdir } from "node:os";
import {
  decodePosixBytes,
  encodePosixPath,
  resolvePosixPath,
} from "./posix-path.ts";
import {
  decodePath as decodeGitPath,
  encodePath as encodeGitPath,
} from "./filesystem-path.ts";
import { decodeUtf8 } from "./utf8.ts";
import {
  ancestors,
  append,
  executable,
  exists,
  fsPath,
  inside,
  isSourceMetadata,
  linkedParent,
  lstat,
  regular,
  sameFile,
  sourceMetadata,
  windows,
  gitPathResolver,
} from "./inventory-paths.ts";
import { createSourceSampler, renderTextPreview } from "./source-preview.ts";

interface ToolResult {
  status: number | null;
  signal: NodeJS.Signals | null;
  stdout: Buffer;
  stderr: string;
}

const repositoryEnvironment = [
  "GIT_ALLOW_PROTOCOL",
  "GIT_ALTERNATE_OBJECT_DIRECTORIES",
  "GIT_CEILING_DIRECTORIES",
  "GIT_COMMON_DIR",
  "GIT_DIR",
  "GIT_DISCOVERY_ACROSS_FILESYSTEM",
  "GIT_GLOB_PATHSPECS",
  "GIT_ICASE_PATHSPECS",
  "GIT_INDEX_FILE",
  "GIT_LITERAL_PATHSPECS",
  "GIT_NAMESPACE",
  "GIT_NO_LAZY_FETCH",
  "GIT_OBJECT_DIRECTORY",
  "GIT_WORK_TREE",
];
const posixLoaderSetting = /^(?:LD|DYLD)_[A-Z0-9_]+$/u;

function rawToolValue(value: string): boolean {
  return /[\udc80-\udcff]/u.test(value);
}

function selectedBundledRipgrep(
  candidate: string,
  protectedRoot: string,
): boolean {
  const codex = environmentValue("CODEX_CLI_PATH");
  if (!codex) return false;
  try {
    const binary = canonical(codex);
    if (!isWithin(protectedRoot, binary)) return false;
    return sameFile(
      candidate,
      append(
        append(dirname(dirname(binary)), "codex-path"),
        windows ? "rg.exe" : "rg",
      ),
    );
  } catch {
    return false;
  }
}

function protectedToolRoot(target: string): string {
  let root = canonical(target);
  for (const ancestor of ancestors(root))
    if (exists(append(ancestor, ".git"))) root = ancestor;
  return root;
}

// The kernel can dispatch a shebang or the POSIX shell can interpret an
// executable text file after ENOEXEC. Only skip inspection for native images.
export const nativeImageMagic = new Set(
  process.platform === "darwin"
    ? [
        0xfeedface,
        0xcefaedfe,
        0xfeedfacf,
        0xcffaedfe, // Mach-O
        0xcafebabe,
        0xbebafeca,
        0xcafebabf,
        0xbfbafeca, // universal binaries
      ]
    : [0x7f454c46],
); // ELF

// Linux reads BINPRM_BUF_SIZE bytes for exec. XNU uses IMG_SHSIZE and also
// treats "#" as a shebang terminator. Arguments are left entirely to the OS.
const macShebang = process.platform === "darwin";
const legacyLinuxShebang =
  process.platform === "linux" &&
  /^(?:[0-4]\.|5\.0(?:\.|-|$))/u.test(release());
const headerSize = macShebang ? 512 : 256;
export function toolHeader(
  path: string,
): "native" | "text" | string[] | undefined {
  try {
    for (const chunk of readChunks(path, undefined, headerSize)) {
      if (chunk.length >= 4 && nativeImageMagic.has(chunk.readUInt32BE()))
        return "native";
      if (chunk[0] !== 35 || chunk[1] !== 33) return "text";
      const line = chunk.subarray(2).toString("latin1");
      if (macShebang && !/[#\n]/u.test(line)) return "text";
      const pattern = macShebang
        ? /^[ \t]*([^ \t#\n\0]+)/u
        : /^[ \t]*([^ \t\n\0]+)/u;
      const token = pattern.exec(line);
      const names: string[] = [];
      if (
        token &&
        (macShebang ||
          chunk.length < headerSize ||
          token[0].length < line.length)
      )
        names.push(token[1]!);
      // Older Linux kernels could execute a name truncated at header byte 127.
      // Check both spellings on those releases, including vendor backports.
      if (legacyLinuxShebang && token && token[0].length > 125) {
        const truncated = pattern.exec(line.slice(0, 125))?.[1];
        if (truncated) names.push(truncated);
      }
      return names.length
        ? names.map((name) => decodePosixBytes(Buffer.from(name, "latin1")))
        : "text";
    }
    return "text";
  } catch {
    return undefined;
  }
}

function interpreterCheck(
  cwd: string,
  allowsPath: (path: string) => boolean,
  shared: boolean,
  scripts?: Map<string, string[]>,
) {
  const checked = new Map<string, boolean>();
  function allows(path: string, loader = false): boolean {
    const prior = checked.get(path);
    if (prior !== undefined) return prior;
    if (!executable(path)) return true; // Leave missing loaders and EACCES to exec.
    const header = toolHeader(path);
    if (!header) return false;
    if (typeof header === "string") {
      if (loader) checked.set(path, true);
      return true;
    }
    checked.set(path, true); // A cycle without a protected path is an OS launch error.
    const safe = header.every((interpreter) => {
      // A campaign's PATH is reused by children in different working directories.
      if (shared && !isAbsolute(interpreter)) return false;
      const file = isAbsolute(interpreter)
        ? interpreter
        : append(cwd, interpreter);
      // XNU redirects once; Linux can chain interpreter scripts.
      return allowsPath(file) && (macShebang || allows(file, true));
    });
    if (safe && header.every(isAbsolute)) scripts?.set(path, header);
    checked.set(path, safe);
    return safe;
  }
  return allows;
}

// libuv can return Win32 link targets using the extended drive or UNC spelling.
function windowsLinkPath(path: string): string {
  return path
    .replace(/^\\\\[?.]\\UNC\\/iu, "\\\\")
    .replace(/^\\\\[?.]\\(?=[a-z]:\\)/iu, "");
}

function linkTarget(path: string): string | undefined {
  if (sep === "\\") {
    let info: ReturnType<typeof lstat>;
    try {
      info = lstat(path);
    } catch (error) {
      // Only an absent entry may later materialize in an external directory.
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }
    if (!info.isSymbolicLink()) return;
    return windowsLinkPath(
      decodeUtf8(readlinkSync(fsPath(path), { encoding: "buffer" })),
    );
  }
  const name = encodePosixPath(path);
  if (lstatSync(name, { throwIfNoEntry: false })?.isSymbolicLink())
    return decodePosixBytes(readlinkSync(name, { encoding: "buffer" }));
}

function canonicalComponent(path: string): string {
  return sep === "\\"
    ? windowsLinkPath(canonical(path, false))
    : decodePosixBytes(resolvePosixPath(encodePosixPath(path), false));
}

// A campaign can replace files in its checkouts after preparing the workers.
// Check every component owned by the campaign, including intermediate links
// whose current destination is an external executable.
export function campaignPathResolver(
  isProtected: (path: string) => boolean,
  cwd: string,
  protectTraversal = false,
) {
  const resolved = new Map<string, string | null>();
  function expand(directory: string, target: string): string | null {
    // Win32 normalizes drive-relative and rooted names before filesystem
    // lookup. POSIX processes ".." after following the preceding symlink.
    const path =
      sep === "\\" ? resolve(directory, windowsLinkPath(target)) : target;
    const root = parse(path).root;
    let parent =
      root && sep === "\\" ? canonicalComponent(root) : root || directory;
    for (const part of path.slice(root.length).split(sep)) {
      if (!part || part === ".") continue;
      if (part === "..") {
        if (protectTraversal && isProtected(parent)) return null;
        parent = dirname(parent);
        continue;
      }
      if (isProtected(parent)) return null;
      const child = append(parent, part);
      if (!resolved.has(child)) {
        resolved.set(child, null); // Detect symlink cycles while expanding.
        const link = linkTarget(child);
        // Filesystems may canonicalize case or DOS short names even without a link.
        resolved.set(
          child,
          link === undefined ? canonicalComponent(child) : expand(parent, link),
        );
      }
      const next = resolved.get(child);
      if (!next) return null;
      parent = next;
    }
    return parent;
  }
  return (path: string) => {
    try {
      const target = expand(cwd, path);
      return target !== null && !isProtected(target) ? target : null;
    } catch {
      return null;
    }
  };
}

function campaignPathCheck(
  isProtected: (path: string) => boolean,
  cwd: string,
) {
  const resolvePath = campaignPathResolver(isProtected, cwd);
  return (path: string) => resolvePath(path) !== null;
}

// Confirm the dispatcher starts through a link on the actual temporary mount.
// The probe reaches only the system shell, before the operator directory is attached.
function scriptDispatcher(
  view: string,
  origin: string,
  allows: (path: string, link: boolean) => boolean,
) {
  const probe = append(view, "sh");
  try {
    const dispatcher = createRequire(import.meta.url).resolve(
      "../scripts/dispatch_inventory_tool",
    );
    if (
      !allows(dispatcher, true) ||
      !allows("/bin/sh", true) ||
      !executable(dispatcher)
    )
      return;
    symlinkSync("/bin", fsPath(origin));
    symlinkSync(dispatcher, fsPath(probe));
    const args = ["-c", "exit 73"];
    const options = { env: { PATH: "/dev/null" }, stdio: "ignore" } as const;
    const env =
      allows("/usr/bin/env", true) &&
      spawnSync("/usr/bin/env", [probe, ...args], options).status === 73;
    if (env || spawnSync(probe, args, options).status === 73)
      return { dispatcher, env };
  } catch {
    // Older or non-executable installations still support direct tool links.
    return;
  } finally {
    rmSync(fsPath(probe), { force: true });
    rmSync(fsPath(origin), { force: true });
  }
}

function scriptPathDirectory(
  directory: string,
  isProtected: (path: string) => boolean,
  temporary: string[],
  scripts: ReadonlyMap<string, string[]>,
  allows: (path: string, link: boolean) => boolean,
  containsGrant = false,
): string {
  const entries = readdirSync(fsPath(directory), {
    withFileTypes: true,
    encoding: "buffer",
  });
  // Bun returns bare names for buffer-encoded directory entries.
  const nameOf = (entry: (typeof entries)[number]) =>
    decodePosixBytes(Buffer.isBuffer(entry) ? entry : entry.name);
  const allowed = entries.filter((entry) => {
    const path = append(directory, nameOf(entry));
    if (containsGrant && isProtected(path)) return false;
    const kind = Buffer.isBuffer(entry) ? lstat(path) : entry;
    const link = kind.isSymbolicLink();
    return (!link && !kind.isFile()) || allows(path, link);
  });
  // Even if a granted child is still missing, expose only checked names.
  if (!containsGrant && allowed.length === entries.length) return directory;
  // Keep safe neighbors in their original PATH position. env and the kernel
  // then handle lookup, argument splitting and missing interpreters normally.
  let copy: string | undefined;
  for (const path of [tmpdir(), "/tmp"]) {
    try {
      const parent = canonical(path);
      if (!parent.includes(delimiter) && !isProtected(parent)) {
        const candidate = append(
          parent,
          `codex-security-tools-${randomUUID()}`,
        );
        mkdirSync(fsPath(candidate), { mode: 0o700 });
        copy = candidate;
        break;
      }
    } catch {
      // Another external temporary directory may be usable.
    }
  }
  if (!copy)
    throw new Error("No external temporary directory for inventory tools");
  temporary.push(copy);
  const view = append(copy, "bin"),
    origin = append(copy, "origin");
  mkdirSync(fsPath(view), { mode: 0o700 });
  const systems = new Map<string, string | undefined>();
  const retained = allowed.map((entry) => {
    const name = nameOf(entry);
    const path = append(directory, name);
    const loaders = scripts.get(path);
    const loader = loaders?.length === 1 ? loaders[0] : undefined;
    // A forwarder would hide execvp's fallthrough for a missing kernel loader.
    // Forward only scripts with a system interpreter whose launch we can prove.
    if (loader && !systems.has(loader)) {
      systems.set(
        loader,
        executable(loader)
          ? ["/bin/sh", "/usr/bin/env"].find((system) =>
              sameFile(loader, system),
            )
          : undefined,
      );
    }
    return { name, path, interpreter: loader && systems.get(loader) };
  });
  const launch = retained.some((tool) => tool.interpreter)
    ? scriptDispatcher(view, origin, allows)
    : undefined;
  if (launch) symlinkSync(fsPath(directory), fsPath(origin));
  for (const tool of retained) {
    const forward =
      tool.interpreter === "/bin/sh" ||
      (tool.interpreter === "/usr/bin/env" && launch?.env);
    const target = launch && forward ? launch.dispatcher : tool.path;
    symlinkSync(fsPath(target), fsPath(append(view, tool.name)));
  }
  return view;
}

// A direct file grant can have hard links outside its directory. Firmlinks
// and bind mounts can also give the same directory multiple real paths.
// For missing grants, reserve unresolved children of the nearest existing
// ancestor without assuming how the filesystem compares names.
function patchGrantAliases(roots: readonly string[]) {
  const identities = new Map<string, string | null>();
  const linked = new Map<
    string,
    { info: BigIntStats; path?: string; strict?: boolean }
  >();
  const stat = (path: string) =>
    lstatSync(fsPath(path), { bigint: true, throwIfNoEntry: false });
  function identity(path: string) {
    const cached = identities.get(path);
    if (cached !== undefined) return cached;
    const info = stat(path);
    const id = info ? `${info.dev}:${info.ino}` : null;
    if (id && info?.isFile() && info.nlink > 1n && !linked.has(id))
      linked.set(id, { info });
    identities.set(path, id);
    return id;
  }
  const existing = new Set<string>();
  const missingUnder = new Set<string>();
  const parents = new Set<string>();
  for (const root of roots) {
    const parent = identity(dirname(root));
    if (parent) parents.add(parent);
    for (const path of ancestors(root)) {
      const id = identity(path);
      if (!id) continue;
      (path === root ? existing : missingUnder).add(id);
      break;
    }
  }
  return {
    protects(path: string) {
      const id = identity(path);
      if (id) return existing.has(id);
      const parent = identity(dirname(path));
      return parent !== null && missingUnder.has(parent);
    },
    retain(path: string, role: "search" | "helper") {
      const id = identity(path);
      const file = id && linked.get(id);
      if (!file) return;
      file.path ??= path;
      // The same inode may also be an interpreter or a Git helper.
      if (role === "helper") file.strict = true;
    },
    verifyLinkedTools() {
      for (const { path, info, strict } of linked.values()) {
        if (!path) continue;
        const now = stat(path);
        if (sameVersion(info, now)) continue;
        // Unlinking another name changes ctime and nlink. On POSIX an
        // unchanged non-executable still cannot be launched by PATH lookup.
        if (
          !strict &&
          !(info.mode & 0o111n) &&
          now &&
          now.nlink < info.nlink &&
          sameFileMetadata(info, now)
        )
          continue;
        const change = now
          ? changedVersionFields(info, now).join(", ")
          : "missing";
        throw new Error(
          `Hard-linked host tool changed during patching: ${path} (${change})`,
        );
      }
    },
    containsGrant(path: string) {
      const id = identity(path);
      return id !== null && parents.has(id);
    },
  };
}

function protectedPathBoundary(
  roots: readonly string[],
  aliases?: ReturnType<typeof patchGrantAliases>,
) {
  const key = (path: string) =>
    sep === "\\" ? windowsLinkPath(path).toLowerCase() : path;
  const boundaries = new Set(roots.map(key));
  return (entry: string) => {
    for (const parent of ancestors(entry))
      if (boundaries.has(key(parent)) || aliases?.protects(parent)) return true;
    return false;
  };
}

export function protectedHostPathResolver(
  cwd: string,
  roots: readonly string[],
) {
  return campaignPathResolver(protectedPathBoundary(roots), cwd);
}

export function inventoryToolPath(
  path: string,
  cwd: string,
  roots: readonly string[],
  mode: "native" | "script" | "campaign" | "patch",
) {
  const temporary: string[] = [];
  const patch = mode === "patch";
  const shared = patch || mode === "campaign";
  const aliases = patch ? patchGrantAliases(roots) : undefined;
  const isProtected = protectedPathBoundary(roots, aliases);
  // Creating a missing grant in path/../tool can expose an unseen helper
  // or interpreter. Reject even traversal back out of a patch grant.
  const checked = campaignPathResolver(isProtected, cwd, patch);
  const pathAllowed = (path: string) => checked(path) !== null;
  const scripts = new Map<string, string[]>();
  const interpreterAllowed = interpreterCheck(
    cwd,
    pathAllowed,
    shared,
    scripts,
  );
  const allows = (file: string) =>
    pathAllowed(file) && (windows || interpreterAllowed(file));

  // Walking aliases also inspects rejected files. Only monitor tools
  // exposed to Git and the interpreters reachable through their shebangs.
  function retain(files: string[], role: "search" | "helper") {
    if (!aliases) return;
    const loaders = new Set<string>();
    const track = (file: string, kind: typeof role) => {
      const path = checked(file);
      if (path === null) throw new Error("Cannot resolve retained tool.");
      aliases.retain(path, kind);
      for (const loader of scripts.get(file) ?? []) loaders.add(loader);
    };
    for (const file of files) track(file, role);
    for (const loader of loaders) track(loader, "helper");
  }

  // Git's exec path and Windows PATH expose whole directories. Check
  // missing file grants as well as each current helper and interpreter.
  async function safeHelpers(path: string) {
    const directory = checked(path);
    if (!directory?.isWellFormed() || aliases?.containsGrant(directory))
      return false;
    try {
      const names = await readdir(fsPath(path), { encoding: "buffer" });
      const files = names.map((name) => append(path, decodePosixBytes(name)));
      if (!files.every(allows)) return false;
      retain(files, "helper");
      return true;
    } catch (error) {
      if (isMissingPathError(error)) return false;
      throw error;
    }
  }

  const checks = {
    allows,
    safeHelpers,
    verifyLinkedTools: () => aliases?.verifyLinkedTools(),
  };
  if (windows) return { path, ...checks, cleanup() {} };

  const directories = path.split(delimiter).flatMap((entry) => {
    try {
      const lookup = isAbsolute(entry) ? entry : append(cwd, entry);
      if (shared && !pathAllowed(lookup)) return [];
      let directory = canonical(lookup);
      if (isProtected(directory) || (patch && !directory.isWellFormed()))
        return [];
      const files: string[] = [];
      if (mode !== "native")
        directory = scriptPathDirectory(
          directory,
          isProtected,
          temporary,
          scripts,
          (file, link) => {
            const safe = link
              ? allows(file)
              : !aliases?.protects(file) && interpreterAllowed(file);
            if (patch && safe) files.push(file);
            return safe;
          },
          aliases?.containsGrant(directory),
        );
      // A directory containing ":" can be on PATH through an external alias.
      if (directory.includes(delimiter)) {
        if (
          lookup.includes(delimiter) ||
          isProtected(resolve(lookup)) ||
          !pathAllowed(lookup)
        )
          return [];
        directory = lookup;
      }
      retain(files, "search");
      return [directory];
    } catch {
      return [];
    }
  });
  // An empty POSIX PATH searches the current directory.
  return {
    path: directories.join(delimiter) || "/dev/null",
    ...checks,
    cleanup() {
      for (const directory of temporary) {
        try {
          rmSync(fsPath(directory), { recursive: true, force: true });
        } catch {
          // Cleanup must not change the tool or campaign's exit status.
        }
      }
    },
  };
}

function* trustedTools(
  name: "git" | "rg",
  target: string,
  protectedRoot: string,
): Generator<string, undefined> {
  const configured =
    name === "git" ? environmentValue("CODEX_SECURITY_GIT") : undefined;
  if (configured === "") return;
  if (configured !== undefined && !isAbsolute(configured))
    throw new Error(
      "CODEX_SECURITY_GIT must name an absolute trusted executable.",
    );
  const searchPath =
    environmentValue("PATH") ?? (windows ? ".;C:\\bin" : "/usr/bin:/bin");
  const directories =
    windows && name === "rg"
      ? windowsToolPaths(searchPath)
      : searchPath.split(delimiter);
  const candidates =
    configured !== undefined
      ? [configured]
      : directories.flatMap((entry) => {
          const directory =
            windows && name === "git" ? entry.replace(/^"|"$/gu, "") : entry;
          const names = windows
            ? name === "rg"
              ? ["rg.com", "rg.exe"]
              : [`${name}.exe`, `${name}.com`]
            : [name];
          return names.map((name) => append(directory, name));
        });
  const cwd = name === "git" ? process.cwd() : target;
  const pathAllowed = campaignPathCheck(
    (path) => isWithin(protectedRoot, path),
    cwd,
  );
  const interpreterAllowed =
    !windows && interpreterCheck(cwd, pathAllowed, false);
  let lookupDenied = false;
  for (const selected of candidates) {
    const candidate =
      name === "rg" &&
      (!isAbsolute(selected) || (windows && /^[\\/](?![\\/])/u.test(selected)))
        ? windows
          ? resolve(target, selected)
          : append(target, selected)
        : selected;
    let invocation: string, resolved: string;
    try {
      invocation = append(canonical(dirname(candidate)), basename(candidate));
      resolved = canonical(candidate);
    } catch (error) {
      if (
        !windows &&
        name === "rg" &&
        !isWithin(protectedRoot, resolve(candidate))
      ) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === "EACCES" || code === "EPERM") lookupDenied = true;
        else if (code !== "ENOENT" && code !== "ENOTDIR") throw error;
      }
      continue;
    }
    if (
      ((windows || name === "git") && !executable(resolved)) ||
      (windows &&
        (!/\.(exe|com)$/iu.test(candidate) || /\.(bat|cmd)$/iu.test(resolved)))
    )
      continue;
    // POSIX resolves each symlink before a following "..".
    const inRepository =
      [invocation, resolved].some((path) => isWithin(protectedRoot, path)) ||
      (windows
        ? isWithin(protectedRoot, resolve(candidate))
        : !pathAllowed(candidate));
    if (
      (inRepository &&
        !(name === "rg" && selectedBundledRipgrep(resolved, protectedRoot))) ||
      (interpreterAllowed && !interpreterAllowed(resolved))
    ) {
      if (configured !== undefined)
        throw new Error(
          "CODEX_SECURITY_GIT must stay outside the protected repository.",
        );
      continue;
    }
    yield inRepository ? resolved : invocation;
  }
  if (lookupDenied)
    throw Object.assign(new Error("spawn rg EACCES"), { code: "EACCES" });
}

function windowsToolPaths(searchPath: string): string[] {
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

type ToolOptions = SpawnOptions & {
  cwd?: string;
  stdio: ["ignore" | "pipe", "pipe", "pipe"];
};

const inventoryViews = new AsyncLocalStorage<
  Map<string, ReturnType<typeof inventoryToolPath>>
>();

export async function withInventoryToolPaths<T>(
  run: () => Promise<T>,
): Promise<T> {
  const views = new Map<string, ReturnType<typeof inventoryToolPath>>();
  try {
    return await inventoryViews.run(views, run);
  } finally {
    for (const view of views.values()) view.cleanup();
  }
}

function spawnInventoryTool(
  command: string,
  args: string[],
  options: ToolOptions,
  inherited: Record<string, string>,
  root: string,
) {
  if (windows || inherited.PATH === undefined)
    return spawnTool(command, args, options, inherited);
  const cwd = options.cwd ?? process.cwd();
  const mode =
    executable(command) && toolHeader(command) !== "native"
      ? "script"
      : "native";
  const views = inventoryViews.getStore();
  const key = JSON.stringify([root, cwd, inherited.PATH, mode]);
  let view = views?.get(key);
  if (!view) {
    view = inventoryToolPath(inherited.PATH, cwd, [root], mode);
    views?.set(key, view);
  }
  const PATH = view.path;
  try {
    const result = spawnTool(
      command,
      args,
      { ...options, env: { ...(options.env ?? process.env), PATH } },
      { ...inherited, PATH },
    );
    if (!views) result.child.once("close", view.cleanup);
    return result;
  } catch (error) {
    if (!views) view.cleanup();
    throw error;
  }
}

export function spawnTool(
  command: string,
  args: string[],
  options: SpawnOptions & { stdio: ToolOptions["stdio"] | ["ignore", 2, 2] },
  inheritedEnvironment: Record<string, string>,
  inputFd: 0 | 3 = 0,
) {
  const stdio = [...options.stdio];
  if (inputFd === 3) stdio.push("pipe");
  const environment = Object.fromEntries(
    Object.entries(inheritedEnvironment).filter(
      ([name, value]) =>
        rawToolValue(value) || (!windows && posixLoaderSetting.test(name)),
    ),
  );
  const values = [
    command,
    ...args,
    ...(typeof options.cwd === "string" ? [options.cwd] : []),
    ...Object.values(environment),
  ];
  if (windows || !values.some(rawToolValue)) {
    try {
      return {
        child: spawn(command, args, { ...options, stdio }),
        failureMarker: undefined,
      };
    } catch (error) {
      const failure = error as NodeJS.ErrnoException;
      // macOS Node exposes ENOEXEC numerically; use the shell's text-file fallback.
      if (
        windows ||
        (failure.code !== "ENOEXEC" &&
          failure.errno !== -constants.errno.ENOEXEC)
      )
        throw error;
    }
  }
  // Node encodes argv/cwd as UTF-8. POSIX sh can reconstruct raw filename bytes
  // with its builtin printf; a sentinel preserves trailing newlines in each value.
  const assign = (value: string) => {
    if (value.includes("\0"))
      throw new TypeError("Process arguments must not contain NUL bytes");
    const octal = [...encodePosixPath(value)]
      .map((byte) => `\\0${byte.toString(8).padStart(3, "0")}`)
      .join("");
    return `value=$(printf '%b.' '${octal}'); value=\${value%.}`;
  };
  const failureMarker = `\0${randomUUID()}\0`;
  const reportFailure = `printf '${failureMarker.replaceAll("\0", "\\000")}' >&2`;
  const script = [
    "set --",
    ...Object.entries(environment).flatMap(([name, value]) => [
      assign(value),
      `${name}="$value"; export ${name}`,
    ]),
    ...[command, ...args].flatMap((value) => [
      assign(value),
      'set -- "$@" "$value"',
    ]),
    ...(typeof options.cwd === "string"
      ? [assign(options.cwd), 'cd -P -- "$value" || exit']
      : []),
    // Only a failed exec emits this launch-specific frame. A tool may itself
    // exit 126/127, and a separate status pipe can leak through shell redirects.
    'if [ -n "${BASH_VERSION:-}" ]; then shopt -s execfail; fi',
    `trap "${reportFailure}" 0`,
    'exec "$@"',
    // Bash 3.2 clears EXIT traps on failed exec; dash exits through the trap.
    "status=$?",
    "trap - 0",
    reportFailure,
    'exit "$status"',
  ].join("\n");
  // Loader settings belong to the tool: decoded raw values can fail at shell
  // startup, and macOS system shells also strip ordinary DYLD_* values.
  const env = { ...(options.env ?? process.env) };
  for (const name of Object.keys(environment)) delete env[name];
  // macOS ships dash; unlike its Bash 3.2 sh, failed exec retains ENOENT's 127.
  const shell = process.platform === "darwin" ? "/bin/dash" : "/bin/sh";
  const child = spawn(shell, ["-c", script], {
    ...options,
    env,
    cwd: undefined,
    stdio,
  });
  return { child, failureMarker };
}

export function inheritedToolPaths(
  additional: string[] = [],
): Record<string, string> {
  const keys = Object.keys(process.env).sort();
  const toolConfiguration = keys.filter((name) => {
    const key = windows ? name.toUpperCase() : name;
    return (
      [
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS",
      ].includes(key) ||
      /^GIT_CONFIG_(?:KEY|VALUE)_\d+$/u.test(key) ||
      // Restore loader settings before exec: the tool cannot repair them after
      // its dynamic loader has already tried to open libraries and preload files.
      (!windows && posixLoaderSetting.test(key))
    );
  });
  return Object.fromEntries(
    [
      "HOME",
      "PATH",
      "XDG_CONFIG_HOME",
      ...additional,
      ...toolConfiguration,
    ].flatMap((name) => {
      const key = windows
        ? (keys.find((key) => key.toUpperCase() === name.toUpperCase()) ?? name)
        : name;
      const value = environmentValue(key);
      return value === undefined ? [] : [[name, value]];
    }),
  );
}

export function checkoutGitFlags(root: string) {
  return [
    "-c",
    "core.fsmonitor=false",
    "-c",
    "i18n.logOutputEncoding=UTF-8",
    "-C",
    root,
  ];
}

export function offlineGitEnvironment() {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const name of Object.keys(env)) {
    const key = windows ? name.toUpperCase() : name;
    if (key === "GIT_CONFIG" || repositoryEnvironment.includes(key))
      delete env[name];
  }
  env.GIT_LITERAL_PATHSPECS = "1";
  env.GIT_NO_LAZY_FETCH = "1";
  env.GIT_ALLOW_PROTOCOL = "";
  return env;
}

function gitProcess(
  repo: string,
  args: string[],
  index?: string,
  executable?: string,
) {
  const root = protectedToolRoot(repo);
  const command = executable ?? trustedTools("git", repo, root).next().value;
  if (!command) return undefined;
  const env = offlineGitEnvironment();
  if (index) env.GIT_INDEX_FILE = index;
  env.GIT_OPTIONAL_LOCKS = "0";
  const inherited = inheritedToolPaths();
  return spawnInventoryTool(
    command,
    [...checkoutGitFlags(repo), ...args],
    { env, stdio: ["pipe", "pipe", "pipe"] },
    inherited,
    root,
  );
}

export async function runRipgrep(
  args: string[],
  repo: string,
): Promise<ToolResult> {
  const root = protectedToolRoot(repo);
  const inherited = inheritedToolPaths([
    "RIPGREP_CONFIG_PATH",
    "CODEX_SECURITY_GIT",
  ]);
  let denied: unknown;
  for (const command of trustedTools("rg", repo, root)) {
    try {
      return await collect(
        spawnInventoryTool(
          command,
          args,
          {
            cwd: repo,
            stdio: ["ignore", "pipe", "pipe"],
          },
          inherited,
          root,
        ),
      );
    } catch (error) {
      // POSIX PATH lookup continues if a candidate cannot be executed, including
      // a script whose interpreter is missing. Preserve actual tool exit statuses.
      const code = (error as NodeJS.ErrnoException).code;
      if (
        windows ||
        (code !== "ENOENT" && code !== "EACCES" && code !== "ENOTDIR")
      )
        throw error;
      if (code === "EACCES") denied = error;
    }
  }
  throw (
    denied ?? Object.assign(new Error("spawn rg ENOENT"), { code: "ENOENT" })
  );
}

export async function runTool(
  command: string,
  args: string[],
  cwd?: string,
  input?: Buffer,
  inputFd: 0 | 3 = 0,
): Promise<ToolResult> {
  const execution = spawnTool(
    command,
    args,
    {
      cwd,
      stdio: [
        input === undefined || inputFd !== 0 ? "ignore" : "pipe",
        "pipe",
        "pipe",
      ],
    },
    inheritedToolPaths(["RIPGREP_CONFIG_PATH", "CODEX_SECURITY_GIT"]),
    inputFd,
  );
  const pipe = execution.child.stdio[inputFd] as Writable | null;
  pipe?.on("error", () => {});
  pipe?.end(input);
  return collect(execution);
}

async function collect({
  child,
  failureMarker,
}: ReturnType<typeof spawnTool>): Promise<ToolResult> {
  const stdout: Buffer[] = [],
    stderr: Buffer[] = [];
  child.stdout!.on("data", (chunk: Buffer) => stdout.push(chunk));
  child.stderr!.on("data", (chunk: Buffer) => stderr.push(chunk));
  await once(child, "close");
  const diagnostic = Buffer.concat(stderr);
  const start = failureMarker ? diagnostic.indexOf(failureMarker) : -1;
  if (start >= 0)
    throw Object.assign(
      new Error(
        Buffer.concat([
          diagnostic.subarray(0, start),
          diagnostic.subarray(start + failureMarker!.length),
        ]).toString("utf8"),
      ),
      { code: child.exitCode === 127 ? "ENOENT" : "EACCES" },
    );
  return {
    status: child.exitCode,
    signal: child.signalCode,
    stdout: Buffer.concat(stdout),
    stderr: diagnostic.toString("utf8"),
  };
}

const unavailableGit: ToolResult = {
  status: 127,
  signal: null,
  stdout: Buffer.alloc(0),
  stderr: "",
};

export const git = runGit.bind(null, undefined);

async function runGit(
  executable: string | undefined,
  repo: string,
  args: string[],
  index?: string,
  input?: Buffer,
): Promise<ToolResult> {
  try {
    const config = worktreeConfig(args);
    if (config) {
      const cfg = await runGit(executable, repo, config.query, index);
      if (cfg.status !== 0) return cfg;
      args = config.command(cfg.stdout);
    }
    const execution = gitProcess(repo, args, index, executable);
    if (execution) {
      execution.child.stdin!.on("error", () => {}).end(input);
      return await collect(execution);
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  return unavailableGit;
}

export { decodeGitPath, encodeGitPath };

export function gitLine(data: Buffer): string {
  return decodeGitPath(data).replace(windows ? /\r?\n$/u : /\n$/u, "");
}

function paths(data: Buffer): string[] {
  return (windows ? decodeUtf8(data) : decodeGitPath(data))
    .split("\0")
    .filter(Boolean);
}
export function requireSuccess(result: ToolResult): Buffer {
  if (result.status !== 0)
    throw new Error(
      result.stderr.trim() ||
        (result.signal
          ? `Git terminated by ${result.signal}`
          : `Git exited with status ${result.status}`),
    );
  return result.stdout;
}

export async function ignoredTrackedPaths(repo: string, scope: string) {
  try {
    const result = await git(repo, [
      "ls-files",
      "--cached",
      "--ignored",
      "--exclude-standard",
      "-z",
      "--",
      scope,
    ]);
    return result === unavailableGit ? [] : paths(requireSuccess(result));
  } catch (error) {
    throw new Error(
      `git ls-files: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
}

export function inventoryEntry(target: string, path: string) {
  try {
    if (linkedParent(target, path)) return;
    const entry = lstat(path);
    if (entry.isFile() || entry.isDirectory()) return entry;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code !== "ENOENT" && code !== "ENOTDIR") throw error;
  }
}

export function scopedGitListing(
  repository: string,
  target: string,
  prefix: string,
  ignoreCase: Buffer,
  excluded?: (path: string, literalOnly?: boolean) => boolean,
) {
  const scopeParts = prefix ? prefix.split("/") : [];
  const depth = scopeParts.length;
  // Git's ASCII case folding does not cover Unicode directory aliases.
  const unicodeCase = [...prefix].some(
    (character) =>
      character.charCodeAt(0) > 127 &&
      character.toLowerCase() !== character.toUpperCase(),
  );
  // Node replaces undecodable filename bytes in argv. Filter those paths
  // after decoding the NUL-separated listing instead.
  const scoped = depth > 0 && prefix.isWellFormed() && !unicodeCase;
  const pathspec =
    ignoreCase.toString().trim() === "true" &&
    prefix.search(unicodeAliases) >= 0
      ? ":(icase,glob)" + scopeParts.map(componentGlob).join("/") + "/**"
      : `:(icase,literal)${prefix}`;
  const args = [
    ...(scoped ? ["--no-literal-pathspecs"] : []),
    "ls-files",
    "--cached",
    "--others",
    "--exclude-standard",
    "-z",
    "--",
    scoped ? pathspec : ".",
  ];
  const matching = new Map<string, boolean>();
  function scopedPath(parts: string[]) {
    // A case collision can occur in an ancestor of the requested directory.
    const length = Math.min(parts.length, depth);
    if (length) {
      const indexed = parts.slice(0, length).join("/");
      if (!matching.has(indexed)) {
        matching.set(indexed, matchesDirectory(repository, parts, scopeParts));
      }
      if (!matching.get(indexed)) return;
    }
    // Literal exclusions need no access to the file or its parents.
    const local = parts.slice(depth);
    if (!excluded?.(append(target, local.join(sep)), true)) return local;
  }
  const resolvePath = gitPathResolver(repository, ignoreCase, (parts) => {
    const local = scopedPath(parts);
    if (!local) return false;
    if (!excluded || !local.length) return true;
    const path = append(target, local.join(sep));
    return !!inventoryEntry(target, path) && !excluded(path);
  });
  function selected(name: string) {
    const parts = resolvePath(name);
    if (parts.length < depth || parts.some((part) => sourceMetadata.has(part)))
      return;
    // An empty resolved path represents an excluded case collision.
    if (!parts.length) return;
    return scopedPath(parts);
  }
  return { args, selected };
}

export async function directoryPaths(
  target: string,
  excluded?: (path: string, literalOnly?: boolean) => boolean,
  run = git,
): Promise<string[] | undefined> {
  const found = new Set<string>();
  async function visitGitlink(directory: string) {
    for (const name of gitlinkEntries(
      directory,
      (path, symlink) => symlink || !!excluded?.(path),
    )) {
      const path = append(directory, name.replace(/\/$/u, ""));
      found.add(path);
      if (name.endsWith("/")) await visitCheckout(path);
    }
  }
  async function visitCheckout(directory: string): Promise<boolean> {
    const root = await run(directory, ["rev-parse", "--show-toplevel"]);
    if (root.status !== 0 || !root.stdout.length) {
      // Only the initial scope may fall back to a non-Git inventory.
      if (directory === target) return false;
      throw new Error("Could not inspect the nested Git working tree.");
    }
    const repository = canonical(gitLine(root.stdout));
    const prefix = decodeGitPath(
      requireSuccess(await run(directory, ["rev-parse", "--show-prefix"])),
    )
      .replace(/\n$/u, "")
      .replace(/\/$/u, "");
    const scope = prefix ? append(repository, prefix) : repository;
    inside(repository, canonical(scope));
    if (!sameFile(scope, directory))
      throw new Error("Scan target must stay inside its Git working tree.");
    const ignoreCase = (
      await run(repository, ["config", "--bool", "core.ignorecase"])
    ).stdout;
    const { args, selected } = scopedGitListing(
      repository,
      directory,
      prefix,
      ignoreCase,
      excluded,
    );
    async function inGitlink(scope: string) {
      const query = gitlinkQuery(repository, scope, () => ignoreCase);
      const entries = paths(requireSuccess(await run(repository, query.args)));
      return !query.entries(entries).next().done;
    }
    if (prefix && selected(prefix) !== undefined && (await inGitlink(prefix))) {
      await visitGitlink(directory);
      return true;
    }
    const listing = paths(requireSuccess(await run(repository, args)));
    for (const name of listing) {
      const parts = selected(name);
      if (!parts?.length) continue;
      const path = append(directory, parts.join(sep));
      // Reject linked entries before looking up any exclusion spellings.
      const metadata = inventoryEntry(directory, path);
      if (!metadata || excluded?.(path)) continue;
      found.add(path);
      if (!metadata.isDirectory()) continue;
      // The parent index still identifies a gitlink at a mount boundary.
      // Children of a replaced file are already in the filtered listing.
      if (hasMetadata(path)) await visitCheckout(path);
      else if (await inGitlink([prefix, ...parts].filter(Boolean).join("/")))
        await visitGitlink(path);
    }
    return true;
  }
  return (await visitCheckout(target)) ? [...found] : undefined;
}

// List a deinitialized gitlink like Git lists a worktree. Nested repositories
// are directory entries so each consumer can apply their own index and ignores.
export function* gitlinkEntries(
  target: string,
  excluded?: (path: string, symlink: boolean) => boolean,
): Iterable<string> {
  function* visit(directory: string, prefix: string): Iterable<string> {
    for (const entry of readdirSync(fsPath(directory), {
      encoding: "buffer",
      withFileTypes: true,
    })) {
      const name = decodeGitPath(entry.name);
      if (sourceMetadata.has(name)) continue;
      const child = append(directory, name);
      if (excluded?.(child, entry.isSymbolicLink())) continue;
      const relative = prefix + name;
      if (entry.isDirectory()) {
        if (hasMetadata(child)) yield relative + "/";
        else yield* visit(child, relative + "/");
      } else if (entry.isFile() || entry.isSymbolicLink()) yield relative;
    }
  }
  yield* visit(target, "");
}

// Empty .git placeholders occur in directory fixtures. A gitfile, dangling
// marker or partial checkout, on the other hand, can hide real exclusions.
export function hasMetadata(path: string) {
  const marker = join(path, ".git");
  const info = lstatSync(fsPath(marker), { throwIfNoEntry: false });
  if (!info) return false;
  if (!info.isDirectory()) return true;
  return ["HEAD", "config", "objects", "index", "info"].some((name) =>
    lstatSync(fsPath(join(marker, name)), { throwIfNoEntry: false }),
  );
}

export function invalidComponent(name: string) {
  return !name || name === "." || name === "..";
}

function directoryAt(root: string, parts: string[]) {
  let path = root;
  for (const part of parts) {
    path = join(path, part);
    if (!lstatSync(fsPath(path), { throwIfNoEntry: false })?.isDirectory())
      return;
  }
  return path;
}

function matchesDirectory(root: string, parts: string[], scope: string[]) {
  const depth = Math.min(scope.length, parts.length);
  const indexed = parts.slice(0, depth);
  // A broad listing can include inaccessible, unrelated paths. Only walk
  // matching prefixes, and reject symlinks at every indexed component.
  return (
    sameFile(join(root, ...indexed), join(root, ...scope.slice(0, depth))) &&
    !!directoryAt(root, indexed)
  );
}

// Git folds only ASCII, and argv cannot preserve undecodable bytes.
// NFC and case folding also map the Kelvin sign, Greek question mark
// and Greek varia to ASCII. Verify these wider matches in the worktree.
const unicodeAliases = /[kK;`]+/gu;
function componentGlob(part: string) {
  return /^[\x00-\x7f]+$/u.test(part)
    ? part.replace(/[\\*?\[]/gu, "\\$&").replace(unicodeAliases, "*")
    : "*";
}

export function gitlinkQuery(
  root: string,
  pathspec: string,
  ignoreCase: () => Buffer,
  descendants = false,
) {
  // Include enclosing gitlinks as well as descendants. A literal listing of
  // the selected directory can miss either after a case-only rename.
  const scope = pathspec === "." ? [] : pathspec.split("/");
  const paths: string[] = [];
  // Reserve half of the Windows command-line limit for the executable,
  // checkout path and quoting. On very deep paths, query the remaining
  // subtree once and use the same index filters below.
  let remaining = 16_384;
  let pattern = ":(icase,glob)";
  for (const part of scope) {
    const component = componentGlob(part);
    // A literal path includes the whole subtree. A trailing glob * stays
    // at this depth; the shared-prefix comparison discards other names.
    remaining -= pattern.length + component.length + 2;
    if (remaining < pattern.length + component.length + 4) break;
    paths.push(pattern + component + (component.endsWith("*") ? "" : "*"));
    pattern += component + "/";
  }
  if (descendants || paths.length < scope.length)
    paths.push(paths.length ? pattern + "**" : ".");
  const args = ["--no-literal-pathspecs", ...trackedEntries, "--", ...paths];
  function* entries(records: string[] | undefined) {
    const invalid =
      "Could not inspect Git submodules in the selected working tree.";
    if (!records) throw new Error(invalid);
    function overlaps(parts: string[]) {
      return (
        !scope.length ||
        (!!parts.length && matchesDirectory(root, parts, scope))
      );
    }
    let resolveIndexed: ReturnType<typeof gitPathResolver> | undefined;
    for (const entry of records) {
      if (!entry.startsWith("160000 ", 2)) continue;
      const record = entry.slice(2);
      const tab = record.indexOf("\t");
      const id = record.split(" ")[1];
      const indexed = record.slice(tab + 1);
      const components = indexed.split("/");
      if (!descendants && components.length > scope.length) continue;
      if (tab < 0 || components.some(invalidComponent))
        throw new Error(invalid);
      // Compare only the shared depth, then disambiguate case collisions
      // using the same working-tree spelling as the scan inventory.
      const depth = Math.min(scope.length, components.length);
      const requested = scope.slice(0, depth).join("/");
      const candidate = components.slice(0, depth).join("/");
      if (
        candidate.normalize().toLowerCase() !==
        requested.normalize().toLowerCase()
      )
        continue;
      resolveIndexed ??= gitPathResolver(root, ignoreCase(), overlaps);
      if (depth && !overlaps(resolveIndexed(candidate))) continue;
      const child = directoryAt(root, resolveIndexed(indexed));
      if (!child) continue;
      // Git may skip a damaged checkout and rediscover its parent. Only
      // unmarked directories can use the deinitialized gitlink inventory.
      if (!descendants) {
        let directory = root;
        for (const part of scope) {
          directory = join(directory, part);
          if (hasMetadata(directory))
            throw new Error("Could not inspect the nested Git working tree.");
        }
      }
      yield { id, child };
    }
  }
  return { args, entries };
}

export const indexPath = [
  "rev-parse",
  "--path-format=absolute",
  "--git-path",
  "index",
];

// Preserve staged paths and stats for ordinary files. Check for a concurrent
// git add after using the copy, since the live index may have been replaced.
export function comparisonIndex(records: string[] | undefined) {
  if (!records) throw new Error("Could not inspect the Git index.");
  const input = encodeGitPath(flaggedEntries(records));
  if (!input.length) return;
  const directory = mkdtempSync(resolve(tmpdir(), "codex-security-git-index-"));
  const file = join(directory, "index");
  return {
    file,
    input,
    copy(location: Buffer) {
      const path = fsPath(gitLine(location));
      const version = () =>
        lstatSync(path, { bigint: true, throwIfNoEntry: false });
      const before = version();
      copyFileSync(path, file);
      return () => sameVersion(before, version());
    },
    remove: () => rmSync(directory, { recursive: true, force: true }),
  };
}

type Change = [path: string, status: string];

function diffEntries(fields: string[]) {
  const entries: Change[] = [];
  for (let index = 0; index < fields.length;) {
    const [before, after, , , operation] = fields[index++].split(" ");
    const status = operation[0];
    const regular = before.startsWith(":100");
    const path = fields[index++];
    if (!path || path.split("/").some(invalidComponent))
      throw new Error("Invalid path in Git diff");
    if (after.startsWith("100")) entries.push([path, status]);
    else if (regular && (status === "D" || status === "T"))
      entries.push([path, "D"]);
  }
  return entries;
}

export async function changedPaths(
  repo: string,
  base: string,
  head: string,
  mode: string,
  executable?: string,
): Promise<Change[]> {
  // Registration has already selected Git outside all protected checkouts.
  const run = runGit.bind(null, executable);
  async function changed(args: string[], index?: string) {
    const result = await run(
      repo,
      [
        "diff",
        "--ignore-submodules=all",
        "--raw",
        "-z",
        // Rename detection reads base blobs, which a partial clone can omit.
        "--no-renames",
        "--diff-filter=AMDT",
        ...args,
        "--",
      ],
      index,
    );
    if (result.status !== 0 && result.stderr.trim()) {
      const detail = result.stderr
        .trim()
        .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/gu, unicodeEscape);
      throw new Error(
        `Git diff failed with ${result.signal ?? `exit code ${result.status}`}: ${detail}`,
      );
    }
    return diffEntries(paths(requireSuccess(result)));
  }

  if (mode === "revisions") return changed([`${base}..${head}`]);
  function localStatus(path: string, status: string): string | undefined {
    if (isSourceMetadata(path)) return;
    if (status === "D") return status;
    const absolute = append(repo, path);
    try {
      if (linkedParent(repo, absolute)) return status === "M" ? "D" : undefined;
      return regular(absolute) ? status : undefined;
    } catch (error) {
      if (!isMissingPathError(error)) throw error;
    }
  }

  const staged = await changed(["--cached", base]);
  const args = [...trackedEntries, "--others", "--exclude-standard"];
  const listing = paths(requireSuccess(await run(repo, args)));
  // A staged removal may have been undone. Keep removals from the worktree.
  const selected = new Map(staged.filter(([, status]) => status !== "D"));
  const index = comparisonIndex(listing);
  try {
    const unchanged = index?.copy(requireSuccess(await run(repo, indexPath)));
    if (index)
      requireSuccess(await run(repo, replaceEntries, index.file, index.input));
    for (const change of await changed([base], index?.file))
      selected.set(...change);
    if (unchanged && !unchanged())
      throw new Error("The Git index changed while reading the diff.");
  } finally {
    index?.remove();
  }
  for (const [path, status] of selected) {
    const chosen = localStatus(path, status);
    if (chosen) selected.set(path, chosen);
    else selected.delete(path);
  }
  for (const record of listing) {
    if (!record.startsWith("? ")) continue;
    const path = record.slice(2);
    if (path.replace(/\/$/u, "").split("/").some(invalidComponent))
      throw new Error("Invalid untracked path.");
    if (!path.endsWith("/")) {
      if (localStatus(path, "A")) selected.set(path, "A");
      continue;
    }
    // Git reports an untracked nested repository as a single directory.
    // Use the nested index and ignore rules, just like a directory scan.
    if (isSourceMetadata(path)) continue;
    const directory = append(repo, path.slice(0, -1));
    if (linkedParent(repo, directory) || !lstat(directory).isDirectory())
      continue;
    const files = await directoryPaths(directory, undefined, run);
    if (!files)
      throw new Error("Could not inspect untracked directory: " + path);
    for (const child of files) {
      const name = inside(repo, child);
      if (localStatus(name, "A")) selected.set(name, "A");
    }
  }
  return [...selected];
}

/** Return the requested text, or null for binary blobs. */
export async function blobPreviews(
  repo: string,
  requests: { name: string; previewBytes: number; allowMissing?: boolean }[],
): Promise<(string | null)[]> {
  if (!requests.length) return [];
  const names = requests.map(({ name }) => name);
  const nulInput = names.some((name) => /[\r\n]/u.test(name));
  const separator = nulInput ? "\0" : "\n";
  const child = gitProcess(repo, [
    "cat-file",
    "--batch",
    ...(nulInput ? ["-z"] : []),
  ])?.child as ChildProcessWithoutNullStreams | undefined;
  if (!child) throw new Error("Could not start Git cat-file");
  const completion = once(child, "close");
  // A spawn failure can precede EOF. Observe it now and propagate it below.
  const settled = completion.catch(() => {});
  child.stderr.resume();
  child.stdin.on("error", () => {});
  child.stdin.end(encodeGitPath(names.join(separator) + separator));
  const result: (string | null)[] = [];
  let pending: Buffer = Buffer.alloc(0),
    remaining: number | undefined,
    previewBytes = 0,
    sampler = createSourceSampler();
  try {
    const stdout: AsyncIterable<Buffer> = child.stdout;
    for await (const chunk of stdout) {
      pending = pending.length ? Buffer.concat([pending, chunk]) : chunk;
      while (pending.length) {
        if (remaining === undefined) {
          const end = pending.indexOf(0x0a);
          if (end < 0) break;
          const request = requests[result.length];
          if (!request) throw new Error("Invalid Git blob framing");
          const header = /^[0-9a-f]+ blob (\d+)$/u.exec(
            pending.toString("utf8", 0, end),
          );
          if (!header) {
            // Even with -z, Git echoes missing names verbatim, including newlines.
            const missing = encodeGitPath(`${request.name} missing\n`);
            if (pending.length < missing.length) break;
            if (!pending.subarray(0, missing.length).equals(missing))
              throw new Error("Invalid Git cat-file response");
            if (!request.allowMissing)
              throw new Error(
                `Unable to read committed diff blob: ${request.name}`,
              );
            pending = pending.subarray(missing.length);
            result.push("");
            continue;
          }
          pending = pending.subarray(end + 1);
          remaining = Number(header[1]);
          if (!Number.isSafeInteger(remaining))
            throw new Error("Invalid Git blob framing");
          previewBytes = request.previewBytes;
          sampler = createSourceSampler({ preview: previewBytes > 0 });
        }
        if (remaining > 0) {
          const length = Math.min(remaining, pending.length),
            data = pending.subarray(0, length);
          sampler.consume(data);
          remaining -= length;
          pending = pending.subarray(length);
          if (remaining) break;
        }
        if (!pending.length) break;
        if (pending[0] !== 0x0a) throw new Error("Invalid Git blob framing");
        pending = pending.subarray(1);
        const [sample, binary] = sampler.finish();
        result.push(binary ? null : renderTextPreview(sample, previewBytes));
        remaining = undefined;
      }
    }
    if (
      (await completion)[0] !== 0 ||
      pending.length ||
      remaining !== undefined ||
      result.length !== names.length
    )
      throw new Error("Incomplete Git cat-file response");
    return result;
  } catch (error) {
    child.kill();
    await settled;
    throw error;
  }
}
