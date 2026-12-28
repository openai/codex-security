import { execFileSync } from "node:child_process";
import { macVolumes } from "./mac-volume.ts";
import { hash } from "node:crypto";
import {
  readFileSync,
  realpathSync,
  lstatSync,
  statSync,
  accessSync,
  constants,
} from "node:fs";
import {
  basename,
  dirname,
  delimiter,
  isAbsolute,
  relative,
  join,
  resolve,
  sep,
} from "node:path";
import {
  checkoutGitFlags,
  offlineGitEnvironment,
  protectedHostPathResolver,
  toolHeader,
} from "../helpers/inventory-git.ts";
import { resolvedPathText } from "../helpers/helper-files.ts";
import { ancestors, sameFile } from "../helpers/inventory-paths.ts";
import { decodePosixBytes } from "../helpers/posix-path.ts";
import { decodeUtf8 } from "../helpers/utf8.ts";
import { isWithin } from "../trusted-executable.ts";
import { loadedPluginRoot } from "./loaded-plugin.ts";

function canonical(path: string): string {
  return decodeUtf8(realpathSync.native(path, { encoding: "buffer" }));
}

// A nested checkout is still inside every outer checkout. Include .git
// files and symlinks as well as directories when excluding host tools.
export function* enclosingCheckouts(path: string) {
  for (const parent of ancestors(path)) {
    try {
      if (lstatSync(join(parent, ".git"), { throwIfNoEntry: false }))
        yield parent;
    } catch (error) {
      // A saved directory can become a file. Still check its ancestors.
      if ((error as NodeJS.ErrnoException).code !== "ENOTDIR") throw error;
    }
  }
}

export function* checkoutBoundaries(path: string, strict = true) {
  yield path;
  for (const parent of enclosingCheckouts(path)) {
    yield parent;
    yield resolvedPathText(parent, strict);
  }
}

// A genuine filesystem root also contains the installed tools. Leave it
// unprotected only if we can confirm that it has no checkout marker.
export function launchBoundary(cwd = process.cwd()) {
  // A network share can expose a checkout below its .git marker.
  if (cwd !== "/" && !/^[A-Za-z]:\\$/u.test(cwd)) return [cwd];
  try {
    // A Windows drive mapped to a directory is a root in name only.
    if (relative(cwd, resolvedPathText(cwd, false)) !== "") return [cwd];
    return lstatSync(join(cwd, ".git"), { throwIfNoEntry: false }) ? [cwd] : [];
  } catch {
    return [cwd];
  }
}

// Homebrew can install the running Node, the global plugin and Git inside
// one checkout. Exempt only that Git, never a project-local PATH wrapper.
function homebrewGit(
  cwd: string,
  git: string,
  roots: Set<string>,
  launch: Set<string>,
) {
  if (cwd !== loadedPluginRoot) return;
  const prefix = /^(.+)\/Cellar\/node(?:@\d+)?\/[^/]+\/bin\/node$/u.exec(
    process.execPath,
  )?.[1];
  if (
    !prefix ||
    !launch.has(prefix) ||
    !isWithin(join(prefix, "lib/node_modules"), cwd)
  )
    return;
  const protectedLaunch = new Set(launch);
  protectedLaunch.delete(prefix);
  const binary = protectedHostPathResolver(cwd, [...roots, ...protectedLaunch])(
    git,
  );
  if (
    binary &&
    (git === join(prefix, "bin/git") || git === binary) &&
    /^[0-9][^/]*\/bin\/git$/u.test(
      relative(join(prefix, "Cellar/git"), binary),
    ) &&
    toolHeader(binary) === "native"
  )
    return binary;
}

// Treat every recorded and live checkout as untrusted, including the path
// reached through each symlink. Schema migrations require a native image.
export function repositoryTools(
  roots: Set<string>,
  allowConfiguredScript: boolean,
  systemOnly = false,
) {
  const cwd = process.cwd();
  // Keep launch boundaries separate. A saved or requested prefix is always protected.
  const launch = new Set<string>();
  for (const path of launchBoundary(cwd))
    for (const spelling of new Set([path, resolvedPathText(path, true)]))
      for (const root of checkoutBoundaries(spelling)) launch.add(root);
  const external = protectedHostPathResolver(cwd, [...roots, ...launch]);
  const stat = process.platform === "linux" ? "/usr/bin/stat" : undefined;
  if (stat && (!external(stat) || toolHeader(stat) !== "native")) return;
  const configured = process.env.CODEX_SECURITY_GIT;
  const windows = process.platform === "win32";
  const search = process.env.PATH ?? (windows ? "" : "/bin:/usr/bin");
  const candidates =
    configured !== undefined
      ? [configured]
      : search
          .split(delimiter)
          .filter(Boolean)
          .map((directory) =>
            windows
              ? join(directory.replace(/^"|"$/gu, ""), "git.exe")
              : directory + "/git",
          );
  const scripts = configured !== undefined && allowConfiguredScript;
  function allowedImage(candidate: string) {
    const trusted = external(candidate);
    if (!trusted?.isWellFormed()) return false;
    // Restrict both spellings to native executable names for the PE loader.
    if (windows)
      return /\.(exe|com)$/iu.test(candidate) && /\.(exe|com)$/iu.test(trusted);
    const header = toolHeader(candidate);
    if (header === "native") return true;
    return (
      scripts &&
      Array.isArray(header) &&
      header.length === 1 &&
      !!external(header[0]) &&
      toolHeader(header[0]) === "native"
    );
  }
  for (const candidate of candidates) {
    if (
      systemOnly &&
      (windows
        ? !process.env.ProgramFiles ||
          relative(
            join(process.env.ProgramFiles, "Git", "cmd", "git.exe"),
            candidate,
          ) !== ""
        : candidate !== "/usr/bin/git" && candidate !== "/bin/git")
    )
      continue;
    if (
      !candidate ||
      !isAbsolute(candidate) ||
      (windows && /^[\\/](?![\\/])/u.test(candidate)) ||
      (!windows && resolve(candidate) !== candidate)
    )
      continue;
    if (!statSync(candidate, { throwIfNoEntry: false })?.isFile()) continue;
    try {
      accessSync(candidate, constants.X_OK);
    } catch {
      continue;
    }
    if (!allowedImage(candidate)) {
      // Keep the checked Cellar binary even if Homebrew relinks bin/git.
      const git = configured && homebrewGit(cwd, candidate, roots, launch);
      if (git) return { git, stat };
      if (scripts)
        throw new Error(
          "CODEX_SECURITY_GIT must stay outside the protected repository.",
        );
      continue;
    }
    // Preserve the invocation name even when a PATH directory is a link.
    const git = join(canonical(dirname(candidate)), basename(candidate));
    if (git.isWellFormed()) return { git, stat };
  }
}

function run(executable: string, args: string[], env: NodeJS.ProcessEnv) {
  return execFileSync(executable, args, {
    env,
    stdio: ["ignore", "pipe", "ignore"],
    maxBuffer: Infinity,
  });
}

export function filesystemId(value: bigint) {
  const id = BigInt.asUintN(64, value);
  return id < 1n << 63n ? id : "stat:" + id.toString(16);
}

/** Python 3.12 and later saved the 64-bit serial number of a Windows volume.
 * libuv reports its low 32 bits. */
export function sameDevice(saved: unknown, device: bigint | string) {
  if (saved === device) return true;
  if (process.platform !== "win32" || typeof device !== "bigint") return false;
  const serial =
    typeof saved === "string" && /^stat:[0-9a-f]+$/u.test(saved)
      ? BigInt("0x" + saved.slice(5))
      : saved;
  return typeof serial === "bigint" && BigInt.asUintN(32, serial) === device;
}

type GitProbe = (...args: string[]) => Buffer;

// Before Git 2.36, worktree list lacked -z. Its newline-separated output is
// ambiguous. Verify the checkout and administrative directory in both directions.
function registeredByMetadata(root: string, common: string, probe: GitProbe) {
  const line = (text: string) =>
    text.replace(process.platform === "win32" ? /\r?\n$/u : /\n$/u, "");
  const admin = line(decodeUtf8(probe("rev-parse", "--absolute-git-dir")));
  if (!isAbsolute(admin) || !statSync(admin).isDirectory()) return false;
  const dotGit = join(root, ".git");
  const entry = lstatSync(dotGit);
  if (entry.isDirectory())
    return sameFile(admin, common) && sameFile(admin, dotGit);
  if (!entry.isFile()) return false;
  const forward = line(decodeUtf8(readFileSync(dotGit)));
  if (!forward.startsWith("gitdir: ")) return false;
  const pointsTo = (base: string, path: string, expected: string) =>
    !!path && sameFile(isAbsolute(path) ? path : base + sep + path, expected);
  if (!pointsTo(root, forward.slice(8), admin)) return false;
  if (sameFile(admin, common)) {
    const [scope, path, end, ...extra] = decodeUtf8(
      probe(
        "config",
        "--null",
        "--show-scope",
        "--no-includes",
        "--get",
        "core.worktree",
      ),
    ).split("\0");
    return (
      (scope === "local" || scope === "worktree") &&
      end === "" &&
      !extra.length &&
      pointsTo(admin, path, root)
    );
  }
  if (!sameFile(dirname(admin), join(common, "worktrees"))) return false;
  const backlink = join(admin, "gitdir");
  if (!lstatSync(backlink).isFile()) return false;
  const path = line(decodeUtf8(readFileSync(backlink)));
  // A hard link can give another directory the same .git file.
  return pointsTo(admin, path, dotGit) && pointsTo(admin, dirname(path), root);
}

function registeredWorktree(root: string, common: string, probe: GitProbe) {
  let registered;
  try {
    registered = probe("worktree", "list", "--porcelain", "-z");
  } catch (error) {
    // Only a Git usage error can indicate an unsupported option.
    if ((error as { status?: number }).status !== 129) throw error;
    return registeredByMetadata(root, common, probe);
  }
  // A sibling may have a non-UTF-8 path. Never resolve its bytes as U+FFFD.
  const listed = decodePosixBytes(registered)
    .split("\0")
    .some((record) => {
      if (!record.startsWith("worktree ")) return false;
      const path = record.slice("worktree ".length);
      if (!path.isWellFormed() || !isAbsolute(path)) return false;
      try {
        return canonical(path) === root;
      } catch {
        return false; // A prunable sibling worktree can be absent.
      }
    });
  // Git lists a submodule by its Git directory instead of its checkout.
  return listed || registeredByMetadata(root, common, probe);
}

// Older macOS scans stored birth time as floating-point seconds before
// converting back to nanoseconds. Recreate that rounding for old digests only.
function legacyMacBirth(ns: bigint) {
  const seconds =
    Number(ns / 1_000_000_000n) + Number(ns % 1_000_000_000n) * 1e-9;
  return BigInt(Math.trunc(seconds * 1e9));
}

function linuxDirectoryEvidence(stat: string, paths: string[]) {
  const read = (...args: string[]) =>
    decodeUtf8(
      run(stat, [...args, "--", ...paths], { LC_ALL: "C", TZ: "UTC0" }),
    ).split("\n");
  // GNU stat and uutils both print nanoseconds with %w. Only GNU
  // honors precision on %W. A missing birth time prints "-" for %w.
  const metadata = read("--format=%f %i %W %w");
  const filesystems = read("--file-system", "--format=%i");
  return (index: number, ino: bigint) => {
    const row = /^([a-f0-9]+) (\d+) (\d+) [^.]+\.(\d{9}) \+0000$/u.exec(
      metadata[index],
    );
    const filesystem = filesystems[index];
    if (!row || !/^[a-f0-9]{1,16}$/u.test(filesystem)) return;
    const [, mode, inode, seconds, nanos] = row;
    const birth = BigInt(seconds + nanos);
    if ((parseInt(mode, 16) & 0o170000) !== 0o040000) return;
    // Linux coreutils stat prints fsid_t's two words in array order. Reconstruct
    // the 64-bit f_fsid with word 0 in the low 32 bits.
    const words = filesystem.padStart(16, "0");
    const fsid = BigInt("0x" + words.slice(8) + words.slice(0, 8));
    if (BigInt.asUintN(64, ino) !== BigInt(inode)) return;
    return { fsid, birth };
  };
}

function directoryEvidence(stat: string | undefined, paths: string[]) {
  let linux;
  if (process.platform === "linux") {
    if (!stat || !isAbsolute(stat)) return;
    linux = linuxDirectoryEvidence(stat, paths);
  }
  const evidence = [];
  for (const [index, path] of paths.entries()) {
    const info = statSync(path, { bigint: true });
    // Never substitute ctime or mtime for a missing birth time.
    const metadata = linux
      ? linux(index, info.ino)
      : { birth: info.birthtimeNs, fsid: undefined };
    if (!info.isDirectory() || !metadata || metadata.birth <= 0n) return;
    evidence.push({
      path,
      dev: filesystemId(info.dev),
      ino: filesystemId(info.ino),
      ...metadata,
    });
  }
  return evidence;
}

/** The caller selects trusted Git and stat and verifies the saved digest. */
export function gitGeneration(
  path: string,
  git: string,
  stat: string | undefined,
  useVolumes = true,
  serials: (bigint | string)[] = [],
) {
  if (
    (process.platform === "linux" &&
      !["x64", "arm64"].includes(process.arch)) ||
    !isAbsolute(git) ||
    !path.isWellFormed()
  )
    return;
  const env = offlineGitEnvironment();
  const probe = (...args: string[]) =>
    run(git, [...checkoutGitFlags(path), ...args], env);
  try {
    const paths = [
      ["--git-common-dir"],
      ["--git-path", "objects"],
      ["--show-toplevel"],
      ["--show-prefix"],
    ];
    const read = (args: string[]) =>
      decodeUtf8(probe("rev-parse", "--path-format=absolute", ...args));
    const fields = read(paths.flat()).split(
      process.platform === "win32" ? /\r?\n/u : "\n",
    );
    if (fields.pop() !== "" || fields.length < paths.length) return;
    // POSIX checkout paths can contain line feeds. Read those fields
    // individually and remove only Git's final line feed.
    const [common, objects, top, prefix] =
      fields.length === paths.length
        ? fields
        : paths.map((args) => read(args).replace(/\n$/u, ""));
    if (![common, objects, top].every(isAbsolute)) return;
    const root = canonical(top);
    const component = relative(root, canonical(path)).split(sep).join("/");
    if (
      isAbsolute(component) ||
      component === ".." ||
      component.startsWith("../") ||
      prefix !== (component ? component + "/" : "")
    )
      return;
    if (!registeredWorktree(root, common, probe)) return;
    const evidence = directoryEvidence(stat, [
      canonical(common),
      canonical(objects),
    ]);
    if (!evidence) return;
    const scope = component || ".";
    const directory = evidence[0];
    const digest = (tag: string, ...parts: (string | bigint)[]) => {
      const version = tag === "git-generation-v3" ? "v3_" : "";
      const material = [tag, ...parts, scope].join("\0");
      return `repository_${version}sha256_` + hash("sha256", material);
    };
    // v3 substitutes a persistent filesystem ID for the native device number.
    const volumes = useVolumes
      ? macVolumes([...evidence.map((e) => e.path), path])
      : undefined;
    const v3 = directory.fsid !== undefined || !!volumes;
    const mac = process.platform === "darwin";
    const serial = serials.find((saved) =>
      evidence.every((e) => sameDevice(saved, e.dev)),
    );
    const generationDigest = (
      previous: boolean,
      rounded = previous && mac,
      device = serial,
    ) =>
      digest(
        v3 && !previous ? "git-generation-v3" : "git-generation-v2",
        ...evidence.flatMap((e, index) => [
          e.path,
          previous
            ? (device ?? e.dev)
            : (volumes?.[index].uuid ?? e.fsid ?? e.dev),
          e.ino,
          rounded ? legacyMacBirth(e.birth) : e.birth,
        ]),
      );
    const generation = generationDigest(false);
    const legacy = (...parts: (string | bigint)[]) =>
      digest(
        "git-common-dir",
        directory.path,
        directory.dev,
        directory.ino,
        ...parts,
      );
    return {
      generation,
      previous:
        v3 || mac || serial !== undefined ? generationDigest(true) : generation,
      volumes: volumes && {
        target: volumes[2],
        created: Math.max(volumes[0].created, volumes[1].created),
        shared: volumes.every((volume) => volume.uuid === volumes[0].uuid),
        // Keep both v2 birth-time encodings. A saved checkout device can
        // identify both Git directories only when they shared a volume.
        prior(device?: bigint) {
          if (device !== undefined && volumes[0].uuid !== volumes[1].uuid)
            return [];
          return [
            generationDigest(true, false, device),
            generationDigest(true, true, device),
          ];
        },
      },
      legacy: legacy(directory.birth),
      // The Git store can be replaced while the checkout and HEAD stay put.
      // Check the pinned directories without running Git under a writer lock.
      current: () =>
        evidence.every(({ path, dev, ino }) => {
          const info = lstatSync(path, { bigint: true, throwIfNoEntry: false });
          return (
            info?.isDirectory() &&
            filesystemId(info.dev) === dev &&
            filesystemId(info.ino) === ino
          );
        }),
      predates: (time: bigint) => evidence.every((e) => e.birth <= time),
      matchesPreview(stored: string) {
        if (stored === legacy()) return true;
        try {
          const description = lstatSync(join(directory.path, "description"), {
            bigint: true,
          });
          return (
            description.isFile() &&
            stored ===
              legacy(
                "git-description",
                filesystemId(description.dev),
                filesystemId(description.ino),
                description.ctimeNs,
              )
          );
        } catch {
          return false;
        }
      },
      root,
      relative: scope,
    };
  } catch {
    // Failed probes and undecodable paths cannot establish ownership.
    return;
  }
}
