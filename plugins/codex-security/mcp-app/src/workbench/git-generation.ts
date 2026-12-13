import { execFileSync } from "node:child_process";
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
import { sameFile } from "../helpers/inventory-paths.ts";
import { decodePosixBytes } from "../helpers/posix-path.ts";

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function canonical(path: string): string {
  return utf8.decode(realpathSync.native(path, { encoding: "buffer" }));
}

// Treat every recorded and live checkout as untrusted, including the path
// reached through each symlink. Schema migrations require a native image.
export function repositoryTools(
  roots: Set<string>,
  allowConfiguredScript: boolean,
) {
  const external = protectedHostPathResolver(process.cwd(), [...roots]);
  const stat = process.platform === "linux" ? "/usr/bin/stat" : undefined;
  if (stat && (!external(stat) || toolHeader(stat) !== "native")) return;
  const configured = process.env.CODEX_SECURITY_GIT;
  const windows = process.platform === "win32";
  const candidates =
    configured === undefined
      ? (process.env.PATH ?? (windows ? "" : "/bin:/usr/bin"))
          .split(delimiter)
          .map((directory) =>
            windows
              ? join(directory.replace(/^"|"$/gu, ""), "git.exe")
              : directory
                ? directory + "/git"
                : "git",
          )
      : [configured];
  for (const candidate of candidates) {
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
    const trusted = external(candidate);
    const header = windows ? undefined : toolHeader(candidate);
    // Windows invokes the PE loader directly. Restrict both spellings to
    // native executable names so command scripts cannot be dispatched.
    if (
      !trusted?.isWellFormed() ||
      !(windows
        ? /\.(exe|com)$/iu.test(candidate) && /\.(exe|com)$/iu.test(trusted)
        : header === "native" ||
          (configured !== undefined &&
            allowConfiguredScript &&
            Array.isArray(header) &&
            header.length === 1 &&
            !!external(header[0]) &&
            toolHeader(header[0]) === "native"))
    ) {
      if (configured !== undefined && allowConfiguredScript)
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

type GitProbe = (...args: string[]) => Buffer;

// Before Git 2.36, worktree list lacked -z. Its newline-separated output is
// ambiguous. Verify the checkout and administrative directory in both directions.
function registeredByMetadata(root: string, common: string, probe: GitProbe) {
  const line = (text: string) =>
    text.replace(process.platform === "win32" ? /\r?\n$/u : /\n$/u, "");
  const admin = line(utf8.decode(probe("rev-parse", "--absolute-git-dir")));
  if (!isAbsolute(admin) || !statSync(admin).isDirectory()) return false;
  const dotGit = join(root, ".git");
  const entry = lstatSync(dotGit);
  if (entry.isDirectory())
    return sameFile(admin, common) && sameFile(admin, dotGit);
  if (!entry.isFile()) return false;
  const forward = line(utf8.decode(readFileSync(dotGit)));
  if (!forward.startsWith("gitdir: ")) return false;
  const pointsTo = (base: string, path: string, expected: string) =>
    !!path && sameFile(isAbsolute(path) ? path : base + sep + path, expected);
  if (!pointsTo(root, forward.slice(8), admin)) return false;
  if (sameFile(admin, common)) {
    const [scope, path, end, ...extra] = utf8
      .decode(
        probe(
          "config",
          "--null",
          "--show-scope",
          "--no-includes",
          "--get",
          "core.worktree",
        ),
      )
      .split("\0");
    return (
      (scope === "local" || scope === "worktree") &&
      end === "" &&
      !extra.length &&
      pointsTo(admin, path, root)
    );
  }
  if (!sameFile(dirname(admin), join(common, "worktrees"))) return false;
  const backlink = join(admin, "gitdir");
  return (
    lstatSync(backlink).isFile() &&
    pointsTo(admin, line(utf8.decode(readFileSync(backlink))), dotGit)
  );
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
  return decodePosixBytes(registered)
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
}

// Older macOS scans stored birth time as floating-point seconds before
// converting back to nanoseconds. Recreate that rounding for old digests only.
function legacyMacBirth(ns: bigint) {
  const seconds =
    Number(ns / 1_000_000_000n) + Number(ns % 1_000_000_000n) * 1e-9;
  return BigInt(Math.trunc(seconds * 1e9));
}

function directoryEvidence(stat: string | undefined, paths: string[]) {
  if (process.platform !== "linux") {
    // v2 binds both directories by native device, inode and birth time.
    // Never substitute ctime (which changes on metadata updates) or mtime.
    const evidence = [];
    for (const path of paths) {
      const info = statSync(path, { bigint: true });
      if (!info.isDirectory() || info.birthtimeNs <= 0n) return;
      evidence.push({
        path,
        dev: filesystemId(info.dev),
        ino: filesystemId(info.ino),
        birth: info.birthtimeNs,
      });
    }
    return evidence;
  }
  if (!stat || !isAbsolute(stat)) return;
  const read = (...args: string[]) =>
    utf8
      .decode(run(stat, [...args, "--", ...paths], { LC_ALL: "C", TZ: "UTC0" }))
      .split("\n");
  // GNU stat and uutils both print nanoseconds with %w. Only GNU
  // honors precision on %W. A missing birth time prints "-" for %w.
  const metadata = read("--format=%f %i %W %w");
  const filesystems = read("--file-system", "--format=%i");
  const evidence: {
    path: string;
    fsid: bigint;
    dev: bigint | string;
    ino: bigint | string;
    birth: bigint;
  }[] = [];
  for (const [index, path] of paths.entries()) {
    const row = /^([a-f0-9]+) (\d+) (\d+) [^.]+\.(\d{9}) \+0000$/u.exec(
      metadata[index],
    );
    const filesystem = filesystems[index];
    if (!row || !/^[a-f0-9]{1,16}$/u.test(filesystem)) return;
    const [, mode, inode, seconds, nanos] = row;
    const birth = BigInt(seconds + nanos);
    if ((parseInt(mode, 16) & 0o170000) !== 0o040000 || birth === 0n) return;
    // Linux coreutils stat prints fsid_t's two words in array order. Reconstruct
    // the 64-bit f_fsid with word 0 in the low 32 bits.
    const words = filesystem.padStart(16, "0");
    const fsid = BigInt("0x" + words.slice(8) + words.slice(0, 8));
    const id = BigInt(inode);
    const info = statSync(path, { bigint: true });
    if (BigInt.asUintN(64, info.ino) !== id || !info.isDirectory()) return;
    evidence.push({
      path,
      fsid,
      dev: filesystemId(info.dev),
      ino: filesystemId(id),
      birth,
    });
  }
  return evidence;
}

/** The caller selects trusted Git and stat and verifies the saved digest. */
export function gitGeneration(
  path: string,
  git: string,
  stat: string | undefined,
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
    const fields = utf8
      .decode(
        probe(
          "rev-parse",
          "--path-format=absolute",
          "--git-common-dir",
          "--git-path",
          "objects",
          "--show-toplevel",
          "--show-prefix",
        ),
      )
      .split(process.platform === "win32" ? /\r?\n/u : "\n");
    // Extra line feeds make the fields ambiguous. Defer those paths.
    if (fields.length !== 5 || fields[4] !== "") return;
    const [common, objects, top, prefix] = fields;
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
    const [directory, objectsDir] = evidence;
    const digest = (...parts: (string | bigint)[]) =>
      "repository_sha256_" + hash("sha256", parts.join("\0"));
    const version2 = (rounded: boolean) =>
      digest(
        "git-generation-v2",
        ...evidence.flatMap((e) => [
          e.path,
          e.dev,
          e.ino,
          rounded ? legacyMacBirth(e.birth) : e.birth,
        ]),
        scope,
      );
    let generation = version2(false);
    const previous =
      process.platform === "darwin" ? version2(true) : generation;
    if ("fsid" in directory && "fsid" in objectsDir) {
      const material = [
        "git-generation-v3",
        ...[directory, objectsDir].flatMap((e) => [
          e.path,
          e.fsid,
          e.ino,
          e.birth,
        ]),
        scope,
      ].join("\0");
      generation = "repository_v3_sha256_" + hash("sha256", material);
    }
    const legacyPrefix = [
      "git-common-dir",
      directory.path,
      directory.dev,
      directory.ino,
    ];
    return {
      generation,
      previous,
      legacy: digest(...legacyPrefix, directory.birth, scope),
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
      predates: (time: bigint) =>
        directory.birth <= time && objectsDir.birth <= time,
      matchesPreview(stored: string) {
        if (stored === digest(...legacyPrefix, scope)) return true;
        try {
          const description = lstatSync(join(directory.path, "description"), {
            bigint: true,
          });
          return (
            description.isFile() &&
            stored ===
              digest(
                ...legacyPrefix,
                "git-description",
                filesystemId(description.dev),
                filesystemId(description.ino),
                description.ctimeNs,
                scope,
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
