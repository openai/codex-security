import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import { realpathSync, lstatSync, statSync } from "node:fs";
import { isAbsolute, relative, join } from "node:path";
import { offlineGitEnvironment } from "../helpers/inventory-git.ts";

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function canonical(path: string): string {
  return utf8.decode(realpathSync.native(path, { encoding: "buffer" }));
}

function run(executable: string, args: string[], env: NodeJS.ProcessEnv) {
  return utf8.decode(
    execFileSync(executable, args, {
      env,
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: Infinity,
    }),
  );
}

export function filesystemId(value: bigint) {
  const id = BigInt.asUintN(64, value);
  return id < 1n << 63n ? id : "stat:" + id.toString(16);
}

function directoryEvidence(stat: string, paths: string[]) {
  const read = (...args: string[]) =>
    run(stat, [...args, "--", ...paths], { LC_ALL: "C", TZ: "UTC0" }).split(
      "\n",
    );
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
export function linuxGitGeneration(path: string, git: string, stat: string) {
  if (
    process.platform !== "linux" ||
    !["x64", "arm64"].includes(process.arch) ||
    !isAbsolute(git) ||
    !isAbsolute(stat) ||
    !path.isWellFormed()
  )
    return;
  const env = offlineGitEnvironment();
  const probe = (...args: string[]) =>
    run(
      git,
      [
        "-c",
        "core.fsmonitor=false",
        "-c",
        "i18n.logOutputEncoding=UTF-8",
        "-C",
        path,
        ...args,
      ],
      env,
    );
  try {
    const fields = probe(
      "rev-parse",
      "--path-format=absolute",
      "--git-common-dir",
      "--git-path",
      "objects",
      "--show-toplevel",
      "--show-prefix",
    ).split("\n");
    // Extra line feeds make the fields ambiguous. Defer those paths.
    if (fields.length !== 5 || fields[4] !== "") return;
    const [common, objects, top, prefix] = fields;
    if (![common, objects, top].every(isAbsolute)) return;
    const root = canonical(top);
    const component = relative(root, canonical(path));
    if (
      component === ".." ||
      component.startsWith("../") ||
      prefix !== (component ? component + "/" : "")
    )
      return;
    const registered = probe("worktree", "list", "--porcelain", "-z");
    if (!registered.split("\0").includes("worktree " + root)) return;
    const evidence = directoryEvidence(stat, [
      canonical(common),
      canonical(objects),
    ]);
    if (!evidence) return;
    const scope = component || ".";
    const [directory, objectsDir] = evidence;
    const digest = (...parts: (string | bigint)[]) =>
      "repository_sha256_" + hash("sha256", parts.join("\0"));
    const fieldsFor = (device: "fsid" | "dev") =>
      evidence.flatMap((e) => [e.path, e[device], e.ino, e.birth]);
    const material = ["git-generation-v3", ...fieldsFor("fsid"), scope].join(
      "\0",
    );
    const legacyPrefix = [
      "git-common-dir",
      directory.path,
      directory.dev,
      directory.ino,
    ];
    return {
      generation: "repository_v3_sha256_" + hash("sha256", material),
      previous: digest("git-generation-v2", ...fieldsFor("dev"), scope),
      legacy: digest(...legacyPrefix, directory.birth, scope),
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
