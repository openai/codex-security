import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import { realpathSync } from "node:fs";
import { isAbsolute, relative } from "node:path";
import { offlineGitEnvironment } from "../helpers/inventory-git";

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

function directoryEvidence(stat: string, paths: string[]) {
  const read = (...args: string[]) =>
    run(stat, [...args, "--", ...paths], { LC_ALL: "C", TZ: "UTC0" }).split(
      "\n",
    );
  // GNU stat and uutils both print nanoseconds with %w. Only GNU
  // honors precision on %W. A missing birth time prints "-" for %w.
  const metadata = read("--format=%f %i %W %w");
  const filesystems = read("--file-system", "--format=%i");
  const evidence: string[] = [];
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
    evidence.push(
      path,
      String(fsid),
      id < 1n << 63n ? inode : "stat:" + id.toString(16),
      String(birth),
    );
  }
  return evidence;
}

/** The caller selects trusted Git and stat and verifies the saved digest. */
export function linuxGitGeneration(
  path: string,
  git: string,
  stat: string,
): { generation: string; root: string; relative: string } | undefined {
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
    const material = ["git-generation-v3", ...evidence, scope].join("\0");
    return {
      generation: "repository_v3_sha256_" + hash("sha256", material),
      root,
      relative: scope,
    };
  } catch {
    // Failed probes and undecodable paths cannot establish ownership.
    return;
  }
}
