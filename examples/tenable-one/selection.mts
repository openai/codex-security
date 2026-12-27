import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  type BigIntStats,
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  openSync,
  readFileSync,
  realpathSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";

export function uuid(value: string) {
  const hex = value
    .replace(/^urn:uuid:/u, "")
    .replace(/^\{(.*)\}$/u, "$1")
    .replaceAll("-", "")
    .toLowerCase();
  if (!/^[a-f0-9]{32}$/u.test(hex)) throw new Error("Invalid UUID");
  return hex.replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/u, "$1-$2-$3-$4-$5");
}

function validateRepository(url: string) {
  // Check the original spelling too. URL parsers repair slashes and discard controls.
  const parsed = URL.parse(url);
  if (
    !parsed ||
    !/^https:\/\/[^/?#@]+(?:\/[^?#]*)?$/iu.test(url) ||
    /[\\\p{Cc}\u2028\u2029]/u.test(url)
  )
    throw new Error(
      "--repository-url must be a sanitized HTTPS URL without credentials, query or fragment",
    );
  if (!parsed.pathname.replaceAll("/", ""))
    throw new Error("--repository-url must include a repository path");
}

export interface Selection {
  asset: Record<string, string>;
  findings: Record<string, string | number>[];
}

function checkParent(directory: string, root: string, info: BigIntStats) {
  const selected = lstatSync(directory, { bigint: true });
  if (
    !selected.isDirectory() ||
    selected.dev !== info.dev ||
    selected.ino !== info.ino ||
    realpathSync.native(directory) !== resolve(directory) ||
    (root !== directory && realpathSync.native(root) !== resolve(directory)) ||
    (process.geteuid &&
      (selected.uid !== BigInt(process.geteuid()) ||
        (selected.mode & 0o022n) !== 0n))
  )
    throw new Error(
      "Use a canonical output directory owned by you and writable only by you",
    );
}

function publish(
  directory: string,
  root: string,
  info: BigIntStats,
  name: string,
  bytes: string | Buffer,
) {
  const staged = join(root, ".tenable-" + randomUUID());
  const fd = openSync(staged, "wx", 0o600);
  try {
    try {
      if (process.platform !== "win32") fchmodSync(fd, 0o600);
      writeFileSync(fd, bytes);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    checkParent(directory, root, info);
    linkSync(staged, join(root, name));
  } finally {
    unlinkSync(staged);
  }
}

export async function saveSelection(
  output: string,
  url: string,
  collect: () => Promise<Selection>,
) {
  validateRepository(url);
  const directory = dirname(output),
    name = basename(output);
  if (
    !name ||
    name === "." ||
    name === ".." ||
    directory.split(/[\\/]/u).includes("..") ||
    (process.platform === "win32" && name.includes(":"))
  )
    throw new Error("Invalid output path");
  const parent =
    process.platform !== "win32"
      ? openSync(directory, constants.O_DIRECTORY | constants.O_NOFOLLOW)
      : undefined;
  const root =
    process.platform === "linux" ? "/proc/self/fd/" + parent : directory;
  try {
    const info =
      parent === undefined
        ? lstatSync(directory, { bigint: true })
        : fstatSync(parent, { bigint: true });
    checkParent(directory, root, info);
    const target = join(root, name);
    if (lstatSync(target, { throwIfNoEntry: false }))
      throw new Error("Selection file already exists: " + output);
    const { asset, findings } = await collect();
    checkParent(directory, root, info);
    const selection = {
      format: "tenable-one-code-repository/v1",
      asset,
      repository_url: url,
      findings,
    };
    const bytes = JSON.stringify(selection, null, 2) + "\n";
    if (parent !== undefined && process.platform !== "linux") {
      // Without /proc/self/fd, use a private working directory for relative
      // file operations. Pass the reviewed directory as fd 3 and JSON on stdin.
      const result = spawnSync(
        process.execPath,
        [import.meta.filename, resolve(directory), name],
        {
          input: bytes,
          stdio: ["pipe", "ignore", "pipe", parent],
          encoding: "utf8",
        },
      );
      if (result.error) throw result.error;
      if (result.status !== 0)
        throw new Error(
          result.stderr.trimEnd() ||
            `Selection writer exited with ${result.signal ?? result.status}`,
        );
    } else {
      publish(directory, root, info, name, bytes);
    }
    return findings.length;
  } finally {
    if (parent !== undefined) closeSync(parent);
  }
}

// Enter the output directory only after the standalone writer has loaded.
if (import.meta.main ?? import.meta.filename === process.argv[1]) {
  try {
    const directory = process.argv[2]!;
    const name = basename(process.argv[3]!);
    const info = fstatSync(3, { bigint: true });
    const bytes = readFileSync(0);
    process.chdir(directory);
    const current = lstatSync(".", { bigint: true });
    if (current.dev !== info.dev || current.ino !== info.ino)
      throw new Error("Output directory changed");
    checkParent(directory, ".", info);
    publish(directory, ".", info, name, bytes);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
