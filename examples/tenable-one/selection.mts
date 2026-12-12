import { randomUUID } from "node:crypto";
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  openSync,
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
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join("-");
}

function validateRepository(url: string) {
  // Check the original spelling too. URL parsers repair slashes and discard controls.
  const match = /^https:\/\/([^/?#]+)(\/[^?#]*)?$/iu.exec(url);
  if (
    !match ||
    match[1]!.includes("@") ||
    /[\\\p{Cc}\u2028\u2029]/u.test(url) ||
    !URL.canParse(url)
  )
    throw new Error(
      "--repository-url must be a sanitized HTTPS URL without credentials, query or fragment",
    );
  if (!match[2]?.replaceAll("/", ""))
    throw new Error("--repository-url must include a repository path");
}

export interface Selection {
  asset: Record<string, string>;
  findings: Record<string, string | number>[];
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
  // On Linux write through the pinned directory. Elsewhere, verify the
  // directory's identity again after the network calls and before linking.
  const parent =
    process.platform === "linux"
      ? openSync(directory, constants.O_DIRECTORY | constants.O_NOFOLLOW)
      : undefined;
  const root = parent === undefined ? directory : "/proc/self/fd/" + parent;
  try {
    const info =
      parent === undefined
        ? lstatSync(directory, { bigint: true })
        : fstatSync(parent, { bigint: true });
    function checkParent() {
      const selected = lstatSync(directory, { bigint: true });
      if (
        !selected.isDirectory() ||
        selected.dev !== info.dev ||
        selected.ino !== info.ino ||
        realpathSync.native(directory) !== resolve(directory) ||
        (parent !== undefined &&
          realpathSync.native(root) !== resolve(directory)) ||
        (process.geteuid &&
          (selected.uid !== BigInt(process.geteuid()) ||
            (selected.mode & 0o022n) !== 0n))
      )
        throw new Error(
          "Use a canonical output directory owned by you and writable only by you",
        );
    }
    checkParent();
    const target = join(root, name);
    if (lstatSync(target, { throwIfNoEntry: false }))
      throw new Error("Selection file already exists: " + output);
    const { asset, findings } = await collect();
    checkParent();
    const selection = {
      format: "tenable-one-code-repository/v1",
      asset,
      repository_url: url,
      findings,
    };
    const staged = join(root, ".tenable-" + randomUUID());
    const fd = openSync(staged, "wx", 0o600);
    try {
      try {
        if (process.platform !== "win32") fchmodSync(fd, 0o600);
        writeFileSync(fd, JSON.stringify(selection, null, 2) + "\n");
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      checkParent();
      linkSync(staged, target);
    } finally {
      unlinkSync(staged);
    }
    return findings.length;
  } finally {
    if (parent !== undefined) closeSync(parent);
  }
}
