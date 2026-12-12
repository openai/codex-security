import { createHash, randomUUID } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  unlinkSync,
  writeFileSync,
  type BigIntStats,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { ancestors } from "../helpers/inventory-paths";
import { openScanReadRoot, scanParentProblem } from "../scan-read-root";
import { trackingPortableRelativePath } from "../tracking-contract-compat";

type Reader = ReturnType<typeof openScanReadRoot>;
const directoryFlags =
  constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const manifest = "scan-manifest.json";
const manifestChanged = "The sealed scan manifest changed after completion.";

function same(a: BigIntStats, b: BigIntStats) {
  return a.dev === b.dev && a.ino === b.ino;
}
function sameVersion(a: BigIntStats, b: BigIntStats) {
  return (
    same(a, b) &&
    a.size === b.size &&
    a.mtimeNs === b.mtimeNs &&
    a.ctimeNs === b.ctimeNs
  );
}
function privateDirectory(info: BigIntStats) {
  if (
    !info.isDirectory() ||
    info.uid !== BigInt(process.geteuid!()) ||
    info.mode & 0o022n
  )
    throw new Error(
      "Patch directories must be private, user-owned directories.",
    );
}

export function verifySeal(reader: Reader, expected: string) {
  const file = reader.openFile(manifest);
  if (!file) throw new Error(manifestChanged);
  try {
    const before = file.stat();
    const buffer = Buffer.allocUnsafe(64 * 1024);
    const digest = createHash("sha256");
    for (;;) {
      const chunk = file.read(buffer);
      if (!chunk.length) break;
      digest.update(chunk);
    }
    if (
      !sameVersion(before, file.stat()) ||
      "sha256:" + digest.digest("hex") !== expected
    )
      throw new Error(manifestChanged);
    return before;
  } finally {
    file.close();
  }
}

// Publish complete bytes without replacing an existing name. File and
// directory entries must be durable before SQLite commits the patch path.
function install(
  dir: string,
  reader: Reader,
  path: string,
  bytes: Buffer,
  existing: boolean,
) {
  const parts = trackingPortableRelativePath(path, "Patch path").split("/");
  const name = parts.pop()!;
  const fds: number[] = [];
  let parent = dir;
  try {
    for (const part of ["", ...parts]) {
      const child = part ? join(parent, part) : dir;
      if (part && !existing) {
        try {
          mkdirSync(child, { mode: 0o700 });
        } catch (e) {
          if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
        }
      }
      const fd = openSync(child, directoryFlags);
      fds.push(fd);
      const info = fstatSync(fd, { bigint: true });
      privateDirectory(info);
      if (!part && !same(info, reader.verify()))
        throw new Error("Scan directory changed.");
      parent = "/proc/self/fd/" + fd;
    }
    const destination = join(parent, name);
    if (!existing && !lstatSync(destination, { throwIfNoEntry: false })) {
      const staging = join(parent, randomUUID() + ".tmp");
      const fd = openSync(staging, "wx", 0o600);
      try {
        writeFileSync(fd, bytes);
        fsyncSync(fd);
        linkSync(staging, destination);
      } finally {
        closeSync(fd);
        unlinkSync(staging);
      }
    }
    const fd = openSync(
      destination,
      constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW,
    );
    try {
      const info = fstatSync(fd, { bigint: true });
      if (
        !info.isFile() ||
        info.uid !== BigInt(process.geteuid!()) ||
        info.mode & 0o022n ||
        info.nlink !== 1n
      )
        throw new Error(
          "Patch path must identify a private scan-local regular file.",
        );
      fsyncSync(fd);
      for (const dirFd of fds.toReversed()) fsyncSync(dirFd);
      return info;
    } finally {
      closeSync(fd);
    }
  } finally {
    for (const fd of fds) closeSync(fd);
  }
}

function verifyName(
  reader: Reader,
  path: string,
  version: BigIntStats,
  message: string,
) {
  const file = reader.openFile(path);
  if (!file) throw new Error(message);
  try {
    if (!sameVersion(version, file.stat())) throw new Error(message);
  } finally {
    file.close();
  }
}

export async function saveReviewedPatch(
  database: DatabaseSync,
  scanId: string,
  path: string,
  bytes: Buffer,
  existing: boolean,
) {
  const row = database
    .prepare(
      "SELECT json_quote(scan_dir) AS path, seal_manifest_digest FROM scans WHERE id=?",
    )
    .get(scanId)!;
  const dir = JSON.parse(String(row.path)) as string;
  // Legacy seals require full artifact verification by the original finalizer.
  if (
    !row.seal_manifest_digest ||
    process.platform !== "linux" ||
    !dir.isWellFormed() ||
    resolve(dir) !== dir
  )
    return;
  let reader: Reader | undefined;
  try {
    for (const parent of ancestors(dirname(dir))) {
      const problem = scanParentProblem(lstatSync(parent), process.geteuid!());
      if (problem) throw new Error("Scan output parent " + problem + ".");
    }
    reader = openScanReadRoot(dir, true);
    privateDirectory(reader.verify());
    const seal = verifySeal(reader, String(row.seal_manifest_digest));
    const file = install(dir, reader, path, bytes, existing);
    if (!(await reader.matches(path, bytes)))
      throw new Error("Patch digest does not match the scan-local patch file.");
    verifyName(reader, manifest, seal, manifestChanged);
    verifyName(
      reader,
      path,
      file,
      "The scan-local patch changed during generation.",
    );
    return true;
  } catch (error) {
    throw new Error(
      "Could not save the remediation patch: " + (error as Error).message,
    );
  } finally {
    reader?.close();
  }
}
