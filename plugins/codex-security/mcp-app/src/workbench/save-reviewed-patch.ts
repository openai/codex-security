import { loadSealedContract } from "../sealed-contract";
import { randomUUID } from "node:crypto";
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
import { join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import {
  openScanReadRoot,
  requireScanParents,
  sameVersion,
} from "../scan-read-root";
import { portableRelativePath } from "../contract-values";

type Reader = ReturnType<typeof openScanReadRoot>;
const directoryFlags =
  constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const manifest = "scan-manifest.json";
const manifestChanged = "The sealed scan manifest changed after completion.";

function same(a: BigIntStats, b?: BigIntStats) {
  return a.dev === b?.dev && a.ino === b.ino;
}
const unchanged = (path: string, info: BigIntStats) =>
  same(info, lstatSync(path, { bigint: true, throwIfNoEntry: false }));
function privateDirectory(info: BigIntStats) {
  if (
    !info.isDirectory() ||
    (process.geteuid && info.uid !== BigInt(process.geteuid())) ||
    (process.geteuid && info.mode & 0o022n)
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
    if (!file.matchesSha256(before, expected)) throw new Error(manifestChanged);
    return before;
  } finally {
    file.close();
  }
}

function verifyName(
  reader: Reader,
  path: string,
  version: BigIntStats,
  message: string,
) {
  if (!sameVersion(version, reader.statFile(path))) throw new Error(message);
}

function patchBinding(database: DatabaseSync, scanId: string) {
  const row = database
    .prepare(
      "SELECT json_quote(scan_dir) AS path,seal_manifest_digest FROM scans WHERE id=?",
    )
    .get(scanId);
  if (!row) throw new Error("Codex Security scan not found.");
  return {
    directory: JSON.parse(String(row.path)) as string,
    digest: row.seal_manifest_digest,
  };
}
function saveError(error: unknown) {
  return new Error(
    "Could not save the remediation patch: " + (error as Error).message,
    { cause: error },
  );
}

// Hash and stage before taking the writer lock. A cancellation or replacement
// during I/O must win the subsequent compare-and-swap on the attempt.
export async function prepareReviewedPatch(
  database: DatabaseSync,
  scanId: string,
  path: string,
  bytes: Buffer,
  existing: boolean,
) {
  const { directory, digest } = patchBinding(database, scanId);
  const fds: number[] = [];
  const folders = new Map<string, BigIntStats>();
  let reader: Reader | undefined;
  let staging: { path: string; info: BigIntStats } | undefined;
  function intact(cleanup = false) {
    // Linux staging paths are anchored to the open parent even after a rename.
    if (!cleanup || process.platform !== "linux")
      for (const [path, info] of folders)
        if (!unchanged(path, info)) return false;
    return !staging || unchanged(staging.path, staging.info);
  }
  function close() {
    try {
      if (staging && intact(true)) unlinkSync(staging.path);
    } finally {
      for (const fd of fds) closeSync(fd);
      reader?.close();
    }
  }
  try {
    const uid = process.geteuid?.();
    if (!directory.isWellFormed() || resolve(directory) !== directory)
      throw new Error("Invalid scan directory.");
    if (uid !== undefined) requireScanParents(directory, uid);
    const root = (reader = openScanReadRoot(directory, true));
    privateDirectory(root.verify());
    // Legacy rows have no saved pin. Validate their whole artifact set, then
    // hold the verified manifest identity through publication as for a new scan.
    const pin =
      digest === null
        ? "sha256:" +
          (
            await loadSealedContract(directory, {
              expectedScanId: scanId,
              profile: "tracking",
            })
          ).fileDigests.get(manifest)
        : String(digest);
    const seal = verifySeal(root, pin);
    const parts = portableRelativePath(path, "Patch path").split("/");
    const name = parts.pop()!;
    let parent = directory;
    for (const part of ["", ...parts]) {
      const child = part ? join(parent, part) : directory;
      if (part && !existing) {
        try {
          mkdirSync(child, { mode: 0o700 });
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
        }
      }
      const info = lstatSync(child, { bigint: true });
      privateDirectory(info);
      if (!part && !same(info, root.verify()))
        throw new Error("Scan directory changed.");
      folders.set(child, info);
      parent = child;
      if (process.platform !== "win32") {
        const fd = openSync(child, directoryFlags);
        fds.push(fd);
        if (!same(info, fstatSync(fd, { bigint: true })))
          throw new Error("Patch directory changed.");
        if (process.platform === "linux") parent = "/proc/self/fd/" + fd;
      }
    }
    const destination = join(parent, name);
    if (!existing && !lstatSync(destination, { throwIfNoEntry: false })) {
      const temp = join(parent, randomUUID() + ".tmp");
      const fd = openSync(temp, "wx", 0o600);
      try {
        // On Windows the handle can report a narrower volume serial than the path.
        const opened = fstatSync(fd, { bigint: true });
        const info = lstatSync(temp, { bigint: true });
        if (
          !info.isFile() ||
          info.ino !== opened.ino ||
          (process.platform !== "win32" && info.dev !== opened.dev)
        )
          throw new Error("Staged patch changed.");
        staging = { path: temp, info };
        writeFileSync(fd, bytes);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
    }
    const verify = () => {
      const current = patchBinding(database, scanId);
      if (current.directory !== directory || current.digest !== digest)
        throw new Error(manifestChanged);
      if (!intact()) throw new Error("Patch directory changed.");
      verifyName(root, manifest, seal, manifestChanged);
    };
    return {
      close,
      async publish() {
        try {
          verify();
          if (staging) {
            // A concurrent winner may already have published exactly these bytes.
            try {
              linkSync(staging.path, destination);
            } catch (error) {
              if ((error as NodeJS.ErrnoException).code !== "EEXIST")
                throw error;
            }
            unlinkSync(staging.path);
            staging = undefined;
          }
          const saved = root.openFile(path);
          if (!saved) throw new Error("Patch file changed during generation.");
          try {
            const info = saved.stat();
            if (
              !info.isFile() ||
              info.nlink !== 1n ||
              (uid !== undefined &&
                (info.uid !== BigInt(uid) || info.mode & 0o022n))
            )
              throw new Error(
                "Patch path must identify a private scan-local regular file.",
              );
            if (!(await root.matches(path, bytes)))
              throw new Error(
                "Patch digest does not match the scan-local patch file.",
              );
            // Windows FlushFileBuffers requires a handle with write access.
            const fd = openSync(
              destination,
              process.platform === "win32"
                ? constants.O_RDWR
                : constants.O_RDONLY |
                    constants.O_NONBLOCK |
                    constants.O_NOFOLLOW,
            );
            try {
              if (!sameVersion(info, fstatSync(fd, { bigint: true })))
                throw new Error("Patch file changed during generation.");
              fsyncSync(fd);
              for (const dirFd of fds.toReversed()) fsyncSync(dirFd);
            } finally {
              closeSync(fd);
            }
            verify();
            verifyName(
              root,
              path,
              info,
              "The scan-local patch changed during generation.",
            );
          } finally {
            saved.close();
          }
        } catch (error) {
          throw saveError(error);
        }
      },
    };
  } catch (error) {
    close();
    throw saveError(error);
  }
}
