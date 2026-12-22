import { statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { macVolumes } from "./mac-volume";
import { databaseDecoder } from "./database";
import { repositoryScope } from "./repository-scope";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import { resolvedPathText } from "../helpers/helper-files";
import { filesystemId, sameDevice } from "./git-generation";

function storedId(saved: SQLOutputValue) {
  return typeof saved === "number" && Number.isSafeInteger(saved)
    ? BigInt(saved)
    : saved;
}

// An offline target may have missed the volume migration. Reuse a live UUID
// only after the Git digests, directory owners and volume dates all verify.
export function savedVolume(
  database: DatabaseSync,
  path: string,
  volume: SQLOutputValue,
  revision: SQLOutputValue,
) {
  if (
    process.platform !== "darwin" ||
    volume != null ||
    revision === "unversioned"
  )
    return volume;
  return (
    repositoryScope(database, path, databaseDecoder(database))?.volume ?? null
  );
}

/** Check the recorded directory itself, before and after reading a checkout. */
export function checkoutFailure(
  path: string,
  inode: SQLOutputValue,
  device: SQLOutputValue,
  volume: SQLOutputValue,
  requireDevice = process.platform !== "linux",
) {
  if (resolve(path) !== path) return;
  const replaced =
    "Remediation is unavailable because the selected checkout path was replaced. Start a new scan.";
  try {
    const metadata = statSync(path, { bigint: true });
    if (!metadata.isDirectory() || resolvedPathText(path) !== path)
      return replaced;
    if (inode === null || device === null)
      return "Remediation is unavailable because this scan does not record checkout identity. Start a new scan.";
    // Linux device numbers can change across remounts. Elsewhere the
    // directory's native file ID is unique only within its volume.
    return storedId(inode) === filesystemId(metadata.ino) &&
      (volume != null
        ? macVolumes([path])?.[0].uuid === volume
        : !requireDevice ||
          sameDevice(storedId(device), filesystemId(metadata.dev)))
      ? null
      : replaced;
  } catch (error) {
    const { code, errno } = error as NodeJS.ErrnoException;
    if (code === "ENOTDIR") return replaced;
    if (code === "ENOENT") {
      // Windows can report ENOENT for a path beneath a regular file.
      while (path !== dirname(path)) {
        path = dirname(path);
        const parent = statSync(path, { throwIfNoEntry: false });
        if (parent) {
          if (!parent.isDirectory()) return replaced;
          break;
        }
      }
    }
    if (code === "ENOENT" || typeof errno === "number") {
      return "Remediation is unavailable because the selected checkout is no longer accessible.";
    }
  }
}
