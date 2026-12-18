import { randomUUID } from "node:crypto";
import { type BigIntStats } from "node:fs";
import { lstat, mkdir, open, rename, rm } from "node:fs/promises";
import { join } from "node:path";
import { CodexSecurityError } from "./errors.js";
import { readRegularInputFile } from "./prompt-files.js";
import {
  requireOutputDirectoryOwnership,
  validatePreparedOutputDir,
} from "./runtime.js";
import { withSqliteLock } from "./sqlite.js";
import { nullIfMissingFile } from "./targets.js";

export async function readTrustedStateFile(
  path: string,
  metadata?: BigIntStats,
): Promise<string> {
  metadata ??= await lstat(path, { bigint: true });
  requireOutputDirectoryOwnership({ uid: Number(metadata.uid) }, path);
  if (
    metadata.nlink !== 1n ||
    (process.platform !== "win32" && metadata.mode & 0o022n)
  )
    throw new CodexSecurityError("Untrusted state file.");
  return readRegularInputFile(path, null, metadata);
}

export async function writeAtomicJson(
  path: string,
  value: unknown,
): Promise<void> {
  const temporary = `${path}.${randomUUID()}.tmp`;
  try {
    const file = await open(temporary, "wx", 0o600);
    try {
      await file.writeFile(JSON.stringify(value));
      await file.sync();
    } finally {
      await file.close();
    }
    await rename(temporary, path);
  } finally {
    await rm(temporary, { force: true });
  }
}

export async function withPublicationLock<T>(
  state: string,
  key: string,
  signal: AbortSignal | undefined,
  operation: () => Promise<T>,
): Promise<T> {
  await mkdir(state, { recursive: true, mode: 0o700 });
  await validatePreparedOutputDir(state, undefined, true);
  const path = join(state, key + ".lock.sqlite");
  const metadata = await lstat(path).catch(nullIfMissingFile);
  if (metadata && !metadata.isFile())
    throw new CodexSecurityError("The publication lock is not a regular file.");
  return withSqliteLock(path, operation, signal);
}
