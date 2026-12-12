import { spawn } from "node:child_process";
import { once } from "node:events";
import { chmodSync, constants, existsSync, lstatSync } from "node:fs";
import { mkdir, open } from "node:fs/promises";
import { sep } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { setTimeout as delay } from "node:timers/promises";
import { sqliteFilename } from "../windows-path";
import { scanUuid } from "../workbench-arguments";

// Use a separate SQLite file per scan so an asynchronous publication can
// hold an OS lock without blocking unrelated workbench database writes.
// Closing the connection (including process termination) releases the lock.
async function withSqliteLock<T>(path: string, action: () => T | Promise<T>) {
  const entry = lstatSync(path, { throwIfNoEntry: false });
  if (entry && (!entry.isFile() || entry.nlink !== 1))
    throw new Error("Scan completion lock must be a regular, unshared file.");
  const guard = new DatabaseSync(sqliteFilename(path));
  try {
    if (process.platform !== "win32") chmodSync(path, 0o600);
    guard.exec("PRAGMA busy_timeout = 0");
    for (;;) {
      try {
        guard.exec("BEGIN EXCLUSIVE");
        break;
      } catch (error) {
        const sqliteError = error as { errcode?: number; code?: string };
        if (sqliteError.errcode !== 5 && sqliteError.code !== "SQLITE_BUSY")
          throw error;
        // A caller in this same event loop may be holding the lock.
        await delay(50);
      }
    }
    return await action();
  } finally {
    guard.close();
  }
}

/** Acquire the per-scan completion lock before entering a transaction. */
export async function withScanCompletionLock<T>(
  stateDirectory: string,
  scanId: string,
  action: () => T | Promise<T>,
): Promise<T> {
  const id = scanUuid(scanId);
  if (!id) throw new Error("scan-id must be a UUID.");
  const directory = `${stateDirectory}${sep}completion-locks`;
  await mkdir(directory, { recursive: true, mode: 0o700 });
  if (!lstatSync(directory).isDirectory())
    throw new Error("Expected a non-symlink scan lock directory.");
  const path = `${directory}${sep}${id}.lock`;
  // Coordinate across hosts and containers even when only one has flock.
  // Also honor the previous lock on Linux for callers still using it.
  return withSqliteLock(`${path}.sqlite`, () =>
    process.platform === "linux" && existsSync("/usr/bin/flock")
      ? withFlock(path, action)
      : action(),
  );
}

async function withFlock<T>(path: string, action: () => T | Promise<T>) {
  const file = await open(
    path,
    constants.O_CREAT | constants.O_RDWR | constants.O_NOFOLLOW,
    0o600,
  );
  try {
    // Linux flock belongs to the open file description. The child's fd 3
    // duplicates ours, so its successful exit leaves our descriptor locked.
    const child = spawn("/usr/bin/flock", ["-x", "3"], {
      cwd: "/",
      env: {},
      stdio: ["ignore", "ignore", "pipe", file.fd],
    });
    let diagnostic = "";
    child.stderr!.setEncoding("utf8").on("data", (chunk) => {
      diagnostic += chunk;
    });
    const [code, signal] = await once(child, "close");
    if (code !== 0)
      throw new Error(diagnostic.trim() || `flock failed (${signal ?? code}).`);
    return await action();
  } finally {
    await file.close();
  }
}
