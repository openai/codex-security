import { spawn } from "node:child_process";
import { once } from "node:events";
import { constants, existsSync, lstatSync } from "node:fs";
import { mkdir, open } from "node:fs/promises";
import { sep } from "node:path";
import { withSqliteLock } from "../sqlite";
import { requireUuid } from "./scan-owner";

/** Acquire the per-scan completion lock before entering a transaction. */
export async function withScanCompletionLock<T>(
  stateDirectory: string,
  scanId: string,
  action: () => T | Promise<T>,
): Promise<T> {
  const id = requireUuid(scanId, "scan-id");
  const directory = `${stateDirectory}${sep}completion-locks`;
  await mkdir(directory, { recursive: true, mode: 0o700 });
  if (!lstatSync(directory).isDirectory())
    throw new Error("Expected a non-symlink scan lock directory.");
  const path = `${directory}${sep}${id}.lock`;
  const lock = `${path}.sqlite`;
  const entry = lstatSync(lock, { throwIfNoEntry: false });
  if (entry && (!entry.isFile() || entry.nlink !== 1))
    throw new Error("Scan completion lock must be a regular, unshared file.");
  // Coordinate across hosts and containers even when only one has flock.
  // Also honor the previous lock on Linux for callers still using it.
  return withSqliteLock(lock, () =>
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
