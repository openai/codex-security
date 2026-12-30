import { spawn } from "node:child_process";
import { once } from "node:events";
import { constants, lstatSync } from "node:fs";
import { mkdir, open } from "node:fs/promises";
import { sep } from "node:path";
import { withSqliteLock } from "../sqlite";
import { requireUuid } from "./scan-owner";

async function scanLockPaths(
  stateDirectory: string,
  scanId: string,
  kind: "completion" | "draft",
) {
  const id = requireUuid(scanId, "scan-id");
  // Archive and restore already reserve this directory. Moving a live lock
  // would let a second writer acquire the same scan on a different inode.
  const directory = `${stateDirectory}${sep}completion-locks`;
  await mkdir(directory, { recursive: true, mode: 0o700 });
  if (!lstatSync(directory).isDirectory())
    throw new Error("Expected a non-symlink scan lock directory.");
  const path = `${directory}${sep}${id}${kind === "draft" ? ".draft" : ""}.lock`;
  const lock = `${path}.sqlite`;
  const entry = lstatSync(lock, { throwIfNoEntry: false });
  if (entry && (!entry.isFile() || entry.nlink !== 1))
    throw new Error(`Scan ${kind} lock must be a regular, unshared file.`);
  return { path, lock };
}

/** The workbench takes the completion lock inside this read/merge/write. */
export async function withScanDraftLock<T>(
  stateDirectory: string,
  scanId: string,
  action: () => T | Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  const { lock } = await scanLockPaths(stateDirectory, scanId, "draft");
  return withSqliteLock(lock, action, signal);
}

/** Acquire the per-scan completion lock before entering a transaction. */
export async function withScanCompletionLock<T>(
  stateDirectory: string,
  scanId: string,
  action: () => T | Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  const { path, lock } = await scanLockPaths(
    stateDirectory,
    scanId,
    "completion",
  );
  // Linux must take both locks: legacy writers only coordinate through flock.
  return withSqliteLock(
    lock,
    () =>
      process.platform === "linux" ? withFlock(path, action, signal) : action(),
    signal,
  );
}

async function withFlock<T>(
  path: string,
  action: () => T | Promise<T>,
  abortSignal?: AbortSignal,
) {
  const file = await open(
    path,
    constants.O_CREAT | constants.O_RDWR | constants.O_NOFOLLOW,
    0o600,
  );
  try {
    // Linux flock belongs to the open file description. The child's fd 3
    // duplicates ours, so its successful exit leaves our descriptor locked.
    const child = spawn("/usr/bin/flock", ["-x", "3"], {
      signal: abortSignal,
      cwd: "/",
      env: {},
      stdio: ["ignore", "ignore", "pipe", file.fd],
    });
    let diagnostic = "";
    child.stderr!.setEncoding("utf8").on("data", (chunk) => {
      diagnostic += chunk;
    });
    const [code, signal] = (await once(child, "close")) as [
      number | null,
      NodeJS.Signals | null,
    ];
    if (code !== 0)
      throw new Error(diagnostic.trim() || `flock failed (${signal ?? code}).`);
    return await action();
  } finally {
    await file.close();
  }
}
