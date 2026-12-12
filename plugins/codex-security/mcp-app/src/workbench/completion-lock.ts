import { spawn } from "node:child_process";
import { once } from "node:events";
import { constants } from "node:fs";
import { mkdir, open } from "node:fs/promises";
import { scanUuid } from "./scan-thread";

/** Share Python's per-scan lock. Acquire it before entering a transaction. */
export async function withScanCompletionLock<T>(
  stateDirectory: string,
  scanId: string,
  action: () => T | Promise<T>,
): Promise<T> {
  const id = scanUuid(scanId);
  if (!id) throw new Error("scan-id must be a UUID.");
  if (process.platform !== "linux")
    throw new Error("Native scan completion locks require Linux flock.");
  const directory = `${stateDirectory}/completion-locks`;
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const file = await open(
    `${directory}/${id}.lock`,
    constants.O_CREAT | constants.O_RDWR,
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
