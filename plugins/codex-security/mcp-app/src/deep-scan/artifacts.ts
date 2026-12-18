import { existsSync, promises as fs } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { relativeWithin } from "../trusted-executable.js";
import {
  replaceArtifactJson,
  type WorkerArtifactContext,
} from "../artifact-io.js";
import { isRecord } from "../record.js";
import { AsyncLock } from "../async-lock.js";
import { withSqliteLock } from "../sqlite.js";
import { readScanFile } from "../scan-read-root.js";
import { errorMessage } from "./errors.js";
export type DeepScanArtifacts = ReturnType<typeof createDeepScanArtifacts>;

export function createDeepScanArtifacts(scanDir: string) {
  const deepRoot = join(scanDir, "artifacts", "deep_discovery");
  return {
    scanDir,
    deepRoot,
    workersRoot: join(deepRoot, "workers"),
    dedupRoot: join(deepRoot, "dedup"),
    peerNotesRoot: join(deepRoot, "peer-notes"),
  };
}

export async function ensureDeepScanDirectories(
  artifacts: DeepScanArtifacts,
): Promise<void> {
  for (const path of [
    artifacts.deepRoot,
    artifacts.workersRoot,
    artifacts.dedupRoot,
    artifacts.peerNotesRoot,
  ]) {
    await fs.mkdir(path, { recursive: true });
  }
}

export async function writePrivateFile(
  path: string,
  content: string,
): Promise<void> {
  await fs.mkdir(dirname(path), { recursive: true });
  await fs.writeFile(path, content, {
    encoding: "utf8",
    mode: 0o600,
    flag: "wx",
  });
}

const pendingWorkerDrafts = new AsyncLock<string>();

// Codex and its MCP writer are separate processes. The private limits file
// exists only for this attempt. Check it under the lock that covers publication.
export function writeWorkerDraft<T>(
  { root, draftAttempt: attempt }: WorkerArtifactContext,
  write: () => Promise<T>,
) {
  return pendingWorkerDrafts.run(async () => {
    if (!attempt) return write();
    await fs.access(attempt); // Avoid recreating a lock for a closed attempt.
    return withSqliteLock(attempt + ".sqlite", async () => {
      await fs.access(attempt);
      return write();
    });
  }, root);
}

export async function finishWorkerDrafts(attempt: string) {
  // Revoke queued writes first. Even on cancellation, drain a writer already
  // past the check before another attempt can reuse its output directory.
  await fs.rm(attempt, { force: true });
  const lock = attempt + ".sqlite";
  if (existsSync(lock)) {
    await withSqliteLock(lock, () => {});
    await fs.rm(lock, { force: true });
  }
}

export async function writeJsonAtomic(
  path: string,
  payload: unknown,
): Promise<void> {
  await fs.mkdir(dirname(path), { recursive: true });
  await replaceArtifactJson(path, payload);
}

async function checkedFile(path: string, root: string) {
  const rootPath = await fs.realpath(root);
  const resolvedPath = await fs.realpath(path);
  const child = relativeWithin(rootPath, resolvedPath);
  if (child === undefined)
    throw new Error(`Deep Scan artifact escaped its scan directory: ${path}`);
  if (relative(resolve(path), resolvedPath) !== "") {
    throw new Error(
      `Deep Scan artifact must use a canonical non-symlink path: ${path}`,
    );
  }
  return { rootPath, child, entry: await fs.lstat(path) };
}

export async function hasReceipt(root: string, ref: string) {
  try {
    return (await checkedFile(join(root, ref), root)).entry.isFile();
  } catch {
    return false;
  }
}

export async function readJsonObject(path: string, root: string) {
  const { rootPath, child, entry } = await checkedFile(path, root);
  if (!entry.isFile() || entry.size === 0)
    throw new Error(`Deep Scan artifact is not a valid regular file: ${path}`);
  let parsed: unknown;
  try {
    const { contents } = await readScanFile(
      rootPath,
      child.split(sep).join("/"),
      (file) => file.readText(),
    );
    parsed = JSON.parse(contents);
  } catch (error) {
    throw new Error(
      `Invalid Deep Scan JSON artifact ${path}: ${errorMessage(error)}`,
    );
  }
  if (!isRecord(parsed))
    throw new Error(`Deep Scan JSON artifact must contain an object: ${path}`);
  return parsed;
}

export async function archiveDirectory(
  source: string,
  destination: string,
): Promise<void> {
  await fs.mkdir(dirname(destination), { recursive: true });
  await fs.rm(destination, { recursive: true, force: true });
  try {
    await fs.rename(source, destination);
  } catch (error) {
    if (
      !error ||
      typeof error !== "object" ||
      !("code" in error) ||
      error.code !== "ENOENT"
    )
      throw error;
  }
  await fs.mkdir(source, { recursive: true });
}
