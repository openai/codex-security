import { execFileSync } from "node:child_process";
import { constants, existsSync, promises as fs } from "node:fs";
import { userInfo } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { relativeWithin } from "../trusted-executable.js";
import {
  replaceArtifactJson,
  type WorkerArtifactContext,
} from "../artifact-io.js";
import { asRecord, isRecord } from "../record.js";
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

export async function writePrivateFile(path: string, content: string) {
  await fs.mkdir(dirname(path), { recursive: true });
  const handle = await fs.open(path, "wx", 0o600);
  try {
    await handle.writeFile(content, "utf8");
    await handle.close();
  } catch (error) {
    await handle.close().catch(() => {});
    await fs.rm(path, { force: true });
    throw error;
  }
  return path;
}

// Windows ignores mode 0600. Give the new file a protected DACL for the
// owner, SYSTEM and administrators and verify it before copying any bytes.
const createWindowsProfile = `
$ErrorActionPreference = 'Stop'
$path = $env:PROFILE_PATH
$security = [System.Security.AccessControl.FileSecurity]::new()
$access = [System.Security.AccessControl.AccessControlSections]::Access
$security.SetSecurityDescriptorSddlForm('D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)')
$file = [IO.FileStream]::new($path, 'CreateNew', [System.Security.AccessControl.FileSystemRights]::FullControl, 'None', 4096, 'None', $security)
try {
  try {
    $actual = $file.GetAccessControl().GetSecurityDescriptorSddlForm($access)
    if (($actual -replace '^D:PAI', 'D:P') -ne $security.GetSecurityDescriptorSddlForm($access)) {
      throw 'Deep Scan requires a Codex home on a volume that supports private file permissions.'
    }
    [Console]::OpenStandardInput().CopyTo($file)
    if ($file.Length -ne [long]$env:PROFILE_BYTES) { throw 'Incomplete worker profile.' }
  } finally { $file.Dispose() }
} catch {
  [IO.File]::Delete($path)
  throw
}
`;

export async function writeWorkerProfile(path: string, content: string) {
  if (process.platform !== "win32") return writePrivateFile(path, content);
  await fs.mkdir(dirname(path), { recursive: true });
  const system = process.env.SystemRoot!;
  const cwd = join(system, "System32/WindowsPowerShell/v1.0");
  const profile = userInfo().homedir;
  execFileSync(
    join(cwd, "powershell.exe"),
    ["-NoProfile", "-NonInteractive", "-Command", createWindowsProfile],
    {
      cwd,
      input: content,
      windowsHide: true,
      env: {
        SystemRoot: system,
        WINDIR: system,
        PATH: join(system, "System32"),
        USERPROFILE: profile,
        LOCALAPPDATA: join(profile, "AppData", "Local"),
        PSModulePath: join(cwd, "Modules"),
        PSModuleAnalysisCachePath: "NUL",
        PROFILE_PATH: path,
        PROFILE_BYTES: String(Buffer.byteLength(content)),
      },
    },
  );
  return path;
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
    // On Windows a revoked waiter can still hold the disposable lock open.
    await fs.rm(lock, { force: true }).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== "EBUSY" && error.code !== "EPERM") throw error;
    });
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
  resume = false,
): Promise<void> {
  const isDraft = (name: string) =>
    name === "result.json" || name === "checkpoints";
  if (resume && !(await fs.readdir(source)).some(isDraft)) return;
  const parent = dirname(destination);
  await fs.mkdir(parent, { recursive: true });
  if (!(await fs.lstat(parent)).isDirectory())
    throw new Error("Expected a non-symlink worker archive directory.");
  await fs.rm(destination, { recursive: true, force: true });
  try {
    await fs.rename(source, destination);
  } catch (error) {
    if (asRecord(error)?.code !== "ENOENT") throw error;
  }
  await fs.mkdir(source, { recursive: true });
  if (!resume) return;

  // The next turn still needs its scratch files. Keep previous drafts only in
  // the archive so their receipts resolve there even if the path is reused.
  await fs.cp(destination, source, {
    recursive: true,
    preserveTimestamps: true,
    async filter(path) {
      const name = relative(destination, path);
      if (isDraft(name) || name === "checkpoint-head.json") return false;
      const entry = await fs.lstat(path);
      if (!entry.isFile() && !entry.isDirectory()) return false;
      try {
        await fs.access(
          path,
          constants.R_OK | (entry.isDirectory() ? constants.X_OK : 0),
        );
        return true;
      } catch (error) {
        const code = asRecord(error)?.code;
        if (code === "EACCES" || code === "EPERM") return false;
        throw error;
      }
    },
  });
}
