import { constants, promises as fs } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { replaceArtifactJson } from "../artifact-io.js";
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

export async function writeJsonAtomic(
  path: string,
  payload: unknown,
): Promise<void> {
  await fs.mkdir(dirname(path), { recursive: true });
  await replaceArtifactJson(path, payload);
}

export async function readJsonObject(
  path: string,
): Promise<Record<string, unknown>> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(await fs.readFile(path, "utf8"));
  } catch (error) {
    throw new Error(
      `Invalid Deep Scan JSON artifact ${path}: ${errorMessage(error)}`,
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Deep Scan JSON artifact must contain an object: ${path}`);
  }
  return parsed as Record<string, unknown>;
}

export async function requireRegularFile(
  path: string,
  root: string,
  allowEmpty = false,
): Promise<void> {
  const rootPath = await fs.realpath(root);
  const resolvedPath = await fs.realpath(path);
  const containmentMessage = `Deep Scan artifact escaped its scan directory: ${path}`;
  const child = relative(rootPath, resolvedPath);
  if (
    child !== "" &&
    (isAbsolute(child) || child === ".." || child.startsWith(`..${sep}`))
  ) {
    throw new Error(containmentMessage);
  }
  if (relative(resolve(path), resolvedPath) !== "") {
    throw new Error(
      `Deep Scan artifact must use a canonical non-symlink path: ${path}`,
    );
  }
  const [linkStat, fileStat] = await Promise.all([
    fs.lstat(path),
    fs.stat(path),
  ]);
  if (
    linkStat.isSymbolicLink() ||
    !fileStat.isFile() ||
    (!allowEmpty && fileStat.size === 0)
  ) {
    throw new Error(`Deep Scan artifact is not a valid regular file: ${path}`);
  }
}

export async function archiveDirectory(
  source: string,
  destination: string,
  keepSource = false,
): Promise<void> {
  const parent = dirname(destination);
  await fs.mkdir(parent, { recursive: true });
  if (keepSource) {
    // A same-thread retry continues in source. Publish the archive only after
    // copying its readable files, replacing any stale attempt as a unit.
    const staging = await fs.mkdtemp(join(parent, ".snapshot-"));
    try {
      await fs.cp(source, staging, {
        recursive: true,
        preserveTimestamps: true,
        verbatimSymlinks: true,
        filter: async (source) => {
          try {
            const entry = await fs.lstat(source);
            if (entry.isSymbolicLink()) return true;
            if (!entry.isDirectory() && !entry.isFile()) return false;
            await fs.access(
              source,
              entry.isDirectory()
                ? constants.R_OK | constants.X_OK
                : constants.R_OK,
            );
            return true;
          } catch (error) {
            if (
              ["EACCES", "EPERM", "ENOENT"].includes(
                (error as NodeJS.ErrnoException).code ?? "",
              )
            )
              return false;
            throw error;
          }
        },
      });
      await fs.rm(destination, { recursive: true, force: true });
      await fs.rename(staging, destination);
    } finally {
      await fs.rm(staging, { recursive: true, force: true });
    }
    return;
  }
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
