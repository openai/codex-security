import { randomBytes } from "node:crypto";
import fs, { constants, type BigIntStats } from "node:fs";
import { basename, dirname, join } from "node:path";
import { openScanReadRoot, requireDescriptorPaths } from "./scan-read-root.js";
import { usesLoadedWorkbench } from "./workbench/loaded-plugin.js";
import { trackingPortableRelativePath } from "./tracking-contract-compat.js";

const fileFlags =
  constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const entry = (path: string) =>
  fs.lstatSync(path, { bigint: true, throwIfNoEntry: false });

function matches(fd: number, named: BigIntStats | undefined) {
  const opened = fs.fstatSync(fd, { bigint: true });
  return (
    opened.isFile() && opened.dev === named?.dev && opened.ino === named.ino
  );
}

function checkDestination(path: string, relativePath: string) {
  const existing = entry(path);
  if (!existing) return;
  if (!existing.isFile())
    throw new Error(`${relativePath}: expected a regular non-symlink file`);
  let fd;
  try {
    fd = fs.openSync(path, fileFlags);
  } catch (error) {
    // A missing or unreadable regular file can still be replaced.
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "EACCES" || code === "EPERM") return;
    throw error;
  }
  try {
    if (!matches(fd, existing))
      throw new Error(`${relativePath}: changed while it was being opened`);
  } finally {
    fs.closeSync(fd);
  }
}

async function publish(path: string, relativePath: string, bytes: Buffer) {
  checkDestination(path, relativePath);
  let name = `.${randomBytes(8).toString("hex")}.tmp`;
  if (basename(path).toLowerCase() === name) name = "." + name;
  const stage = join(dirname(path), name);
  const file = await fs.promises.open(stage, "wx", 0o600);
  try {
    await file.writeFile(bytes);
    await file.sync();
    if (!matches(file.fd, entry(stage)))
      throw new Error(
        `${relativePath}: staged file changed before publication`,
      );
    await fs.promises.rename(stage, path);
  } catch (error) {
    if (matches(file.fd, entry(stage))) fs.rmSync(stage, { force: true });
    throw error;
  } finally {
    await file.close();
  }
}

export async function tryWriteSupplementalFile(
  directory: string,
  relativePath: string,
  bytes: Buffer,
) {
  if (process.platform !== "linux" || !usesLoadedWorkbench()) return false;
  try {
    relativePath = trackingPortableRelativePath(
      relativePath.toWellFormed(),
      "scan-local output path",
    );
    requireDescriptorPaths();
  } catch {
    return false;
  }
  const root = openScanReadRoot(directory, "parent");
  try {
    const leaf = root.prepareWrite(relativePath);
    await publish(leaf.path, relativePath, bytes).finally(leaf.close);
    return true;
  } finally {
    root.close();
  }
}
