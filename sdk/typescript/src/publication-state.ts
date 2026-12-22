import { randomUUID } from "node:crypto";
import { link, lstat, mkdir, open, rename, rm } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { CodexSecurityError } from "./errors.js";
import { validatePreparedOutputDir } from "./runtime.js";
import { withSqliteLock } from "./sqlite.js";
import { nullIfMissingFile } from "./targets.js";

export function writeAtomicJson(
  path: string,
  value: unknown,
  mode: "replace" | "exclusive" = "replace",
): Promise<void> {
  return writePrivateFile(path, value, "durable-json", mode);
}

export async function writePrivateFile(
  file: string,
  ...[contents, mode, install]:
    | [string, "create" | "replace"]
    | [unknown, "durable-json", "replace" | "exclusive"]
) {
  let path = file;
  if (mode === "replace")
    path = join(dirname(file), `.${randomUUID()}-${basename(file)}.tmp`);
  if (mode === "durable-json") path = `${file}.${randomUUID()}.tmp`;
  const handle = await open(path, "wx", 0o600);
  try {
    if (mode === "durable-json") {
      await handle.writeFile(JSON.stringify(contents));
      await handle.sync();
    } else await handle.writeFile(contents, "utf8");
    await handle.close();
    if (install === "exclusive") {
      await link(path, file);
      await rm(path, { force: true });
    } else if (mode !== "create") await rename(path, file);
  } catch (error) {
    await handle.close().catch(() => undefined);
    await rm(path, { force: true }).catch(() => undefined);
    throw error;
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
