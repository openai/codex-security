import { randomUUID } from "node:crypto";
import { open, rename, unlink } from "node:fs/promises";
import { dirname, join } from "node:path";

export async function writePrivateFile(
  path: string,
  contents: string,
  operation: "create" | "replace" | "sync-and-replace",
  { signal, suffix = "" }: { signal?: AbortSignal; suffix?: string },
): Promise<void> {
  signal?.throwIfAborted();
  const temporary =
    operation === "create"
      ? undefined
      : join(dirname(path), `.${randomUUID()}${suffix}.tmp`);
  const file = await open(temporary ?? path, "wx", 0o600);
  try {
    try {
      await file.chmod(0o600);
      await file.writeFile(contents, { signal });
      if (operation === "sync-and-replace") await file.sync();
    } finally {
      await file.close();
    }
    if (temporary) {
      signal?.throwIfAborted();
      await rename(temporary, path);
    }
  } catch (error) {
    if (temporary) await unlink(temporary).catch(() => {});
    throw error;
  }
}
