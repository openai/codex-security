import { createHash } from "node:crypto";
import { open, rename, rm } from "node:fs/promises";
import type { ReadStream } from "node:fs";
import { basename, dirname, join } from "node:path";
import { newId, type File } from "./types.ts";

export async function upload(
  filename: string,
  signal: AbortSignal | undefined,
  send: (digest: string, stream: ReadStream, size: number) => Promise<void>,
) {
  const f = await open(filename, "r");
  try {
    if (!(await f.stat()).isFile())
      throw new Error("attachments must be regular files");
    const hash = createHash("sha256");
    let size = 0;
    for await (const chunk of f.createReadStream({
      start: 0,
      autoClose: false,
      signal,
    })) {
      size += chunk.length;
      hash.update(chunk);
    }
    const digest = hash.digest("hex");
    const stream = f.createReadStream({ start: 0, autoClose: false, signal });
    try {
      await send(digest, stream, size);
    } finally {
      stream.destroy();
    }
    return { name: basename(filename), digest };
  } finally {
    await f.close();
  }
}
export async function download(
  ref: File,
  destination: string,
  receive: () => Promise<AsyncIterable<Uint8Array> | Iterable<Uint8Array>>,
) {
  if (!/^[a-f0-9]{64}$/.test(ref.digest) || ["", ".", ".."].includes(ref.name))
    throw new Error("invalid file reference");
  const temp = join(dirname(destination), ".input-" + newId());
  const file = await open(temp, "wx", 0o600);
  try {
    try {
      const hash = createHash("sha256");
      for await (const chunk of await receive()) {
        hash.update(chunk);
        await file.writeFile(chunk);
      }
      if (hash.digest("hex") !== ref.digest)
        throw new Error(
          `digest mismatch downloading ${JSON.stringify(ref.name)}`,
        );
    } finally {
      await file.close();
    }
    await rename(temp, destination);
  } finally {
    await rm(temp, { force: true });
  }
}
