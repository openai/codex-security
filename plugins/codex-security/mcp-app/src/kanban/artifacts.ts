import { createHash, randomUUID } from "node:crypto";
import {
  closeSync,
  createReadStream,
  fsyncSync,
  lstatSync,
  mkdirSync,
  readSync,
  openSync,
} from "node:fs";
import { link, open, rm } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { KanbanError } from "./types.ts";

function syncDirectory(dir: string) {
  if (process.platform === "win32") return;
  const fd = openSync(dir, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function durableDirectory(dir: string) {
  const first = mkdirSync(dir, { recursive: true, mode: 0o700 });
  // Windows does not fsync directories, and mkdir may return a
  // namespaced path that won't match any parent of the supplied path.
  if (!first || process.platform === "win32") return;
  const stop = dirname(first);
  for (let parent = dirname(dir); ; parent = dirname(parent)) {
    syncDirectory(parent);
    if (parent === stop || parent === dirname(parent)) return;
  }
}

/** Immutable, content-addressed files. Concurrent uploads never replace existing data. */
export class Artifacts {
  readonly root: string;
  constructor(root: string) {
    this.root = resolve(root);
    durableDirectory(join(this.root, ".tmp"));
  }
  valid(digest: string) {
    return /^[a-f0-9]{64}$/.test(digest) && digest.length === 64;
  }

  path(digest: string) {
    if (!this.valid(digest)) throw new KanbanError(400, "invalid SHA-256");
    return join(this.root, digest.slice(0, 2), digest);
  }

  has(digest: string, size?: number) {
    if (!this.valid(digest)) return false;
    const stat = lstatSync(this.path(digest), { throwIfNoEntry: false });
    return !!stat?.isFile() && (size === undefined || size === stat.size);
  }

  // Dispatch calls this before publishing a reference, including while
  // another process might still be syncing an uploaded file.
  published(digest: string) {
    if (!this.has(digest)) return false;
    const path = this.path(digest),
      hash = createHash("sha256");
    const fd = openSync(path, "r");
    try {
      const buf = Buffer.allocUnsafe(64 * 1024);
      let n: number;
      while ((n = readSync(fd, buf))) hash.update(buf.subarray(0, n));
    } finally {
      closeSync(fd);
    }
    if (hash.digest("hex") !== digest) return false;
    syncDirectory(dirname(path));
    syncDirectory(this.root);
    return true;
  }

  async verify(digest: string, size?: number, signal?: AbortSignal) {
    if (!this.has(digest, size))
      throw new Error("artifact missing or has conflicting size or type");
    let bytes = 0;
    const hash = createHash("sha256");
    for await (const chunk of createReadStream(this.path(digest), { signal })) {
      bytes += chunk.length;
      hash.update(chunk);
    }
    if (hash.digest("hex") !== digest)
      throw new Error("artifact SHA-256 mismatch");
    return bytes;
  }

  async put(
    digest: string,
    body: AsyncIterable<Uint8Array>,
    opts: { signal?: AbortSignal; maxBytes?: number } = {},
  ) {
    const dest = this.path(digest);
    const temporary = join(this.root, ".tmp", randomUUID());
    const fd = await open(temporary, "wx", 0o600);
    try {
      const hash = createHash("sha256");
      let size = 0;
      for await (const chunk of body) {
        opts.signal?.throwIfAborted();
        size += chunk.byteLength;
        if (opts.maxBytes && size > opts.maxBytes)
          throw new KanbanError(413, "artifact exceeds upload limit");
        hash.update(chunk);
        await fd.writeFile(chunk);
      }
      if (hash.digest("hex") !== digest)
        throw new KanbanError(400, "artifact SHA-256 mismatch");
      await fd.sync();
      await fd.close();
      durableDirectory(dirname(dest));
      opts.signal?.throwIfAborted();
      try {
        await link(temporary, dest);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
        await this.verify(digest, size, opts.signal);
      }
      syncDirectory(dirname(dest));
    } finally {
      try {
        await fd.close();
      } finally {
        await rm(temporary, { force: true });
      }
    }
  }
}
