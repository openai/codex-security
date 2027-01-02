/** Board and instance exports use uncompressed ZIP64. Only the manifest is
 * buffered; SQLite databases and attachments are hashed while streaming. */
import { createReadStream, createWriteStream, lstatSync } from "node:fs";
import { link, mkdtemp, open, rm } from "node:fs/promises";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { crc32 } from "node:zlib";
import * as reader from "yauzl";
import * as writer from "yazl";
import { syncFolder } from "./schema.ts";

export type ArchiveFile = { name: string; path: string; digest?: string };
export async function writeArchive(
  dest: string,
  files: ArchiveFile[],
  manifestName: string,
  manifest: (sums: Record<string, string>) => string,
  signal?: AbortSignal,
) {
  const stage = await mkdtemp(join(dirname(dest), ".kanban-archive-"));
  const ctrl = new AbortController();
  const active = signal ? AbortSignal.any([signal, ctrl.signal]) : ctrl.signal;
  const file = join(stage, "archive.zip");
  try {
    const sums: Record<string, string> = Object.create(null);
    const zip = new writer.ZipFile();
    const output = zip.outputStream as Readable;
    zip.on("error", (error) => output.destroy(error));
    function stream(source: AsyncIterable<Uint8Array>) {
      return Readable.from(source, { objectMode: false, signal: active }).on(
        "error",
        (error) => output.destroy(error),
      );
    }
    const done = pipeline(
      output,
      createWriteStream(file, { flags: "wx", mode: 0o600 }),
      { signal: active },
    );
    try {
      for (const { name, path, digest } of files) {
        const stat = lstatSync(path);
        if (!stat.isFile()) throw new Error("not a regular file: " + name);
        async function* chunks() {
          const sum = createHash("sha256");
          for await (const chunk of createReadStream(path, {
            signal: active,
          })) {
            sum.update(chunk);
            yield chunk as Buffer;
          }
          sums[name] = sum.digest("hex");
          if (digest && sums[name] !== digest)
            throw new Error("checksum mismatch: " + name);
        }
        zip.addReadStreamLazy(
          name,
          { size: stat.size, compress: false, mode: 0o100600 },
          (cb) => cb(null, stream(chunks())),
        );
      }
      async function* footer() {
        yield Buffer.from(manifest(sums));
      }
      zip.addReadStreamLazy(
        manifestName,
        { compress: false, mode: 0o100600 },
        (cb) => cb(null, stream(footer())),
      );
      zip.end();
    } catch (error) {
      output.destroy(error as Error);
    }
    await done;
    const fd = await open(file, "r");
    try {
      await fd.sync();
    } finally {
      await fd.close();
    }
    signal?.throwIfAborted();
    await link(file, dest);
    syncFolder(dirname(dest));
  } finally {
    ctrl.abort();
    await rm(stage, { recursive: true, force: true });
  }
}

export async function withArchive<T>(
  path: string,
  use: (archive: Archive) => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  const zip = await new Promise<reader.ZipFile>((ok, fail) =>
    reader.open(
      path,
      { autoClose: false, lazyEntries: true, strictFileNames: true },
      (err, value) => (err ? fail(err) : ok(value!)),
    ),
  );
  try {
    const files = new Map<string, reader.Entry>();
    await new Promise<void>((ok, fail) => {
      zip.on("error", fail).once("end", ok);
      zip.on("entry", (entry: reader.Entry) => {
        const mode = (entry.externalFileAttributes >>> 16) & 0o170000;
        if (signal?.aborted) return fail(signal.reason);
        if (
          entry.compressionMethod !== 0 ||
          entry.generalPurposeBitFlag & 1 ||
          files.has(entry.fileName) ||
          (mode !== 0 && mode !== 0o100000) ||
          entry.externalFileAttributes & 0x10 ||
          entry.fileName.endsWith("/")
        )
          return fail(new Error("invalid archive member: " + entry.fileName));
        files.set(entry.fileName, entry);
        zip.readEntry();
      });
      zip.readEntry();
    });
    return await use(new Archive(zip, files, signal));
  } finally {
    zip.close();
  }
}

class Archive {
  readonly files: ReadonlyMap<string, reader.Entry>;
  private readonly zip: reader.ZipFile;
  private readonly signal?: AbortSignal;
  constructor(
    zip: reader.ZipFile,
    files: Map<string, reader.Entry>,
    signal?: AbortSignal,
  ) {
    this.zip = zip;
    this.files = files;
    this.signal = signal;
  }
  async *read(name: string) {
    const entry = this.files.get(name);
    if (!entry) throw new Error("archive missing member: " + name);
    const stream = await new Promise<Readable>((ok, fail) =>
      this.zip.openReadStream(entry, (err, s) => (err ? fail(err) : ok(s!))),
    );
    let crc = 0;
    for await (const chunk of stream) {
      this.signal?.throwIfAborted();
      crc = crc32(chunk, crc);
      yield chunk as Buffer;
    }
    if (crc !== entry.crc32) throw new Error("ZIP checksum mismatch: " + name);
  }
  async text(name: string) {
    const chunks: Buffer[] = [];
    for await (const chunk of this.read(name)) chunks.push(chunk);
    return Buffer.concat(chunks).toString();
  }
  async extract(name: string, dest: string, expected: string) {
    const out = await open(dest, "wx", 0o600);
    try {
      const sum = createHash("sha256");
      for await (const chunk of this.read(name)) {
        sum.update(chunk);
        await out.writeFile(chunk);
      }
      if (sum.digest("hex") !== expected)
        throw new Error("checksum mismatch: " + name);
      await out.sync();
    } finally {
      await out.close();
    }
    syncFolder(dirname(dest));
  }
}
