// The uncompressed GNU tar is part of each published release's identity.
// Keep the exact legacy header bytes, including zero-mode LongLink records,
// root names, uid/gid/mtime zero and 20-block record padding.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  createReadStream,
  createWriteStream,
  lstatSync,
  readdirSync,
  readlinkSync,
} from "node:fs";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";
import { createGzip } from "node:zlib";

function header(
  path: string,
  type: string,
  mode: number,
  size: number,
  link = "",
) {
  assert(
    Number.isSafeInteger(size) && size >= 0 && size < 8 ** 11,
    "Invalid GNU tar size",
  );
  const bytes = Buffer.alloc(512);
  const octal = (v: number, length: number) =>
    v.toString(8).padStart(length, "0");
  Buffer.from(path).copy(bytes, 0, 0, 100);
  bytes.write(octal(mode, 7), 100);
  bytes.write("0000000", 108);
  bytes.write("0000000", 116);
  bytes.write(octal(size, 11), 124);
  bytes.write("00000000000", 136);
  bytes.fill(32, 148, 156);
  bytes.write(type, 156);
  Buffer.from(link).copy(bytes, 157, 0, 100);
  bytes.write("ustar  ", 257);
  if (type !== "L" && type !== "K") {
    bytes.write("root", 265);
    bytes.write("root", 297);
  }
  bytes.write(
    octal(
      bytes.reduce((sum, b) => sum + b, 0),
      6,
    ) + "\0",
    148,
  );
  return bytes;
}

async function* tree(root: string, name: string): AsyncGenerator<Buffer> {
  const file = join(root, name);
  const stat = lstatSync(file);
  assert(
    stat.isDirectory() || stat.isSymbolicLink() || stat.isFile(),
    "Unexpected file type: " + name,
  );
  const path = stat.isDirectory() ? name + "/" : name;
  const link = stat.isSymbolicLink() ? readlinkSync(file) : "";
  for (const [type, value] of [
    ["K", link],
    ["L", path],
  ] as const) {
    const length = Buffer.byteLength(value);
    if (length <= 100) continue;
    yield header("././@LongLink", type, 0, length + 1);
    const record = Buffer.alloc(Math.ceil((length + 1) / 512) * 512);
    record.write(value);
    yield record;
  }
  if (stat.isDirectory()) {
    yield header(path, "5", 0o755, 0);
    for (const child of readdirSync(file).sort())
      yield* tree(root, path + child);
  } else if (stat.isSymbolicLink()) yield header(path, "2", 0o777, 0, link);
  else {
    yield header(path, "0", stat.mode & 0o111 ? 0o755 : 0o644, stat.size);
    yield* createReadStream(file);
    if (stat.size % 512) yield Buffer.alloc(512 - (stat.size % 512));
  }
}

export async function archive(root: string, output: string) {
  const digest = createHash("sha256");
  async function* normalized() {
    let size = 0;
    for await (const chunk of tree(root, "usr")) {
      digest.update(chunk);
      size += chunk.length;
      yield chunk;
    }
    const padding = Buffer.alloc(
      Math.ceil((size + 1024) / 10240) * 10240 - size,
    );
    digest.update(padding);
    yield padding;
  }
  await pipeline(
    normalized(),
    createGzip({ level: 3 }),
    createWriteStream(output, { flags: "wx" }),
  );
  return digest.digest("hex");
}
