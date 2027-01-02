import { buffer } from "node:stream/consumers";

class TruncatedArchive extends Error {}

function tarNumber(header, start, end) {
  const octal = header
    .toString("latin1", start, end)
    .replace(/[\0 ]+$/, "")
    .trimStart();
  if (!/^[0-7]+$/.test(octal))
    throw new Error("Unsupported Docker archive header");
  return parseInt(octal, 8);
}

function paxSize(data) {
  // PAX record lengths count bytes. Values can contain newlines.
  const records = data.toString("latin1");
  let size;
  for (let start = 0; start < records.length;) {
    const space = records.indexOf(" ", start);
    const length = records.slice(start, space);
    const end = start + Number(length);
    if (
      space < 0 ||
      !/^\d+$/.test(length) ||
      end <= space ||
      records[end - 1] !== "\n"
    )
      throw new Error("Invalid Docker archive PAX record");
    if (records.startsWith("size=", space + 1)) {
      const value = records.slice(space + 6, end - 1);
      size = Number(value);
      if (!/^\d+$/.test(value) || !Number.isSafeInteger(size))
        throw new Error("Invalid Docker archive PAX size");
    }
    start = end;
  }
  return size;
}

// Docker's classic image store emits uncompressed OCI blobs named by DiffID.
// Read the outer tar sequentially. Never unpack it or interpret layer contents.
async function readArchive(stream, wanted, consume) {
  const reader = stream[Symbol.asyncIterator]();
  let chunk = Buffer.alloc(0);
  async function* take(length, hash) {
    while (length) {
      if (!chunk.length) {
        const next = await reader.next();
        if (next.done)
          throw new TruncatedArchive("Truncated Docker image archive");
        chunk = next.value;
      }
      const part = chunk.subarray(0, length);
      chunk = chunk.subarray(part.length);
      length -= part.length;
      hash?.update(part);
      yield part;
    }
  }

  const entries = new Map();
  let nextSize;
  for (;;) {
    const header = await buffer(take(512));
    if (header.every((byte) => byte === 0)) {
      const end = await buffer(take(512));
      if (end.some((byte) => byte !== 0))
        throw new Error("Invalid Docker archive trailer");
      break;
    }
    const checksum = tarNumber(header, 148, 156);
    header.fill(32, 148, 156);
    if (header.reduce((sum, byte) => sum + byte, 0) !== checksum)
      throw new Error("Invalid Docker archive checksum");
    const name = header.toString("utf8", 0, 100).split("\0")[0];
    const extended = header[156] === 0x78; // PAX 'x'
    const size =
      (extended ? undefined : nextSize) ?? tarNumber(header, 124, 136);
    nextSize = undefined;
    const digest = wanted.get(name);
    if (extended) {
      // Go's archive/tar writer caps extended headers at 1 MiB.
      if (size > 2 ** 20)
        throw new Error("Oversized Docker archive PAX header");
      nextSize = paxSize(await buffer(take(size)));
    } else if (digest && !entries.has(digest)) {
      if (header[156] !== 48 && header[156] !== 0)
        throw new Error("Expected a regular layer blob");
      entries.set(digest, await consume(digest, size, take));
    } else {
      for await (const _ of take(size)) {
        // Skip configs, manifests and other unrequested entries.
      }
    }
    await buffer(take((512 - (size % 512)) % 512));
  }
  while (!(await reader.next()).done) {
    // Drain the tar end blocks so Docker can finish writing.
  }
  return entries;
}

export async function readBlobs(invokeDocker, ids, wanted, consume) {
  const { stdout } = await invokeDocker(
    ["image", "save", ...ids],
    undefined,
    async (child, stream) => {
      try {
        return await readArchive(stream, wanted, consume);
      } catch (error) {
        // At EOF let invokeDocker report the exit status and stderr first.
        if (error instanceof TruncatedArchive) return error;
        child.kill("SIGKILL");
        throw error;
      }
    },
  );
  if (stdout instanceof TruncatedArchive) throw stdout;
  return stdout;
}

// Stream past the layer payloads and buffer only the requested config.
export async function imageConfig(invokeDocker, image) {
  const hex = image.Id.slice(7);
  const entries = await readBlobs(
    invokeDocker,
    [image.Id],
    new Map([
      ["blobs/sha256/" + hex, image.Id],
      [hex + ".json", image.Id],
    ]),
    (_, size, take) => buffer(take(size)),
  );
  if (!entries.has(image.Id))
    throw new Error("Docker save did not include the image configuration");
  return entries.get(image.Id);
}
