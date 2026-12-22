import { buffer } from "node:stream/consumers";

function tarNumber(header, start, end) {
  const octal = header
    .toString("latin1", start, end)
    .replace(/[\0 ]+$/, "")
    .trimStart();
  if (!/^[0-7]+$/.test(octal))
    throw new Error("Unsupported Docker archive header");
  return parseInt(octal, 8);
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
        if (next.done) throw new Error("Truncated Docker image archive");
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
    const size = tarNumber(header, 124, 136);
    const digest = wanted.get(name);
    if (digest && !entries.has(digest)) {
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
        child.kill("SIGKILL");
        throw error;
      }
    },
  );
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
    (_, size, take) => {
      // Bound buffered metadata like other Docker responses.
      if (size > 2 ** 20)
        throw new Error("Docker image configuration exceeded maxBuffer");
      return buffer(take(size));
    },
  );
  if (!entries.has(image.Id))
    throw new Error("Docker save did not include the image configuration");
  return entries.get(image.Id);
}
