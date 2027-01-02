import assert from "node:assert/strict";
import { buffer } from "node:stream/consumers";
import { finished } from "node:stream/promises";
import { test } from "node:test";
import { createZstdDecompress } from "../src/session-decompression.ts";

// One frame containing 128 KiB of "a", compressed with Zstandard level 3.
const frame = Buffer.from("KLUv/aAAAAIAVQAAEGFhAQD7/znAAg==", "base64");
const decodedFrame = Buffer.alloc(128 * 1024, "a");

test("ended input waits for readable demand before expanding queued frames", async () => {
  const stream = createZstdDecompress();
  try {
    stream.write(frame);
    stream.write(frame);
    stream.end(frame);

    assert.equal(stream.readableLength, decodedFrame.length);
    const first = stream.read(decodedFrame.length);
    assert.deepEqual(first, decodedFrame);
    assert.ok(
      stream.readableLength <= decodedFrame.length,
      "a single read must not expand every queued compressed frame",
    );

    assert.deepEqual(
      await buffer(stream),
      Buffer.concat([decodedFrame, decodedFrame]),
    );
  } finally {
    stream.destroy();
  }
});

test("decodes concatenated frames split across compressed chunks", async () => {
  const stream = createZstdDecompress();
  const input = Buffer.concat([frame, frame]);
  for (let offset = 0; offset < input.length; offset += 5) {
    stream.write(input.subarray(offset, offset + 5));
  }
  stream.end();
  assert.deepEqual(
    await buffer(stream),
    Buffer.concat([decodedFrame, decodedFrame]),
  );
});

function decode(...frames: Buffer[]) {
  const stream = createZstdDecompress();
  stream.end(Buffer.concat(frames));
  return buffer(stream);
}

test("preserves an invalid window error even when the final block is missing", async () => {
  const header = Buffer.from("28b52ffd00a8", "hex");
  const emptyBlock = Buffer.of(1, 0, 0);
  await assert.rejects(decode(header, emptyBlock), RangeError);
  await assert.rejects(decode(header), RangeError);
});

test("checking a truncated frame does not emit its buffered data", async () => {
  // Two short raw blocks, missing the checksum.
  const stream = createZstdDecompress();
  const result = finished(stream);
  const chunks: Buffer[] = [];
  stream.on("data", (chunk: Buffer) => chunks.push(chunk));
  stream.end(Buffer.from("28b52ffd240410000061611100006161", "hex"));
  await assert.rejects(result, /unexpected EOF/);
  assert.deepEqual(chunks, []);
});

test("reports a truncated tail after a complete concatenated frame", async () => {
  await assert.rejects(decode(frame, frame.subarray(0, -3)), /unexpected EOF/);
});

test("cancellation during decoded output completes the current write", async () => {
  const stream = createZstdDecompress();
  const cancellation = new Error("synthetic cancellation");
  const closed = new Promise<void>((resolve) => stream.once("close", resolve));
  let emittedError: Error | undefined;
  let writeCompleted = false;
  stream.on("error", (error: Error) => {
    emittedError = error;
  });
  stream.once("data", () => stream.destroy(cancellation));
  stream.write(Buffer.concat([frame, frame]), () => {
    writeCompleted = true;
  });
  await closed;
  assert.equal(emittedError, cancellation);
  assert.equal(writeCompleted, true);
});

// Zstandard frames produced with the content checksum flag enabled, including
// a literal JSON record, an empty frame and a multi-block frame with RLE.
const record = Buffer.from(
  "KLUv/SQQgQAAeyJ0b2tlbnMiOjk4NzJ9CmayGYA=",
  "base64",
);
const empty = Buffer.from("KLUv/SQAAQAAmenYUQ==", "base64");
const multiBlock = Buffer.from(
  "KLUv/aQNAAQAVAAAEGFhAQD7/znAAgIAEGFrAABhH0lKBQ==",
  "base64",
);

test("verifies mixed frames across split headers, blocks and checksums", async () => {
  const skippable = Buffer.from("502a4d1801000000ff", "hex");
  const stream = createZstdDecompress();
  const input = Buffer.concat([empty, record, skippable, multiBlock, frame]);
  for (const byte of input) stream.write(Buffer.of(byte));
  stream.end();
  assert.deepEqual(
    await buffer(stream),
    Buffer.concat([
      Buffer.from('{"tokens":9872}\n'),
      Buffer.alloc(262157, "a"),
      decodedFrame,
    ]),
  );
});

test("carries an incomplete checksum stripe across decoded blocks", async () => {
  // Three raw blocks of 4, 28 and 4 bytes with one shared checksum.
  const input = Buffer.from(
    "KLUv/SQkIAAAMDEyM+AAADQ1Njc4OWFiY2RlZmdoaWprbG1ub3BxcnN0dXYhAAB3eHl6+b/wOg==",
    "base64",
  );
  assert.equal(
    (await decode(input)).toString(),
    "0123456789abcdefghijklmnopqrstuvwxyz",
  );
});

test("a later frame cannot silently truncate or overstate its content size", async () => {
  for (const delta of [-1, 1]) {
    const changed = Buffer.from(frame);
    changed.writeUInt32LE(decodedFrame.length + delta, 5);
    await assert.rejects(decode(record, changed), /content size mismatch/);
  }
});

test("rejects decodable changes in a later checksummed frame", async () => {
  const changed = Buffer.from(record);
  changed[changed.indexOf("9872")] ^= 1;
  await assert.rejects(decode(frame, changed, record), /checksum mismatch/);
});

test("rejects a damaged or incomplete checksum", async () => {
  const changed = Buffer.from(multiBlock);
  changed[changed.length - 1] ^= 1;
  await assert.rejects(decode(changed), /checksum mismatch/);
  await assert.rejects(decode(record.subarray(0, -1)), /unexpected EOF/);
});
