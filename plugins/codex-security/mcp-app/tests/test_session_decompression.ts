import assert from "node:assert/strict";
import { buffer } from "node:stream/consumers";
import { test } from "node:test";
import { importSource } from "./import-module.ts";

const { createZstdDecompress } = await importSource(
  "src/session-decompression.ts",
);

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

test("reports a truncated tail after a complete concatenated frame", async () => {
  const stream = createZstdDecompress();
  stream.end(Buffer.concat([frame, frame.subarray(0, frame.length - 3)]));
  await assert.rejects(buffer(stream), /unexpected EOF/);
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
  const stream = createZstdDecompress();
  stream.end(
    Buffer.from(
      "KLUv/SQkIAAAMDEyM+AAADQ1Njc4OWFiY2RlZmdoaWprbG1ub3BxcnN0dXYhAAB3eHl6+b/wOg==",
      "base64",
    ),
  );
  assert.equal(
    (await buffer(stream)).toString(),
    "0123456789abcdefghijklmnopqrstuvwxyz",
  );
});

test("rejects decodable changes in a later checksummed frame", async () => {
  const changed = Buffer.from(record);
  changed[changed.indexOf("9872")] ^= 1;
  const stream = createZstdDecompress();
  stream.end(Buffer.concat([frame, changed, record]));
  await assert.rejects(buffer(stream), /checksum mismatch/);
});

test("rejects a damaged or incomplete checksum", async () => {
  const changed = Buffer.from(multiBlock);
  changed[changed.length - 1] ^= 1;
  const stream = createZstdDecompress();
  stream.end(changed);
  await assert.rejects(buffer(stream), /checksum mismatch/);
  const truncated = createZstdDecompress();
  truncated.end(record.subarray(0, -1));
  await assert.rejects(buffer(truncated), /unexpected EOF/);
});
