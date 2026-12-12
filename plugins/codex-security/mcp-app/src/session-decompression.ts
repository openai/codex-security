import { Transform, type TransformCallback } from "node:stream";
import { Decompress } from "fzstd";
import { createZstdChecksum } from "./zstd-checksum.ts";

/** Streaming decoder for concatenated Zstandard rollouts on supported Node versions. */
export function createZstdDecompress() {
  let backpressured = false;
  let pending: TransformCallback | undefined;
  function decode(chunk: Buffer, callback: TransformCallback, final = false) {
    backpressured = false;
    try {
      push(chunk, final);
    } catch (error) {
      stream.decodeError = error as Error;
      return callback(stream.decodeError);
    }
    // Transform's automatic backpressure stops delaying writes after end().
    // Keep queued compressed chunks pending until the reader asks for more.
    if (backpressured && !final && !stream.destroyed) pending = callback;
    else callback();
  }
  const stream: Transform & { decodeError?: Error } = new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      decode(chunk, callback);
    },
    read(size) {
      const callback = pending;
      pending = undefined;
      callback?.();
      Transform.prototype._read.call(this, size);
    },
    flush(callback) {
      decode(Buffer.alloc(0), callback, true);
    },
  });
  const push = decodeFrames((chunk) => {
    if (!stream.push(chunk)) backpressured = true;
  });
  return stream;
}

// fzstd skips content checksums without verifying them. Follow the frame and
// block boundaries (RFC 8878 §3.1) so each checksum covers only its own data.
// Pass block bodies straight through, even when split across input chunks.
function decodeFrames(emit: (data: Uint8Array) => void) {
  let next: "frame" | "block" | "checksum" = "frame";
  let remaining = 0;
  let partial = Buffer.alloc(0);
  let decoder: Decompress | undefined;
  let checksum: ReturnType<typeof createZstdChecksum> | undefined;
  let lastBlock: Uint8Array | undefined;

  function decoded(data: Uint8Array) {
    if (!data.length) return;
    checksum?.update(data);
    if (next === "checksum") {
      // Hold the last block until verification, including when the checksum
      // arrives in a later chunk. fzstd can emit multiple blocks in one push.
      if (lastBlock) emit(lastBlock);
      lastBlock = data;
    } else emit(data);
  }

  return (chunk: Buffer, final: boolean) => {
    let input = partial.length ? Buffer.concat([partial, chunk]) : chunk;
    while (input.length) {
      if (remaining) {
        const size = Math.min(remaining, input.length);
        remaining -= size;
        decoder?.push(input.subarray(0, size), !remaining && next === "frame");
        input = input.subarray(size);
      } else if (next === "frame") {
        if (input.length < 5) break;
        const magic = input.readUInt32LE();
        // Skippable frames have a four-byte payload length and no checksum.
        if (magic >>> 4 === 0x184d2a5) {
          if (input.length < 8) break;
          remaining = 8 + input.readUInt32LE(4);
          decoder = undefined;
          continue;
        }
        if (magic !== 0xfd2fb528) throw new Error("invalid zstd data");
        const descriptor = input.readUInt8(4);
        const singleSegment = (descriptor & 0x20) !== 0;
        const sizeFlag = descriptor >> 6;
        const sizeBytes = sizeFlag ? 1 << sizeFlag : Number(singleSegment);
        const dictionaryBytes = [0, 1, 2, 4][descriptor & 3]!;
        // Only multi-segment frames include a window descriptor.
        remaining = (singleSegment ? 5 : 6) + dictionaryBytes + sizeBytes;
        checksum = descriptor & 4 ? createZstdChecksum() : undefined;
        decoder = new Decompress(decoded);
        next = "block";
      } else if (next === "block") {
        if (input.length < 3) break;
        const header = input.readUIntLE(0, 3);
        const type = (header >> 1) & 3;
        if (type === 3) throw new Error("invalid block type");
        // A run-length encoded block stores a single repeated byte.
        remaining = 3 + (type === 1 ? 1 : header >>> 3);
        if (header & 1) next = checksum ? "checksum" : "frame";
      } else {
        if (input.length < 4) break;
        decoder!.push(input.subarray(0, 4), true);
        if (checksum!.digest() !== input.readUInt32LE())
          throw new Error("Zstandard frame checksum mismatch");
        if (lastBlock) emit(lastBlock);
        lastBlock = undefined;
        input = input.subarray(4);
        next = "frame";
      }
    }
    if (final && (input.length || remaining || next !== "frame")) {
      // fzstd can still have a malformed header buffered. Preserve that error
      // without publishing any buffered data from the incomplete frame.
      if (decoder) {
        decoder.ondata = () => {};
        decoder.push(input, true);
      }
      throw new Error("unexpected EOF");
    }
    partial = Buffer.from(input);
  };
}
