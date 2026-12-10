import { Transform, type TransformCallback } from "node:stream";
import { Decompress } from "fzstd";

/** Streaming decoder for concatenated Zstandard rollouts on supported Node versions. */
export function createZstdDecompress() {
  let backpressured = false;
  let pending: TransformCallback | undefined;
  function decode(
    chunk: Uint8Array,
    callback: TransformCallback,
    final = false,
  ) {
    backpressured = false;
    try {
      decoder.push(chunk, final);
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
      decode(new Uint8Array(), callback, true);
    },
  });
  const decoder = new Decompress((chunk) => {
    if (!stream.push(chunk)) backpressured = true;
  });
  return stream;
}
