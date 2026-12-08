import { Transform, type TransformCallback } from "node:stream";
import { Decompress } from "fzstd";

/** Streaming decoder for concatenated Zstandard rollouts on supported Node versions. */
export function createZstdDecompress() {
  let decoder: Decompress;
  let backpressured = false;
  let pending: TransformCallback | undefined;
  function decode(chunk: Uint8Array, final?: boolean) {
    try {
      decoder.push(chunk, final);
    } catch (error) {
      stream.decodeError = error as Error;
      return stream.decodeError;
    }
    return undefined;
  }
  const stream: Transform & { decodeError?: Error } = new Transform({
    transform(
      chunk: Buffer,
      _encoding: BufferEncoding,
      callback: TransformCallback,
    ) {
      backpressured = false;
      const error = decode(chunk);
      // Transform's automatic backpressure stops delaying writes after end().
      // Keep queued compressed chunks pending until the reader asks for more.
      if (!error && backpressured && !this.destroyed) pending = callback;
      else callback(error);
    },
    read(size: number) {
      const callback = pending;
      pending = undefined;
      callback?.();
      Transform.prototype._read.call(this, size);
    },
    flush(callback: TransformCallback) {
      callback(decode(new Uint8Array(), true));
    },
  });
  decoder = new Decompress((chunk) => {
    if (!stream.push(chunk)) backpressured = true;
  });
  return stream;
}
