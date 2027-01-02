import { Transform } from "node:stream";

// Only CR and LF delimit records. Unicode separators and invalid escapes must
// reach JSON.parse unchanged. Decode each record before inspecting the next so
// an invalid UTF-8 suffix cannot discard a receipt from the same read.
/**
 * @param {import("node:stream").Readable} input
 * @param {() => void} [invalidUtf8]
 * @param {number} [readableHighWaterMark]
 */
export function jsonLineStream(input, invalidUtf8, readableHighWaterMark) {
  const decoder = new TextDecoder("utf-8", {
    fatal: !!invalidUtf8,
    ignoreBOM: true,
  });
  let pending = "";
  let afterCR = false;
  function decode(bytes, stream = false) {
    try {
      // Preserve strings split between the two halves of a surrogate pair.
      pending +=
        typeof bytes === "string"
          ? decoder.decode() + bytes
          : decoder.decode(bytes, { stream });
    } catch (error) {
      if (!invalidUtf8) throw error;
      invalidUtf8();
    }
  }
  return new Transform({
    readableObjectMode: true,
    readableHighWaterMark,
    decodeStrings: false,
    transform(chunk, _encoding, done) {
      let start = 0;
      for (let i = 0; i < chunk.length; i++) {
        const byte = typeof chunk === "string" ? chunk.charCodeAt(i) : chunk[i];
        if (byte !== 10 && byte !== 13) continue;
        if (!(afterCR && byte === 10 && start === i)) {
          decode(chunk.slice(start, i));
          this.push(pending);
          pending = "";
        }
        afterCR = byte === 13;
        start = i + 1;
      }
      if (start < chunk.length) {
        afterCR = false;
        decode(chunk.slice(start), true);
      }
      done();
    },
    flush(done) {
      // A read error or cancellation can leave an incomplete record.
      if (input.readableEnded) {
        decode();
        if (pending) this.push(pending);
      }
      done();
    },
  });
}

/**
 * @param {import("node:stream").Readable} input
 * @param {number} [readableHighWaterMark]
 * @returns {AsyncIterable<string> & {close(): void}}
 */
export function jsonLines(input, readableHighWaterMark) {
  const lines = jsonLineStream(input, undefined, readableHighWaterMark);
  let failure;
  function close(error) {
    if (lines.writableEnded) return;
    failure = error;
    input.unpipe(lines);
    // Backpressure can leave complete decompressed blocks upstream as well.
    if (error) {
      for (let chunk; (chunk = input.read()) !== null;) lines.write(chunk);
    }
    lines.end();
  }
  input.once("error", close);
  // Early return must not leave a child blocked on stdout.
  lines.once("close", () => input.resume());
  input.pipe(lines);
  return {
    close,
    async *[Symbol.asyncIterator]() {
      yield* lines;
      if (failure) throw failure;
    },
  };
}
