import { Transform, type Readable } from "node:stream";

// JSON strings may contain literal U+2028/U+2029. Frame on CR/LF only and
// leave both valid and malformed escape sequences for JSON.parse.
export function jsonLineStream(input: Readable, onInvalidUtf8?: () => void) {
  const decoder = new TextDecoder("utf-8", {
    fatal: !!onInvalidUtf8,
    ignoreBOM: true,
  });
  let pending = "";
  let afterCR = false;
  return new Transform({
    readableObjectMode: true,
    transform(chunk: Buffer, _encoding, done) {
      // Deliver each record before decoding the next so a malformed suffix
      // cannot discard a receipt from the same read.
      let start = 0;
      for (let i = 0; i < chunk.length; i++) {
        const byte = chunk[i];
        if (byte !== 10 && byte !== 13) continue;
        if (!(afterCR && byte === 10 && i === start)) {
          pending += decode(chunk.subarray(start, i));
          this.push(pending);
          pending = "";
        }
        start = i + 1;
        afterCR = byte === 13;
      }
      if (start < chunk.length) {
        pending += decode(chunk.subarray(start), true);
        afterCR = false;
      }
      done();
    },
    flush(done) {
      // Cancellation or a read error can end the transform mid-record.
      if (input.readableEnded) {
        pending += decode();
        if (pending) this.push(pending);
      }
      done();
    },
  });

  function decode(bytes?: Buffer, stream = false) {
    try {
      return decoder.decode(bytes, { stream });
    } catch {
      onInvalidUtf8?.();
      return "";
    }
  }
}

export function jsonLines(input: Readable) {
  const lines = jsonLineStream(input);
  let readError: Error | undefined;
  const close = () => {
    input.unpipe(lines);
    lines.end();
  };
  input.once("error", (error) => {
    // Destroying the transform would discard complete buffered records.
    readError = error;
    close();
  });
  // An early iterator return must not block a child still writing to stdout.
  lines.once("close", () => input.resume());
  input.pipe(lines);
  return {
    close,
    async *[Symbol.asyncIterator](): AsyncGenerator<string> {
      yield* lines;
      if (readError) throw readError;
    },
  };
}
