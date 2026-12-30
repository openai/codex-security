import { pipeline, type Readable, Transform } from "node:stream";

export function recordFrames(input: Readable, invalidUtf8?: () => void) {
  // Frame on CR/LF only. U+2028 and U+2029 are valid inside JSON strings.
  const decoder = new TextDecoder("utf-8", {
    fatal: !!invalidUtf8,
    ignoreBOM: true,
  });
  let tail = "";
  let previousCR = false;
  const decode = (chunk?: Buffer, partial = false) => {
    try {
      tail += decoder.decode(chunk, { stream: partial });
    } catch (error) {
      if (!invalidUtf8) throw error;
      invalidUtf8();
      return;
    }
    if (partial) return;
    if (chunk || tail) frames.push(tail);
    tail = "";
  };
  const frames = new Transform({
    readableObjectMode: true,
    transform(chunk: Buffer, _encoding, done) {
      // Deliver each complete record before decoding the next. An invalid
      // suffix must not discard a receipt that arrived in the same read.
      let start = 0;
      for (let i = 0; i < chunk.length; i++) {
        const byte = chunk[i];
        if (byte !== 10 && byte !== 13) continue;
        if (!(previousCR && byte === 10 && start === i))
          decode(chunk.subarray(start, i));
        previousCR = byte === 13;
        start = i + 1;
      }
      if (start < chunk.length) {
        previousCR = false;
        decode(chunk.subarray(start), true);
      }
      done();
    },
    flush(done) {
      // Closing an app-server pipe early must not deliver a truncated reply.
      if (input.readableEnded) decode();
      done();
    },
  });
  return frames;
}

export function recordLines(input: Readable) {
  return pipeline(input, recordFrames(input), () => {});
}

/** Byte-exact LF records, including their delimiter or the uncommitted suffix. */
export async function* rawLines(chunks: AsyncIterable<Buffer>) {
  const pending: Buffer[] = [];
  for await (const chunk of chunks) {
    let start = 0;
    while (start < chunk.length) {
      const end = chunk.indexOf(10, start);
      if (end === -1) {
        pending.push(chunk.subarray(start));
        break;
      }
      const piece: Buffer = chunk.subarray(start, end + 1);
      start = end + 1;
      if (!pending.length) yield piece;
      else {
        pending.push(piece);
        yield Buffer.concat(pending);
        pending.length = 0;
      }
    }
  }
  if (pending.length) yield Buffer.concat(pending);
}
