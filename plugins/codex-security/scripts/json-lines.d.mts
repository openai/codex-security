import type { Readable, Transform } from "node:stream";

export function jsonLineStream(
  input: Readable,
  invalidUtf8?: () => void,
  readableHighWaterMark?: number,
): Transform;
export function jsonLines(
  input: Readable,
  readableHighWaterMark?: number,
): AsyncIterable<string> & { close(): void };
