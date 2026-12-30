import type { Readable, Transform } from "node:stream";

export function jsonLineStream(
  input: Readable,
  invalidUtf8?: () => void,
): Transform;
export function jsonLines(
  input: Readable,
): AsyncIterable<string> & { close(): void };
