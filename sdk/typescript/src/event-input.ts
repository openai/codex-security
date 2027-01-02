import type { Readable } from "node:stream";
import { CodexSecurityError } from "./errors.js";

// Keep one strict decoder for the stream so only the initial BOM is consumed.
// Decode up to each LF so a malformed later record cannot hide an earlier line.
async function* decodedLines(input: Readable): AsyncGenerator<string> {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let line = 1;
  let pending = "";
  function decode(bytes?: Uint8Array): string {
    try {
      return decoder.decode(bytes, { stream: bytes !== undefined });
    } catch (cause) {
      throw new CodexSecurityError(
        `Invalid UTF-8 on event input line ${line}.`,
        { cause },
      );
    }
  }
  for await (const chunk of input) {
    const bytes: Uint8Array =
      typeof chunk === "string" ? Buffer.from(chunk) : chunk;
    let start = 0;
    while (start < bytes.length) {
      const lf = bytes.indexOf(10, start);
      if (lf < 0) {
        pending += decode(bytes.subarray(start));
        break;
      }
      yield pending + decode(bytes.subarray(start, lf + 1));
      line++;
      pending = "";
      start = lf + 1;
    }
  }
  pending += decode();
  if (pending) yield pending;
}

export async function* readEventLines(input: Readable): AsyncGenerator<string> {
  for await (const line of decodedLines(input))
    yield line.replace(/\r?\n$/, "");
}

export async function readEventText(input: Readable): Promise<string> {
  let text = "";
  for await (const line of decodedLines(input)) text += line;
  return text;
}
