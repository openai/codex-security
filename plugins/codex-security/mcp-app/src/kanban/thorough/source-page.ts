import { createHash } from "node:crypto";
import { McpPageBytes } from "./snapshot-tools.ts";

const digest = (bytes: Buffer) =>
  createHash("sha256").update(bytes).digest("hex");
const decoder = new TextDecoder("utf8", { fatal: true, ignoreBOM: true });
// Do not split a code point across pages. The model receives text; recombining
// pages must reproduce every byte (including a BOM and LF or CRLF terminator).
const boundary = (bytes: Buffer, i: number) => (bytes[i] & 192) !== 128;

export function sourcePage(
  path: string,
  b: Buffer,
  start: number,
  end: number | undefined,
  offset: number,
) {
  let lo = -1,
    hi = 0,
    last = 0;
  while (hi < b.length) {
    if (++last === start) lo = hi;
    const lf = b.indexOf(10, hi);
    hi = lf < 0 ? b.length : lf + 1;
    if (last === end) break;
  }
  if (!last && start === 1) lo = 0;
  if (lo < 0 || (end !== undefined && last !== end))
    throw Error("Choose a line range within the file.");
  if ((offset !== 0 && offset >= hi - lo) || !boundary(b, lo + offset))
    throw Error("Use the nextOffset returned for this line range.");
  const base = {
    path,
    start,
    end: last,
    sha256: digest(b),
    rangeSha256: digest(b.subarray(lo, hi)),
  };
  const startByte = lo + offset;
  // Keep even heavily escaped source within the tool's output budget.
  let size = Math.min(McpPageBytes, hi - startByte);
  for (; ; size = Math.floor(size / 2)) {
    let endByte = startByte + size;
    while (!boundary(b, endByte)) endByte--;
    if (endByte === startByte && endByte < hi)
      throw Error("Source path exceeds the page limit.");
    const page = {
      ...base,
      startByte,
      endByte,
      nextOffset: endByte === hi ? null : endByte - lo,
      text: decoder.decode(b.subarray(startByte, endByte)),
    };
    if (Buffer.byteLength(JSON.stringify(page)) <= McpPageBytes) return page;
    if (!size) throw Error("Source path exceeds the page limit.");
  }
}
