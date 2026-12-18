import { decodePosixBytes } from "./posix-path.ts";
import { readChunks } from "./helper-files.ts";

export const PREVIEW_BYTES = 1024;
export const PREVIEW_READ_BYTES = 64 * 1024;

export const bomEncoding = (data: Buffer) =>
  data[0] === 0xff && data[1] === 0xfe
    ? "utf-16le"
    : data[0] === 0xfe && data[1] === 0xff
      ? "utf-16be"
      : "utf-8";

function decodeSource(data: Buffer): string {
  // Preview decoding historically ignores malformed or incomplete source units.
  const encoding = bomEncoding(data);
  if (encoding === "utf-8")
    return decodePosixBytes(data)
      .replace(/^[\ufeff]/u, "")
      .replace(/[\udc80-\udcff]/gu, "");
  const units = Buffer.from(data.subarray(2, data.length - (data.length % 2)));
  if (encoding === "utf-16be") units.swap16();
  return units.toString("utf16le").replace(/[\ud800-\udfff]/gu, "");
}

// A UTF-16 NUL is two aligned zero bytes in either byte order.
// As in decodeSource, ignore an incomplete final code unit.
function hasUtf16Null(data: Buffer, start = 0): boolean {
  for (let i = start; i + 1 < data.length; i += 2) {
    if (data[i] === 0 && data[i + 1] === 0) return true;
  }
  return false;
}

export function truncateUtf8(text: string, budget: number): string {
  if (budget <= 0) return "";
  if (text.length <= budget && Buffer.byteLength(text) <= budget) return text;
  const bytes = Buffer.allocUnsafe(budget);
  const written = bytes.write(text);
  return bytes.toString("utf8", 0, written);
}

export function renderTextPreview(data: Buffer, budget: number): string {
  if (budget <= 0) return "";
  const text = decodeSource(data);
  const raw = text.includes("\r") ? text.split(/\r\n?|\n/u) : text.split("\n");
  const first = raw.findIndex((line) => line.trim());
  if (first < 0) return "";
  const last = raw.findLastIndex((line) => line.trim());
  if (first === last) {
    // Copy a trimmed substring so it doesn't retain the whole sample.
    const line = raw[first];
    if (Buffer.byteLength(line) > budget) return truncateUtf8(line, budget);
    return raw.length === 1 ? line : Buffer.from(line).toString();
  }
  const complete = raw.slice(first, last + 1).join("\n");
  if (Buffer.byteLength(complete) <= budget) return complete;
  const selected = raw.filter((line) => line.trim());
  if (selected.length > 22) {
    const rest = selected.splice(12);
    selected.push("...");
    for (let i = 0; i < 10; i++)
      selected.push(rest[Math.floor((i * (rest.length - 1)) / 9)]);
  }
  const sampled = selected.join("\n");
  if (Buffer.byteLength(sampled) <= budget) return sampled;
  // Find the widest common cap without allocating a preview for each guess.
  const scratch = Buffer.allocUnsafe(budget);
  let low = 0,
    high = budget;
  while (low <= high) {
    const width = Math.floor((low + high) / 2);
    let size = selected.length - 1; // newlines
    for (const line of selected) {
      size += line === "..." ? 3 : scratch.write(line, 0, width);
      if (size > budget) break;
    }
    if (size <= budget) low = width + 1;
    else high = width - 1;
  }
  if (high < 0) return truncateUtf8(sampled, budget);
  const best = selected
    .map((line) => (line === "..." ? line : truncateUtf8(line, high)))
    .join("\n");
  const content = best.trim();
  return content && content !== "..." ? best : truncateUtf8(sampled, budget);
}

/** Share bounded preview and binary classification across file and Git reads. */
export function createSourceSampler({ preview = true } = {}) {
  // Binary checks only need the first two bytes to recognize a UTF-16 BOM.
  const sampleLimit = preview ? PREVIEW_READ_BYTES : 2;
  let sample = Buffer.alloc(0),
    binary = false,
    tail: number | undefined;
  return {
    consume(data: Buffer): boolean {
      if (!data.length) return !binary;
      if (sample.length < sampleLimit)
        sample = Buffer.concat([
          sample,
          data.subarray(0, sampleLimit - sample.length),
        ]);
      // Keep the first byte until a split BOM can be identified.
      if (sample.length === 1) tail = sample[0];
      else if (bomEncoding(sample) === "utf-8")
        binary ||= tail === 0 || data.includes(0);
      else {
        const start = tail === undefined ? 0 : 1;
        binary ||= (tail === 0 && data[0] === 0) || hasUtf16Null(data, start);
        tail = (data.length - start) % 2 ? data[data.length - 1] : undefined;
      }
      return !binary;
    },
    finish(): [Buffer, boolean] {
      binary ||= sample.length === 1 && tail === 0;
      return [binary ? Buffer.alloc(0) : sample, binary];
    },
  };
}

/** Retain a bounded preview while checking every byte for binary content. */
export function sampleFile(
  path: string,
  { preview = true } = {},
): [Buffer, boolean] {
  try {
    const sampler = createSourceSampler({ preview });
    for (const chunk of readChunks(path)) if (!sampler.consume(chunk)) break;
    return sampler.finish();
  } catch {
    return [Buffer.alloc(0), true];
  }
}
