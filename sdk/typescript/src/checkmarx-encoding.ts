/* Generated from plugin checkmarx-encoding.ts. Run `pnpm generate:models`. */
import { isAscii } from "node:buffer";

// XML can signal its byte order with a BOM or the opening '<' code unit.
function initialEncoding(bytes: Buffer) {
  const [first, second] = bytes;
  if ((first === 0xff && second === 0xfe) || (first === 0x3c && second === 0))
    return "utf-16le";
  if ((first === 0xfe && second === 0xff) || (first === 0 && second === 0x3c))
    return "utf-16be";
  return "utf-8";
}

// Keep the XML declaration in the first block, even across short reads.
// Its characters are ASCII in every supported encoding, or UTF-16 code units.
function* reportBlocks(chunks: Iterable<Buffer>) {
  let prefix: Buffer[] = [];
  let length = 0;
  let state: "prefix" | "declaration" | "body" = "prefix";
  for (const bytes of chunks) {
    if (state === "body") {
      yield bytes;
      continue;
    }
    prefix.push(bytes);
    length += bytes.length;
    if (state === "prefix") {
      if (length < 14) continue; // BOM and '<?xml ' in UTF-16
      const start = Buffer.concat(prefix, 14);
      const text = new TextDecoder(initialEncoding(start)).decode(start);
      if (/^<\?xml\s/u.test(text)) state = "declaration";
    }
    if (state === "declaration" && !bytes.includes(0x3e)) continue;
    yield prefix.length === 1 ? bytes : Buffer.concat(prefix);
    prefix = [];
    state = "body";
  }
  if (prefix.length) yield Buffer.concat(prefix);
}

export function reportEncoding(bytes: Buffer) {
  const detected = initialEncoding(bytes);
  const utf8Bom = bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
  if (detected === "utf-8" && bytes[utf8Bom ? 3 : 0] !== 0x3c) return detected;
  const end = bytes.indexOf(0x3e);
  if (end < 0) return detected;
  const header = new TextDecoder(detected).decode(bytes.subarray(0, end));
  const label = /^<\?xml\s[^?]*\sencoding\s*=\s*['"]([^'"]+)['"]/u
    .exec(header)?.[1]
    ?.toLowerCase();
  if (!label) return detected;
  if (/^utf-?16$/u.test(label) && detected.startsWith("utf-16"))
    return detected;
  const encoding = label.replace(/^utf(8|16)/u, "utf-$1");
  if (encoding === detected) return detected;
  if (detected === "utf-8" && !utf8Bom) {
    if (/^(us-)?ascii$/u.test(label)) return "ascii";
    if (/^(iso[-_]?8859[-_]?1|latin-?1)$/u.test(label)) return "latin1";
    if (/^(iso[-_]?8859[-_]?2|latin-?2)$/u.test(label)) return "iso-8859-2";
    if (/^(windows-1250|cp1250)$/u.test(label)) return "windows-1250";
    if (/^(windows-1252|cp1252)$/u.test(label)) return "windows-1252";
  }
  throw new Error(
    "The CxSAST XML encoding is unsupported or does not match the report bytes.",
  );
}

export function* decodeReport(chunks: Iterable<Buffer>) {
  let encoding: string | undefined;
  let decoder: TextDecoder | undefined;
  for (const bytes of reportBlocks(chunks)) {
    encoding ??= reportEncoding(bytes);
    if (encoding === "ascii" && !isAscii(bytes))
      throw new Error("Invalid ASCII in CxSAST report.");
    // WHATWG TextDecoder maps ISO-8859-1 to Windows-1252.
    if (encoding === "latin1" || encoding === "ascii") {
      yield bytes.toString("latin1");
    } else {
      decoder ??= new TextDecoder(encoding, { fatal: true });
      yield decoder.decode(bytes, { stream: true });
    }
  }
  if (decoder) yield decoder.decode();
}
