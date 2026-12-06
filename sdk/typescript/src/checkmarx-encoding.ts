/* Generated from plugin checkmarx-encoding.ts. Run `pnpm generate:models`. */
// XML can signal its byte order with a BOM or the opening '<' code unit.
export function reportEncoding(bytes: Buffer) {
  const [first, second] = bytes;
  if ((first === 0xff && second === 0xfe) || (first === 0x3c && second === 0))
    return "utf-16le";
  if ((first === 0xfe && second === 0xff) || (first === 0 && second === 0x3c))
    return "utf-16be";
  return "utf-8";
}
