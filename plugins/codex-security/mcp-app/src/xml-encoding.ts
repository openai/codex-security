export const bomEncoding = (data: Uint8Array) =>
  data[0] === 0xff && data[1] === 0xfe
    ? "utf-16le"
    : data[0] === 0xfe && data[1] === 0xff
      ? "utf-16be"
      : "utf-8";

// XML can also signal its byte order with the opening '<' code unit.
export function xmlEncoding(bytes: Uint8Array) {
  const [first, second] = bytes;
  if (first === 0x3c && second === 0) return "utf-16le";
  if (first === 0 && second === 0x3c) return "utf-16be";
  return bomEncoding(bytes);
}
