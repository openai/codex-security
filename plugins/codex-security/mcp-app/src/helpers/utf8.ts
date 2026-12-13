import { isUtf8 } from "node:buffer";

export function decodeUtf8(bytes: Buffer): string {
  // Node 20's fatal TextDecoder can silently replace invalid input bytes.
  if (!isUtf8(bytes))
    throw new TypeError("The encoded data was not valid for encoding utf-8");
  return bytes.toString("utf8");
}

// Yield only undecodable bytes so strict readers can stop at the first one.
export function* invalidUtf8Offsets(bytes: Buffer) {
  // A bounded source preview can end partway through a UTF-8 character.
  // Decode the complete prefix at once and leave up to three bytes to escape.
  let offset = 0;
  for (let tail = 1; tail <= 3 && tail < bytes.length; tail++) {
    if (isUtf8(bytes.subarray(0, bytes.length - tail))) {
      offset = bytes.length - tail;
      break;
    }
  }
  while (offset < bytes.length) {
    if (bytes[offset]! < 0x80) {
      offset++;
      continue;
    }
    // A valid UTF-8 code point takes at most four bytes.
    let size = 2;
    while (size <= 4 && !isUtf8(bytes.subarray(offset, offset + size))) size++;
    if (size > 4) yield offset++;
    else offset += size;
  }
}
