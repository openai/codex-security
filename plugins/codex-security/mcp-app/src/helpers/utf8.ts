import { isUtf8 } from "node:buffer";

export function decodeUtf8(bytes: Buffer): string {
  if (!isUtf8(bytes))
    throw new TypeError("The encoded data was not valid for encoding utf-8");
  return bytes.toString("utf8");
}
