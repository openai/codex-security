import { isUtf8 } from "node:buffer";
import { readFile } from "node:fs/promises";
import { CodexSecurityError } from "./errors.js";

export function decodeUtf8Input(bytes: Buffer, path: string): string {
  if (!isUtf8(bytes))
    throw new CodexSecurityError(`Input file must be valid UTF-8: ${path}`);
  return bytes.toString("utf8");
}

export async function readUtf8File(path: string, signal?: AbortSignal) {
  return decodeUtf8Input(await readFile(path, { signal }), path);
}
