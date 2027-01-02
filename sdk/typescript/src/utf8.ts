import { isUtf8 } from "node:buffer";
import { readFile, realpath } from "node:fs/promises";
import { CodexSecurityError } from "./errors.js";

export function decodeUtf8Input(bytes: Buffer, path: string): string {
  if (!isUtf8(bytes))
    throw new CodexSecurityError(`Input file must be valid UTF-8: ${path}`);
  return bytes.toString("utf8");
}

export async function readUtf8File(path: string, signal?: AbortSignal) {
  return decodeUtf8Input(await readFile(path, { signal }), path);
}

// Lossy decoding can select a different file whose name contains U+FFFD.
export async function readPathUtf8(
  path: string,
  invalid: (path: string) => Error,
  read = realpath,
): Promise<string> {
  if (!path.isWellFormed()) throw invalid(path);
  const bytes = await read(path, { encoding: "buffer" });
  if (!isUtf8(bytes)) throw invalid(path);
  return bytes.toString("utf8");
}
