import {
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  writeFileSync,
} from "node:fs";
import { unixBinding } from "../native";
import { decodePosixBytes, encodePosixPath } from "./posix-path";
import { escapeControls } from "./json";
import {
  parsedPath,
  resolvedPath,
  windowsPathForFs,
} from "./resolve-security-md";
import { decodeUtf8 } from "./utf8";

export function filesystemErrorMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  // Keep terminal controls in filesystem diagnostics escaped.
  return error instanceof Error && ("errno" in error || "winerror" in error)
    ? escapeControls(message)
    : message;
}

export function normalizePath(path: string): string {
  if (process.platform === "win32") return parsedPath(path);
  const prefix =
    path.startsWith("//") && !path.startsWith("///")
      ? "//"
      : path.startsWith("/")
        ? "/"
        : "";
  // Remove empty/dot components without changing symlink-sensitive "..".
  return (
    prefix +
      path
        .split("/")
        .filter((part) => part && part !== ".")
        .join("/") || "."
  );
}

export const fsPath = (path: string) =>
  process.platform === "win32" ? windowsPathForFs(path) : encodePosixPath(path);

export function resolvedPathText(path: string, strict = true): string {
  if (process.platform === "win32")
    return resolvedPath(Buffer.from(path), strict).toString();
  return decodePosixBytes(resolvedPath(encodePosixPath(path), strict));
}

export function environmentValue(name: string): string | undefined {
  if (process.platform === "win32") return process.env[name];
  const value = unixBinding().unixEnvironment(Buffer.from(name));
  return value === null ? undefined : decodePosixBytes(value);
}

export function isMissingPathError(error: unknown): boolean {
  return ["ENOENT", "ENOTDIR", "ELOOP"].includes(
    (error as NodeJS.ErrnoException).code ?? "",
  );
}

function readError(error: unknown, path: string, label?: string): never {
  // Preserve pathlib.exists() diagnostics only for callers with missing-file labels.
  if (label !== undefined && isMissingPathError(error))
    throw new Error(`${label} missing: ${path}`);
  throw error;
}

export function readFile(path: string | number, label?: string): Buffer {
  if (typeof path === "number") return readFileSync(path);
  try {
    return readFileSync(fsPath(path));
  } catch (error) {
    return readError(error, path, label);
  }
}

export function* readChunks(
  path: string,
  label?: string,
  size = 64 * 1024,
): Iterable<Buffer> {
  let descriptor: number | undefined;
  try {
    descriptor = openSync(fsPath(path), "r");
    while (true) {
      const chunk = Buffer.allocUnsafe(size);
      const length = readSync(descriptor, chunk, 0, chunk.length, null);
      if (length === 0) return;
      yield chunk.subarray(0, length);
    }
  } catch (error) {
    readError(error, path, label);
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

export function* readUtf8Lines(path: string, label?: string): Iterable<string> {
  let parts: Buffer[] = [];
  let skipLineFeed = false;
  for (const chunk of readChunks(path, label)) {
    let start = skipLineFeed && chunk[0] === 10 ? 1 : 0;
    skipLineFeed = false;
    for (let index = start; index < chunk.length; index++) {
      const byte = chunk[index];
      if (byte !== 10 && byte !== 13) continue;
      parts.push(chunk.subarray(start, index));
      yield decodeUtf8(parts.length === 1 ? parts[0]! : Buffer.concat(parts));
      parts = [];
      if (byte === 13) {
        if (chunk[index + 1] === 10) index++;
        else if (index + 1 === chunk.length) skipLineFeed = true;
      }
      start = index + 1;
    }
    if (start < chunk.length) parts.push(chunk.subarray(start));
  }
  if (parts.length)
    yield decodeUtf8(parts.length === 1 ? parts[0]! : Buffer.concat(parts));
}

export function mkdir(path: string): void {
  mkdirSync(fsPath(path), { recursive: true });
}

export function writeFile(
  path: string,
  chunks: Iterable<Buffer>,
  exclusive = false,
): void {
  const descriptor = openSync(
    fsPath(path),
    exclusive ? "wx" : "w",
    exclusive ? 0o600 : undefined,
  );
  try {
    for (const chunk of chunks) writeFileSync(descriptor, chunk);
  } finally {
    closeSync(descriptor);
  }
}
