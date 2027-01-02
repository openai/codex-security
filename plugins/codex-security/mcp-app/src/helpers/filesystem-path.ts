import { realpathSync } from "node:fs";
import { basename, dirname, sep, win32 } from "node:path";
import {
  decodePosixBytes,
  encodePosixPath,
  resolvePosixPath,
} from "./posix-path.ts";

const windows = process.platform === "win32";
export const encodePath = (path: string) =>
  windows ? Buffer.from(path, "utf8") : encodePosixPath(path);
export const decodePath = (path: Buffer) =>
  windows ? path.toString("utf8") : decodePosixBytes(path);

export function appendPath(directory: Buffer, name: Buffer): Buffer {
  const separator = encodePath(sep);
  return Buffer.concat(
    directory.subarray(-separator.length).equals(separator)
      ? [directory, name]
      : [directory, separator, name],
  );
}

// libuv before 1.50 miscalculates the UTF-16 length for U+10000, and
// before 1.52 asserts on U+10FFFF. Pass the equivalent pair of WTF-8
// code units at the fs boundary so either filename keeps its exact spelling.
const [uvMajor, uvMinor = 0] = process.versions.uv.split(".").map(Number);
const endpoint = uvMinor < 50 ? /([\u{10000}\u{10ffff}])/u : /(\u{10ffff})/u;

export function windowsPathForFs(path: Buffer | string): Buffer | string {
  if (!windows || uvMajor !== 1 || uvMinor >= 52) return path;
  const text = path.toString();
  if (!endpoint.test(text)) return path;
  return Buffer.concat(
    text.split(endpoint).map((part) => {
      if (part === "\u{10000}") return Buffer.from("eda080edb080", "hex");
      if (part === "\u{10ffff}") return Buffer.from("edafbfedbfbf", "hex");
      return Buffer.from(part);
    }),
  );
}

export function parsedPath(value: string): string {
  if (!windows) return value || ".";
  const root = win32.parse(value).root.replaceAll("/", "\\");
  const parts = value
    .slice(root.length)
    .split(/[/\\]/u)
    .filter((part) => part !== "" && part !== ".");
  if (!root && win32.parse(parts[0] ?? "").root) parts.unshift(".");
  return root + parts.join(sep) || ".";
}

export function resolvedPath(path: Buffer, strict = true): Buffer {
  if (!windows) return resolvePosixPath(path, strict);
  const absolute = win32.resolve(decodePath(path));
  try {
    return encodePath(realpathSync.native(windowsPathForFs(absolute)));
  } catch (error) {
    const parent = dirname(absolute);
    if (
      strict ||
      parent === absolute ||
      (error as NodeJS.ErrnoException).code !== "ENOENT"
    )
      throw error;
    return appendPath(
      resolvedPath(encodePath(parent), false),
      encodePath(basename(absolute)),
    );
  }
}
