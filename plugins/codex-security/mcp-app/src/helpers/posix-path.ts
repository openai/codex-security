import { invalidUtf8Offsets } from "./utf8.ts";
import { isUtf8 } from "node:buffer";
import { lstatSync, realpathSync } from "node:fs";
import { posix } from "node:path";

export function decodePosixBytes(bytes: Buffer): string {
  // Node 20's fatal TextDecoder can replace invalid bytes in longer inputs.
  if (isUtf8(bytes)) return bytes.toString("utf8");
  // Escape only undecodable bytes, keeping each valid span intact.
  let value = "";
  let start = 0;
  for (const index of invalidUtf8Offsets(bytes)) {
    value +=
      bytes.toString("utf8", start, index) +
      String.fromCharCode(0xdc00 + bytes[index]!);
    start = index + 1;
  }
  return value + bytes.toString("utf8", start);
}

export function encodePosixPath(value: string): Buffer {
  if (/[\ud800-\udc7f\udd00-\udfff]/u.test(value)) {
    throw new Error("UTF-8 cannot encode an unpaired surrogate");
  }
  return Buffer.concat(
    value
      .split(/([\udc80-\udcff])/u)
      .map((part) =>
        /^[\udc80-\udcff]$/u.test(part)
          ? Buffer.from([part.charCodeAt(0) - 0xdc00])
          : Buffer.from(part),
      ),
  );
}

export function normalizePosixPath(path: string): string {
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

export function resolvePosixPath(value: Buffer, strict = true): Buffer {
  const missing: string[] = [];
  let current = value;
  while (true) {
    try {
      const resolved = realpathSync.native(current, { encoding: "buffer" });
      // Latin-1 preserves raw path bytes while joining missing components.
      return Buffer.from(
        posix.join(resolved.toString("latin1"), ...missing.reverse()),
        "latin1",
      );
    } catch (error) {
      if (
        strict ||
        (error as NodeJS.ErrnoException).code !== "ENOENT" ||
        lstatSync(current, { throwIfNoEntry: false }) !== undefined
      )
        throw error;
      // Existing dangling links are rejected above; only absent components
      // may be appended to a canonical existing ancestor.
      const path = current.toString("latin1");
      const name = posix.basename(path);
      // Cancelling an unresolved component can expose an unresolved symlink.
      if (name === "..") throw error;
      missing.push(name);
      current = Buffer.from(posix.dirname(path), "latin1");
    }
  }
}
