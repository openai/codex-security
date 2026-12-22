import { invalidUtf8Offsets } from "./utf8.ts";
import { isUtf8 } from "node:buffer";
import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { posix } from "node:path";

export function decodePosixBytes(bytes: Buffer): string {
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
  if (value.isWellFormed()) return Buffer.from(value);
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

export function resolvePosixPath(
  value: Buffer,
  strict = true,
  storage?: "directory" | "snapshot",
): Buffer {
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
      if (strict || (error as NodeJS.ErrnoException).code !== "ENOENT")
        throw error;
      const path = current.toString("latin1");
      const entry = lstatSync(current, { throwIfNoEntry: false });
      // A configured storage link may predate its target. Keep ".." until
      // the filesystem has followed earlier links, just like a direct path.
      if (storage && entry?.isSymbolicLink()) {
        const link = readlinkSync(current, "latin1");
        const target = posix.isAbsolute(link)
          ? link
          : `${posix.dirname(path)}/${link}`;
        if (storage === "snapshot") {
          // Only the final file may be missing through a snapshot link.
          if (missing.length || link.endsWith("/")) throw error;
          realpathSync.native(Buffer.from(posix.dirname(target), "latin1"));
        }
        current = Buffer.from(normalizePosixPath(target), "latin1");
        continue;
      }
      // Another process may have just created this entry. Resolve it once
      // in strict mode so a dangling symlink still fails.
      if (entry) {
        strict = true;
        continue;
      }
      const name = posix.basename(path);
      // Cancelling an unresolved component can expose an unresolved symlink.
      if (name === "..") throw error;
      missing.push(name);
      current = Buffer.from(posix.dirname(path), "latin1");
    }
  }
}
