import { closeSync, lstatSync, openSync, readSync } from "node:fs";
import { join } from "node:path";
import { createRequire } from "node:module";
import type { UnixBinding } from "../../native/binding.mjs";
import type {
  ScanReadBinding,
  ScanReadRoot,
} from "../../native/scan-read-binding.mjs";
import { nativeTarget } from "../../native/platform.mjs";
import { encodePosixPath } from "./helpers/posix-path.ts";

export const unixBinding = (): UnixBinding & ScanReadBinding =>
  createRequire(import.meta.url)("./native/" + nativeTarget + "/unix.node");

export function openScanReadRoot(path: string): ScanReadRoot {
  if (process.platform !== "win32")
    return unixBinding().openScanReadRoot(encodePosixPath(path));

  const root = lstatSync(path, { bigint: true });
  if (!root.isDirectory()) throw new Error("Expected a scan directory");
  return {
    // The caller validates the portable relative path before opening it.
    openFile(relativePath) {
      const parts = relativePath.split("/");
      let current = path;
      for (const [index, part] of parts.entries()) {
        current = join(current, part);
        const info = lstatSync(current, { throwIfNoEntry: false });
        if (!info) return null;
        if (index === parts.length - 1 && !info.isFile())
          throw new Error("Expected a regular non-symlink scan file");
        if (index < parts.length - 1 && !info.isDirectory())
          throw new Error("Expected a non-symlink scan file parent");
      }
      let fd: number | undefined = openSync(current, "r");
      return {
        read(size) {
          if (fd === undefined) throw new Error("Scan file is closed");
          const buffer = Buffer.allocUnsafe(size);
          return buffer.subarray(0, readSync(fd, buffer, 0, size, null));
        },
        close() {
          if (fd !== undefined) closeSync(fd);
          fd = undefined;
        },
      };
    },
    verify() {
      const current = lstatSync(path, { bigint: true });
      if (root.dev !== current.dev || root.ino !== current.ino)
        throw new Error("Scan directory changed while reading");
    },
    close() {},
  };
}

export type {
  ScanReadFile,
  ScanReadRoot,
} from "../../native/scan-read-binding.mjs";
