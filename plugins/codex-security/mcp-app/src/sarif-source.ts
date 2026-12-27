import { StringDecoder } from "node:string_decoder";
import { setImmediate } from "node:timers/promises";
import { decodePosixBytes } from "./helpers/posix-path.js";
import { safeRelativePath } from "./contract-values.js";
import type { FindingLocation } from "./models.js";
import { openScanReadRoot } from "./scan-read-root.js";
import { isWindowsUnsafePathComponent } from "./windows-path.js";

// GitHub's primaryLocationLineHash covers 100 UTF-16 units starting
// at each line, continuing onto subsequent lines when necessary.
const size = 100;
const first = BigInt.asUintN(64, 37n ** BigInt(size));

async function lineHashes(
  reader: ReturnType<typeof openScanReadRoot>,
  path: string,
  lines: Set<number>,
  signal?: AbortSignal,
) {
  const hashes = new Map<number, string>();
  const counts = new Map<bigint, number>();
  const window = new Uint16Array(size);
  let cursor = 0;
  let hash = 0n;
  let line = 0;
  let cr = false;

  function consume(text: string) {
    for (let i = 0; i < text.length; i++) {
      const unit = text.charCodeAt(i);
      const skip = cr && unit === 10;
      cr = unit === 13;
      if (skip || unit === 32 || unit === 9) continue;
      const next = cr ? 10 : unit;
      const previous = window[cursor]!;
      window[cursor] = next;
      cursor = (cursor + 1) % size;
      hash = BigInt.asUintN(
        64,
        hash * 37n + BigInt(next) - first * BigInt(previous),
      );
      if (previous !== 10) continue;
      // An unrequested line can still affect a later occurrence number.
      const count = (counts.get(hash) ?? 0) + 1;
      counts.set(hash, count);
      if (lines.has(++line)) hashes.set(line, `${hash.toString(16)}:${count}`);
    }
  }

  const file = reader.openFile(path);
  if (!file) return hashes;
  try {
    const buffer = Buffer.allocUnsafe(64 * 1024);
    const decoder = new StringDecoder("utf8");
    consume("\n");
    signal?.throwIfAborted();
    for (const bytes of file.chunks(buffer)) {
      consume(decoder.write(bytes));
      if (hashes.size === lines.size) return hashes;
      await setImmediate();
      signal?.throwIfAborted();
    }
    consume(decoder.end());
    consume("\uffff" + "\0".repeat(size - 1));
    return hashes;
  } finally {
    file.close();
  }
}

export async function sarifSourceHashes(
  root: Buffer,
  locations: readonly FindingLocation[],
  signal?: AbortSignal,
) {
  const result = new Map<FindingLocation, string>();
  const paths = Map.groupBy(locations, ({ path }) =>
    safeRelativePath(path, "SARIF source location"),
  );
  let reader;
  try {
    reader = openScanReadRoot(decodePosixBytes(root), true);
  } catch {
    return result;
  }
  try {
    for (const [path, group] of paths) {
      signal?.throwIfAborted();
      // A valid report location can address a stream or device on Windows.
      if (
        process.platform === "win32" &&
        path.split("/").some(isWindowsUnsafePathComponent)
      )
        continue;
      const lines = new Set(group.map((location) => location.startLine));
      // Missing, linked, or unreadable sources do not invalidate the report.
      const hashes = await lineHashes(reader, path, lines, signal).catch(() => {
        signal?.throwIfAborted();
        return undefined;
      });
      for (const location of group) {
        const hash = hashes?.get(location.startLine);
        if (hash) result.set(location, hash);
      }
    }
    return result;
  } finally {
    reader.close();
  }
}
