import { isUtf8 } from "node:buffer";
import {
  accessSync,
  constants,
  lstatSync,
  readdirSync,
  realpathSync,
  statSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, extname, isAbsolute, join } from "node:path";
import { pipeline, Readable } from "node:stream";
import { normalizePath } from "../helpers/helper-files";
import { openScanReadRoot } from "../scan-read-root";
import { createZstdDecompress } from "../session-decompression";
import { stripScanText } from "./scan-text";
import { expandHome } from "../helpers/resolve-security-md";

function expand(path: string) {
  if (!path.isWellFormed()) throw new Error("Invalid rollout path.");
  return normalizePath(expandHome(path, homedir()));
}

function canonical(path: string): string {
  const resolved = realpathSync.native(path, { encoding: "buffer" });
  if (!isUtf8(resolved)) throw new Error("Invalid state path.");
  return resolved.toString();
}

function readable(path: string) {
  try {
    accessSync(path, constants.R_OK);
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/** The first configured home with a readable state DB wins. */
export function stateDatabase(env: NodeJS.ProcessEnv): string | undefined {
  const setting = (name: string) => {
    const value = env[name];
    if (!value || !stripScanText(value)) return;
    return expand(value);
  };
  const explicit = setting("CODEX_STATE_DB");
  if (explicit) return readable(explicit) ? canonical(explicit) : undefined;
  const home = setting("CODEX_HOME") ?? join(homedir(), ".codex");
  for (const root of [
    setting("CODEX_SQLITE_HOME"),
    home,
    join(home, "sqlite"),
  ]) {
    if (!root) continue;
    let best: { path: string; version: bigint } | undefined;
    try {
      const resolvedRoot = canonical(root);
      for (const name of readdirSync(resolvedRoot)) {
        const match = /^state_(\p{Nd}+)\.sqlite$/u.exec(name);
        if (!match) continue;
        const path = join(resolvedRoot, name);
        if (!readable(path)) continue;
        const version = BigInt(
          match[1].replace(/[^\d]/gu, (digit) => {
            // Decimal digit blocks are contiguous, with ten code points per set.
            const point = digit.codePointAt(0)!;
            let base = point;
            while (/\p{Nd}/u.test(String.fromCodePoint(base - 1))) base--;
            return String((point - base) % 10);
          }),
        );
        if (!best || version > best.version) best = { path, version };
      }
    } catch {
      continue;
    }
    if (best) return canonical(best.path);
  }
}

/** Native cold storage may replace an indexed JSONL file in place. */
export function rolloutPath(value: unknown) {
  if (typeof value !== "string") return;
  try {
    let path = expand(value);
    if (!isAbsolute(path)) return;
    if (
      !lstatSync(path, { throwIfNoEntry: false }) &&
      extname(path) === ".jsonl"
    )
      path += ".zst";
    const resolved = canonical(path);
    const systemAlias =
      process.platform === "darwin" &&
      /^\/(?:var|tmp)\//u.test(path) &&
      resolved === "/private" + path;
    if ((resolved === path || systemAlias) && lstatSync(resolved).isFile())
      return resolved;
  } catch {
    return;
  }
}

function openUsageFile(path: string) {
  const root = openScanReadRoot(dirname(path));
  try {
    const file = root.openFile(basename(path));
    if (!file) throw new Error("Rollout unavailable.");
    return file;
  } finally {
    root.close();
  }
}

// Scan context also needs the session IDs while taking its SQLite snapshot.
export function readReceipt(path: string) {
  const file = openUsageFile(path);
  try {
    const chunks: Buffer[] = [];
    while (true) {
      const bytes = file.read(Buffer.allocUnsafe(4096));
      if (!bytes.length) return Buffer.concat(chunks);
      chunks.push(bytes);
    }
  } finally {
    file.close();
  }
}

// Preserve raw line endings: an in-progress last record must not be billed.
export async function* rolloutLines(path: string, verifyEnd = true) {
  const file = openUsageFile(path);
  function* chunks() {
    while (true) {
      const bytes = file.read(Buffer.allocUnsafe(64 * 1024));
      if (!bytes.length) return;
      yield bytes;
    }
  }
  const compressed = extname(path) === ".zst";
  const input = Readable.from(chunks());
  const stream = compressed
    ? pipeline(input, createZstdDecompress(), () => {})
    : input;
  const pending: Buffer[] = [];
  try {
    for await (const chunk of stream.iterator({ destroyOnReturn: false })) {
      let start = 0;
      while (start < chunk.length) {
        const end = chunk.indexOf(10, start);
        if (end === -1) {
          pending.push(chunk.subarray(start));
          break;
        }
        const piece: Buffer = chunk.subarray(start, end + 1);
        start = end + 1;
        if (!pending.length) yield piece;
        else {
          pending.push(piece);
          yield Buffer.concat(pending);
          pending.length = 0;
        }
      }
    }
    if (pending.length) yield Buffer.concat(pending);
  } finally {
    try {
      // Parsing a completion may stop before the last frame checksum.
      if (compressed && verifyEnd && !stream.readableEnded)
        for await (const _ of stream) {
          /* drain */
        }
    } finally {
      input.destroy();
      stream.destroy();
      file.close();
    }
  }
}
