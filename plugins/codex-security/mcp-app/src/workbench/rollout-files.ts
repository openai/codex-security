import { isUtf8 } from "node:buffer";
import {
  accessSync,
  constants,
  lstatSync,
  readdirSync,
  realpathSync,
  statSync,
} from "node:fs";
import { basename, dirname, extname, isAbsolute, join } from "node:path";
import { pipeline, Readable } from "node:stream";
import {
  append,
  environmentValue,
  normalizePath,
} from "../helpers/helper-files";
import { openScanReadRoot } from "../scan-read-root";
import { createZstdDecompress } from "../session-decompression";
import { stripScanText } from "./scan-text";
import { expandHome } from "../helpers/resolve-security-md";

function expand(path: string) {
  const expanded = expandHome(path, environmentValue("HOME"));
  if (!expanded.isWellFormed()) throw new Error("Invalid rollout path.");
  return normalizePath(expanded);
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
    const value = env === process.env ? environmentValue(name) : env[name];
    return value && stripScanText(value) ? value : undefined;
  };
  const explicit = setting("CODEX_STATE_DB");
  if (explicit) {
    const path = expand(explicit);
    return readable(path) ? canonical(path) : undefined;
  }
  const home = setting("CODEX_HOME") ?? "~/.codex";
  for (const root of [
    setting("CODEX_SQLITE_HOME"),
    home,
    append(home, "sqlite"),
  ]) {
    if (!root) continue;
    let best: { path: string; version: bigint } | undefined;
    try {
      // An unavailable optional root must not hide another usable index.
      const resolvedRoot = canonical(expand(root));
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
    return Buffer.concat([...file.chunks()]);
  } finally {
    file.close();
  }
}

// Preserve raw line endings: an in-progress last record must not be billed.
export async function* rolloutLines(path: string, verifyEnd = true) {
  const file = openUsageFile(path);
  const compressed = extname(path) === ".zst";
  const input = Readable.from(file.chunks());
  const stream = compressed
    ? pipeline(input, createZstdDecompress(), () => {})
    : input;
  const pending: Buffer[] = [];
  try {
    const chunks: AsyncIterable<Buffer> = stream.iterator({
      destroyOnReturn: false,
    });
    for await (const chunk of chunks) {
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
