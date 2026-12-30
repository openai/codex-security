import { createReadStream } from "node:fs";
import { readdir } from "node:fs/promises";
import zlib from "node:zlib";
import { recordFrames } from "./record-lines.js";
import { pipeline, type Transform } from "node:stream";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { bundledPluginRoot } from "./runtime.js";
import { parseJson } from "./value.js";
import { asRecord, nodeErrorCode } from "./record.js";
import { assertUniqueJsonKeys } from "./json-keys.js";

export async function* sessionFiles(directory: string): AsyncGenerator<string> {
  let entries;
  try {
    entries = await readdir(directory, { withFileTypes: true });
  } catch (error) {
    if (nodeErrorCode(error) === "ENOENT") return;
    throw error;
  }
  for (const entry of entries) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      yield* sessionFiles(path);
    } else if (
      entry.isFile() &&
      (entry.name.endsWith(".jsonl") || entry.name.endsWith(".jsonl.zst"))
    ) {
      yield path;
    }
  }
}

export function parseSessionLine(line: string | undefined) {
  if (!line) return null;
  const event = asRecord(parseJson(() => line));
  if (!event) return null;
  // Skipping a conflicting header can turn copied history into owned activity.
  assertUniqueJsonKeys(line, "Saved session contains duplicate JSON keys.");
  // Empty placeholders carry no history. A live writer can still append its header.
  if (event["type"] === undefined && Object.keys(event).length === 0)
    return null;
  return event;
}

export type HeaderDamage = { error?: Error };

/** Plain and cold compressed rollouts have the same newline-delimited format. */
export async function* sessionLines(
  path: string,
  damage?: HeaderDamage,
): AsyncGenerator<string> {
  const decompressor = path.endsWith(".zst")
    ? await sessionDecompressor()
    : null;
  const file = createReadStream(path);
  const stream =
    decompressor !== null ? pipeline(file, decompressor, () => {}) : file;
  const lines = stream.pipe(recordFrames(stream));
  // Drain records from verified frames before reporting a corrupt suffix.
  // Destroying the line stream on error would lose its buffered records.
  let failure: Error | undefined;
  stream.on("error", (error) => {
    failure = error;
    lines.end();
  });
  try {
    yield* lines;
    if (failure) {
      if (!damage || failure !== decompressor?.decodeError) throw failure;
      damage.error ??= failure;
    }
  } finally {
    stream.destroy();
  }
}

/** Native zstd can stop at the first frame. Only a newline completes a header. */
export async function firstNativeSessionLine(
  path: string,
): Promise<string | undefined> {
  if (!path.endsWith(".zst") || typeof zlib.createZstdDecompress !== "function")
    return;
  const stream = pipeline(
    createReadStream(path),
    zlib.createZstdDecompress(),
    () => {},
  );
  try {
    stream.setEncoding("utf8");
    let line = "";
    for await (const chunk of stream as AsyncIterable<string>) {
      const newline = chunk.search(/[\r\n]/u);
      if (newline >= 0) return line + chunk.slice(0, newline);
      line += chunk;
    }
  } catch {
    // The complete portable reader handles unsupported or damaged frames.
  } finally {
    stream.destroy();
  }
}

async function sessionDecompressor() {
  // Decode every concatenated frame and reject truncated tails. Native Node
  // Zstandard streams can finish successfully after only the first frame.
  const decoder = (await import(
    pathToFileURL(
      join(await bundledPluginRoot(), "mcp", "session-decompression.mjs"),
    ).href
  )) as { createZstdDecompress: () => Transform & { decodeError?: Error } };
  return decoder.createZstdDecompress();
}
