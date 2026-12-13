import { afterEach, expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import zlib from "node:zlib";
import { sessionLines } from "../src/session-lines.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures("session-lines-");
afterEach(cleanup);

// Native level-3 frame, also usable on Node versions without a compressor.
const frame = Buffer.from(
  "KLUv/SA2sQEAeyJ0eXBlIjoic2Vzc2lvbl9tZXRhIiwicGF5bG9hZCI6eyJpZCI6ImNvbXByZXNzZWQifX0K",
  "base64",
);
const line = '{"type":"session_meta","payload":{"id":"compressed"}}';

test("the session reader returns lines from every concatenated frame", async () => {
  const path = join(await temporaryDirectory(), "rollout.jsonl.zst");
  await writeFile(path, Buffer.concat([frame, frame]));
  expect(await Array.fromAsync(sessionLines(path))).toEqual([line, line]);
});

test.skipIf(typeof zlib.zstdCompressSync !== "function")(
  "portable decoder streams native level-3 rollouts larger than 32 MiB",
  async () => {
    const path = join(await temporaryDirectory(), "large.jsonl.zst");
    const repetitions = Math.ceil((33 * 1024 * 1024) / (line.length + 1));
    await writeFile(
      path,
      zlib.zstdCompressSync(Buffer.from(`${line}\n`.repeat(repetitions))),
    );
    let count = 0;
    for await (const value of sessionLines(path)) {
      if (value !== line) throw new Error(`Invalid rollout line ${count}`);
      count++;
    }
    expect(count).toBe(repetitions);
  },
);
