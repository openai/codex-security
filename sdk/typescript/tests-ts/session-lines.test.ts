import { afterEach, expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { zstdCompressSync } from "node:zlib";
import { type HeaderDamage, sessionLines } from "../src/session-lines.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "session-lines-");

const line = '{"type":"session_meta","payload":{"id":"compressed"}}';

test("the session reader returns lines from every concatenated frame", async () => {
  const path = join(await temporaryDirectory(), "rollout.jsonl.zst");
  const frame = zstdCompressSync(Buffer.from(`${line}\n`));
  await writeFile(path, Buffer.concat([frame, frame]));
  expect(await Array.fromAsync(sessionLines(path))).toEqual([line, line]);
});

test("a damaged rollout retains only newline-terminated events before the error", async () => {
  const path = join(await temporaryDirectory(), "damaged.jsonl.zst");
  // Queue several complete decompressor blocks before the bad frame.
  const events = Array.from({ length: 512 }, (_, i) =>
    JSON.stringify({ i, text: "a".repeat(2300) }),
  );
  const frame = zstdCompressSync(
    Buffer.from(`${events.join("\n")}\n{"incomplete":true}`),
  );
  await writeFile(path, Buffer.concat([frame, Buffer.from("bad frame")]));
  const damage: HeaderDamage = {};
  expect(await Array.fromAsync(sessionLines(path, damage))).toEqual(events);
  expect(damage.error).toBeInstanceOf(Error);
});

test.each(["rollout.jsonl", "rollout.jsonl.zst"])(
  "keeps Unicode line separators inside one event of %s",
  async (name) => {
    const path = join(await temporaryDirectory(), name);
    const events = [
      JSON.stringify({ message: "before\\\u2028after" }),
      JSON.stringify({ message: "before\u2029after" }),
      '{"message":"invalid\\\u2028escape"}',
    ];
    const log = Buffer.from(events.join("\r\n"));
    await writeFile(path, name.endsWith(".zst") ? zstdCompressSync(log) : log);
    const lines = await Array.fromAsync(sessionLines(path));
    expect(lines).toEqual(events);
  },
);

test("portable decoder streams native level-3 rollouts larger than 32 MiB", async () => {
  const path = join(await temporaryDirectory(), "large.jsonl.zst");
  const repetitions = Math.ceil((33 * 1024 * 1024) / (line.length + 1));
  await writeFile(
    path,
    zstdCompressSync(Buffer.from(`${line}\n`.repeat(repetitions))),
  );
  let count = 0;
  for await (const value of sessionLines(path)) {
    if (value !== line) throw new Error(`Invalid rollout line ${count}`);
    count++;
  }
  expect(count).toBe(repetitions);
});
