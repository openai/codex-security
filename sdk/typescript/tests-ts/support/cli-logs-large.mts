import assert from "node:assert/strict";
import { constants } from "node:buffer";
import { createHash } from "node:crypto";
import { mkdir, realpath, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Writable } from "node:stream";
import { main } from "../../src/cli.js";
import { dependencies } from "../cli-fixtures.js";

const state = await realpath(process.argv[2]!);
const sessions = join(state, "codex-home", "sessions");
await mkdir(sessions, { recursive: true });
const path = join(sessions, "rollout.jsonl");
const metadata = { type: "session_meta", payload: { id: "thread-1" } };
let payload: unknown = Array(4096).fill(0);
// Pretty indentation expands a small input into a large document economically.
for (let i = 0; i < 128; i++) payload = { nested: payload };
const event = (sequence: number | string) => ({
  type: "event_msg",
  sequence,
  payload,
});
const header = {
  scanId: "scan-1",
  threadId: "thread-1",
  sessions: [{ threadId: "thread-1", parentThreadId: null, path }],
  events: [{ threadId: "thread-1", event: metadata }],
};
const first = JSON.stringify(header, null, 2);
const prefix = first.slice(0, first.lastIndexOf("\n  ]"));
const suffix = "\n  ]\n}\n";
// Hash one independently formatted record per sequence without repeatedly
// constructing its megabyte of indentation in the expected document.
const record = JSON.stringify(
  {
    events: [{ threadId: "thread-1", event: event("sequence-placeholder") }],
  },
  null,
  2,
).slice('{\n  "events": [\n'.length, -"\n  ]\n}".length);
const [before, after] = record.split('"sequence-placeholder"');
const tail = Buffer.from(after!);
const count = Math.ceil(constants.MAX_STRING_LENGTH / tail.length) + 1;
const expected = createHash("sha256").update(prefix);
const lines = [JSON.stringify(metadata)];
for (let i = 0; i < count; i++) {
  lines.push(JSON.stringify(event(i)));
  expected.update(`,\n${before}${i}`).update(tail);
}
expected.update(suffix);
await writeFile(path, lines.join("\n") + "\n");

let bytes = 0;
const actual = createHash("sha256");
const output = new Writable({
  write(chunk, _encoding, callback) {
    bytes += chunk.length;
    actual.update(chunk);
    callback();
  },
});
const deps = dependencies({
  environment: {
    CODEX_SECURITY_STATE_DIR: state,
    CODEX_HOME: join(state, "codex-home"),
  },
  onWorkbench: () => ({
    scan: { scanId: "scan-1", continuationThreadId: "thread-1" },
  }),
});
deps.createSecurity = () => {
  throw new Error("Reading logs must not start Codex");
};
const exitCode = await main(
  ["scans", "logs", "scan-1", "--json"],
  output,
  process.stderr,
  deps,
);
assert.equal(exitCode, 0);
assert.ok(bytes > constants.MAX_STRING_LENGTH);
assert.equal(actual.digest("hex"), expected.digest("hex"));
