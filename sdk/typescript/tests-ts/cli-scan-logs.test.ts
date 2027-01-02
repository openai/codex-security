import { rm } from "node:fs/promises";
import { join } from "node:path";
import { Writable } from "node:stream";
import { pathToFileURL } from "node:url";
import { afterEach, beforeEach, expect, test } from "bun:test";
import { parse as parseYaml } from "yaml";
import { main } from "../src/cli.js";
import { scanLogsJson } from "../src/cli-scan-logs-json.js";
import { capture, dependencies, installStaleSkill } from "./cli-fixtures.js";
import { expectCliExit } from "./support/cli-expect.js";
import { throwing } from "./support/errors.js";
import { writeRollout, writeSessionEvents } from "./support/usage-rollout.js";
import { runCommand } from "./support/shell.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { buildNodeModule } from "./support/test-subprocess.js";

const fixtures = createApiTestFixtures("saved-logs-");
let state: string;
let previousDataHome: string | undefined;
beforeEach(async () => {
  previousDataHome = process.env["XDG_DATA_HOME"];
  state = await fixtures.temporaryDirectory();
  process.env["XDG_DATA_HOME"] = state;
});
afterEach(async () => {
  if (previousDataHome === undefined) delete process.env["XDG_DATA_HOME"];
  else process.env["XDG_DATA_HOME"] = previousDataHome;
  await fixtures.cleanup();
});

const threadId = "thread-1";
const scanId = "scan-1";
const events = [
  { type: "session_meta", payload: { id: threadId } },
  {
    type: "event_msg",
    payload: {
      message: 'full values: " \\ \n \u0000 😀',
      nested: [null, false, 2],
    },
  },
];

async function fixture(
  archived = false,
  continuation = true,
  saved: readonly unknown[] = events,
) {
  const home = join(state, "desktop-home");
  // The owner comes from the session header, even when the filename omits the ID.
  const path = await writeRollout(home, "desktop", saved, archived);
  const scan = {
    scanId,
    ...(continuation && { continuationThreadId: threadId }),
    threadIds: [threadId],
  };
  const logs = {
    scanId,
    threadId,
    sessions: [{ threadId, parentThreadId: null, path }],
    events: saved.map((event) => ({ threadId, event })),
  };
  const deps = dependencies({
    environment: { CODEX_SECURITY_STATE_DIR: state, CODEX_HOME: home },
    onWorkbench: () => ({ scan }),
  });
  deps.createSecurity = throwing("Reading logs must not start Codex");
  const run = async (...flags: string[]) => {
    const { stdout, stderr } = await expectCliExit(
      0,
      ["scans", "logs", scanId, ...flags],
      deps,
    );
    expect(stderr).toBe("");
    return stdout;
  };
  return { logs, home, deps, run };
}

test("reads the archived Desktop owner without a continuation and excludes unrelated child logs", async () => {
  const f = await fixture(true, false);
  await writeSessionEvents(f.home, "unrelated", [], {
    archived: true,
    parent: threadId,
  });
  expect(JSON.parse(await f.run("--json"))).toEqual(f.logs);
  await rm(join(f.home, "archived_sessions"), { recursive: true });
  const { stderr } = await expectCliExit(2, ["scans", "logs", scanId], f.deps);
  expect(stderr).toContain("No saved session logs");
});

test("includes the stale installed-skills CTA in the streamed document", async () => {
  const f = await fixture();
  await installStaleSkill(state, "codex-security-scans");
  const { cta, ...document } = JSON.parse(await f.run("--format=json"));
  expect(cta.description).toBe("Skills are out of date:");
  expect(document).toEqual(f.logs);
});

test("supports filters, envelopes and JSONL alongside streaming", async () => {
  const f = await fixture();
  expect(
    JSON.parse(await f.run("--json", "--filter-output=events[0,1]")),
  ).toEqual({ events: [f.logs.events[0]] });
  expect(JSON.parse(await f.run("--json", "--full-output"))).toMatchObject({
    ok: true,
    data: f.logs,
    meta: { command: "scans logs" },
  });
  expect(await f.run("--format=jsonl")).toBe(JSON.stringify(f.logs) + "\n");
});

test.each(["json", "jsonl", "yaml", "toon", "md"])(
  "escapes terminal controls in saved %s logs",
  async (format) => {
    // Command output from the scanned repository is saved in the session log.
    const output = "\u001b]0;test\u0007 and \u007f\u009d0;test\u009c";
    const f = await fixture(false, true, [
      events[0]!,
      { type: "event_msg", payload: { aggregated_output: output } },
    ]);
    const text = await f.run("--format", format);
    expect(text).not.toMatch(/[\u001b\u0007\u007f-\u009f]/u);
    if (format === "yaml") expect(parseYaml(text)).toEqual(f.logs);
    else if (format === "json" || format === "jsonl")
      expect(JSON.parse(text)).toEqual(f.logs);
    else expect(text).toContain("\\u009d");
  },
);

test("counts and pages the log payload before enveloping it", async () => {
  const { run } = await fixture();
  const json = async (...flags: string[]) =>
    JSON.parse(await run("--json", ...flags));
  const total = await json("--token-count");
  expect(total).toBeGreaterThan(5);
  expect(await json("--token-count", "--full-output")).toBe(total);
  const page = await json("--token-limit", "4");
  const full = await json(
    "--full-output",
    "--token-offset",
    "1",
    "--token-limit=4",
  );

  expect(page).toBe(
    `{\n  "scanId\n[truncated: showing tokens 0–4 of ${total}]`,
  );
  expect(full).toMatchObject({
    ok: true,
    meta: { command: "scans logs", nextOffset: 5 },
  });
  expect(full.data).toBe(
    `\n  "scanId":\n[truncated: showing tokens 1–5 of ${total}]`,
  );
  expect(await json(`--token-offset=${total + 1}`)).toBe(
    `\n[truncated: showing tokens ${total}–${total} of ${total}]`,
  );
});

test("escapes streamed metadata even with empty session and event lists", () => {
  const logs = { scanId, threadId: "worker\u009b", sessions: [], events: [] };
  const cta = { description: "update\u009b" };
  const chunks = [...scanLogsJson(logs, cta)];
  expect(Buffer.concat(chunks).toString()).toBe(
    JSON.stringify({ ...logs, cta }, null, 2).replaceAll("\u009b", "\\u009b") +
      "\n",
  );
});

test("waits for output backpressure and leaves the stream open", async () => {
  const { logs, deps } = await fixture();
  const chunks: Buffer[] = [];
  const output = new Writable({
    highWaterMark: 1,
    write(chunk, _encoding, callback) {
      setImmediate(() => {
        chunks.push(Buffer.from(chunk));
        callback();
      });
    },
  });
  expect(
    await main(
      ["scans", "logs", scanId, "--json"],
      output,
      capture().stream,
      deps,
    ),
  ).toBe(0);
  expect(Buffer.concat(chunks).toString()).toBe(
    JSON.stringify(logs, null, 2) + "\n",
  );
  expect(output.writableEnded).toBe(false);
  expect(output.listenerCount("error")).toBe(0);
});

test("reports a failed output write", async () => {
  const { deps } = await fixture();
  const stderr = capture();
  const output = new Writable({
    write(_chunk, _encoding, callback) {
      callback(Error("synthetic write failure"));
    },
  });
  expect(
    await main(
      ["scans", "logs", scanId, "--json"],
      output,
      stderr.stream,
      deps,
    ),
  ).toBe(2);
  expect(stderr.text()).toContain("synthetic write failure");
});

test("writes a complete document larger than Node's maximum string", async () => {
  const module = await buildNodeModule("tests-ts/support/cli-logs-large.mts");
  const result = await runCommand(
    "node",
    [
      "--input-type=module",
      "--eval",
      `await import(${JSON.stringify(pathToFileURL(module).href)})`,
      "synthetic-launcher",
      state,
    ],
    { timeout: 120_000 },
  );
  expect(result.status, result.stderr).toBe(0);
  expect(result.stderr).toBe("");
});
