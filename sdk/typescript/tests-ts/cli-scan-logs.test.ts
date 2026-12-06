import { runWorkbench } from "../src/runtime.js";
import { tmpdir } from "node:os";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { useTestPython } from "./support/python.js";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { Writable } from "node:stream";
import { pathToFileURL } from "node:url";
import { afterEach, beforeEach, expect, test } from "bun:test";
import { main } from "../src/cli.js";
import { scanLogsJson } from "../src/cli-scan-logs-json.js";
import { capture, dependencies, installStaleSkill } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { throwing } from "./support/errors.js";
import { writeJsonLines } from "./support/json.js";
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

async function fixture(archived = false, continuation = true) {
  const home = join(state, "desktop-home");
  const sessions = join(home, archived ? "archived_sessions" : "sessions");
  const path = join(sessions, "rollout.jsonl");
  await mkdir(sessions, { recursive: true });
  await writeJsonLines(path, events);
  const scan = {
    scanId,
    ...(continuation && { continuationThreadId: threadId }),
    threadIds: [threadId],
  };
  const logs = {
    scanId,
    threadId,
    sessions: [{ threadId, parentThreadId: null, path }],
    events: events.map((event) => ({ threadId, event })),
  };
  const deps = dependencies({
    environment: { CODEX_SECURITY_STATE_DIR: state, CODEX_HOME: home },
    onWorkbench: () => ({ scan }),
  });
  deps.createSecurity = throwing("Reading logs must not start Codex");
  const run = async (...flags: string[]) => {
    const cli = createCliTest(main);
    expect(
      await cli.runCli(["scans", "logs", scanId, ...flags], deps),
      cli.stderr.text(),
    ).toBe(0);
    expect(cli.stderr.text()).toBe("");
    return cli.stdout.text();
  };
  return { logs, sessions, deps, run, state };
}

test("reads the archived Desktop owner without a continuation and excludes unrelated child logs", async () => {
  const f = await fixture(true, false);
  await writeJsonLines(join(f.sessions, "unrelated.jsonl"), [
    {
      type: "session_meta",
      payload: {
        id: "unrelated",
        source: { subagent: { thread_spawn: { parent_thread_id: threadId } } },
      },
    },
  ]);
  expect(JSON.parse(await f.run("--json"))).toEqual(f.logs);
  await rm(f.sessions, { recursive: true });
  const cli = createCliTest(main);
  expect(await cli.runCli(["scans", "logs", scanId], f.deps)).toBe(2);
  expect(cli.stderr.text()).toContain("No saved session logs");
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

test("formats empty session and event lists", async () => {
  const logs = { scanId, threadId, sessions: [], events: [] };
  const chunks = await Array.fromAsync(scanLogsJson(logs));
  expect(Buffer.concat(chunks).toString()).toBe(
    JSON.stringify(logs, null, 2) + "\n",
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
  const bundle = await mkdtemp(join(import.meta.dir, "..", ".logs-boundary-"));
  try {
    const module = await buildNodeModule(
      join(import.meta.dir, "support", "cli-logs-large.mts"),
      bundle,
    );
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
  } finally {
    await rm(bundle, { recursive: true, force: true });
  }
});

const pythonExecutable = useTestPython();

test("saved logs include the privately recorded worker home after recovery", async () => {
  const f = await fixture();
  try {
    const workerHome = join(f.state, "original-worker-home");
    await mkdir(join(workerHome, "sessions"), { recursive: true });
    const start = "2026-01-01T00:00:00Z";
    await writeJsonLines(join(workerHome, "sessions", "worker.jsonl"), [
      {
        type: "session_meta",
        payload: {
          id: "original-worker",
          source: {
            subagent: { thread_spawn: { parent_thread_id: "thread-1" } },
          },
        },
      },
      {
        type: "event_msg",
        timestamp: start,
        payload: { type: "task_started", turn_id: "worker-turn" },
      },
      {
        type: "event_msg",
        timestamp: start,
        payload: {
          type: "agent_message",
          message: "Synthetic original worker activity",
        },
      },
    ]);
    const scan = {
      scanId: "scan-1",
      continuationThreadId: "thread-1",
      mode: "deep",
      executionAttribution: {
        formatVersion: 1,
        executionThreadIds: ["thread-1", "original-worker"],
        owner: {
          threadId: "thread-1",
          turnId: "parent-turn",
          startedAt: start,
        },
        startedAt: start,
        completedAt: null,
      },
    };
    let privateSettingsRequested = false;
    f.deps.runWorkbench = async (
      _args,
      _input,
      _signal,
      _python,
      _protectedRoot,
      _gitProtectedRoots,
      _pluginPath,
      privateSettings,
    ) => {
      privateSettingsRequested = privateSettings === true;
      return {
        scan: {
          ...scan,
          executionAttribution: {
            ...scan.executionAttribution,
            ...(privateSettings ? { codexHome: workerHome } : {}),
          },
        },
      };
    };
    const { stdout, stderr, runCli } = createCliTest(main);
    expect(await runCli(["scans", "logs", "scan-1", "--json"], f.deps)).toBe(0);
    expect(privateSettingsRequested).toBe(true);
    const logs = JSON.parse(stdout.text());
    expect(
      logs.sessions.map((session: { threadId: string }) => session.threadId),
    ).toEqual(["thread-1", "original-worker"]);
    expect(
      logs.events.some(
        (entry: { threadId: string }) => entry.threadId === "original-worker",
      ),
    ).toBe(true);
    expect(logs).not.toHaveProperty("codexHome");
    expect(stderr.text()).toBe("");
  } finally {
    await rm(f.state, { recursive: true, force: true });
  }
});

test("saved logs remain readable for a future workflow without admitting execution", async () => {
  const f = await fixture();
  const target = await mkdtemp(join(tmpdir(), "saved-future-target-"));
  const python = pythonExecutable()!;
  const environment = {
    ...process.env,
    CODEX_SECURITY_STATE_DIR: f.state,
    CODEX_HOME: join(f.state, "desktop-home"),
  };
  const options = { pluginRoot: PLUGIN_ROOT, python, environment };
  try {
    const begun = await runWorkbench(options, [
      "begin-deep-scan",
      "--thread-id",
      "thread-1",
      "--target-path",
      target,
      "--scan-root",
      join(f.state, "scans"),
    ]);
    const deepScan = begun["deepScan"] as { scanId: string; createdAt: string };
    const scanId = deepScan.scanId;
    await runWorkbench(options, [
      "set-scan-thread",
      "--scan-id",
      scanId,
      "--thread-id",
      "thread-1",
    ]);
    f.deps.environment = environment;
    await promisify(execFile)(
      python,
      [
        "-I",
        "-B",
        "-c",
        "import sqlite3, sys; connection = sqlite3.connect(sys.argv[1]); connection.execute(\"UPDATE deep_scan_runs SET workflow_version = 'future/v99', usage_owner_json = ?, execution_settings_json = ? WHERE scan_id = ?\", (sys.argv[3], sys.argv[4], sys.argv[2])); connection.commit(); connection.close()",
        join(f.state, "workbench.sqlite3"),
        scanId,
        JSON.stringify({
          threadId: "thread-1",
          turnId: "original",
          startedAt: deepScan.createdAt,
          dedicated: false,
        }),
        JSON.stringify({
          version: 1,
          settings: { codexHome: environment.CODEX_HOME, codexPath: python },
        }),
      ],
      { env: environment },
    );
    let privateSettingsRequested = false;
    f.deps.runWorkbench = async (
      args,
      input,
      signal,
      _python,
      _protectedRoot,
      _gitProtectedRoots,
      _pluginPath,
      privateSettings,
    ) => {
      privateSettingsRequested ||= privateSettings === true;
      return runWorkbench(
        { ...options, signal, withExecutionSettings: privateSettings },
        args,
        input,
      );
    };
    const { stdout, stderr, runCli } = createCliTest(main);
    const code = await runCli(["scans", "logs", scanId, "--json"], f.deps);
    expect(stderr.text()).toBe("");
    expect(code).toBe(0);
    expect(privateSettingsRequested).toBe(true);
    const logs = JSON.parse(stdout.text());
    expect(logs.scanId).toBe(scanId);
    expect(
      logs.sessions.map((session: { threadId: string }) => session.threadId),
    ).toEqual(["thread-1"]);
    expect(logs).not.toHaveProperty("codexHome");
    expect(stderr.text()).toBe("");
    await expect(
      runWorkbench(options, [
        "claim-deep-scan-coordinator",
        "--scan-id",
        scanId,
        "--thread-id",
        "thread-1",
      ]),
    ).rejects.toThrow("unsupported workflow");
  } finally {
    await rm(target, { recursive: true, force: true });
    await rm(f.state, { recursive: true, force: true });
  }
});
