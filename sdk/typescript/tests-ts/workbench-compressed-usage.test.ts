import { Database } from "bun:sqlite";
import { afterEach, expect, spyOn, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import {
  appendFile,
  mkdir,
  readFile,
  readdir,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { runPowerShell } from "./support/windows-acl.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import * as runtime from "../src/runtime.js";
import { exportScanSessions } from "../src/index.js";
import { readSavedScanLogs, scanLogSource } from "../src/scan-logs.js";
import {
  appendRecords,
  childUuid7Thread,
  higherUuid7Turn,
  legacyMessage,
  legacyUsageRecord,
  lowerUuid7Turn,
  writeSessionEvents,
} from "./support/usage-rollout.js";
import {
  completeFixtureScans,
  copyRegisteredDraft,
} from "./support/workbench-fixtures.js";
import {
  workbenchCommand,
  scanRegistrationArguments,
} from "./support/workbench-command.js";

const temporaryDirectory = useTestDirectory(
  afterEach,
  "workbench-compressed-usage-",
);

// Native level-3 frames keep these integration cases available on Node 22.13,
// which has no compressor. The first two frames report cumulative 12 then 34.
const firstFrame = Buffer.from(
  "KLUv/WBoAP0FAOLLIx1wp9UB1jFCE/GD0iiS1GouFgZXn8F8ajAPQAM9JkSMMZ5i0uGYS1VHXM7C/DLEICXjA0stF1Mg68Ln2A+lMBnU5qaAYy5eB3Mld4LcQ1ta94KfhIjR6wc38hcCU10cUCBjAApDKAyhcMwx8mtq9Y2ti42rHnktl5EN5gTZUGk4qOditW/JJVO9GvnvsE4CEQB4BKBhOOxn96XiBlC+dhIAT6kAapxW/0yReiGCZpZh8h7GAax3Vt2PgTMD",
  "base64",
);
const laterFrame = Buffer.from(
  "KLUv/SD/zQQA8kgdHmA1bgPwywwJHq2g6RyLxSJlTFGwGID4zQMiAIZcDoL33jsQKmXXckttjo52rL2aAaUSBUASOcJBemvHdv1JVyWbU0s282HX0XsdI2o1gPtJT5IXJ9nRlcaoXhXQpytz+ugGIyEWCiQKJAgGGk9nTHZTZvWfDAB4BKBhOOxn96XiBlC+dhIAT6ngxOrnaEDdoKCIYODy",
  "base64",
);
const workerFrames = {
  first:
    "KLUv/WBuADUGADJMJR5gZ9sGBqGhvdpM+qNbLXaX7jcEObew2na8jABwIXjFe+8hB5PCFltObT9Iu9VeDZFSogMq1Q8e6NyOYUuVZJcO2dtbYOvnzdyqxNSwrfCSmimBHk3x3pUW6NFVNbf8cwFEZIAQAwhoENAAOPA4OrNksy6rf97U0BZhNLdVOHqy3qAnuYdEMj/P1iWxXczKR1cm0W8CEQB4BKBhOOxn96XiBlC+dhIAT6kAapxW/0zxeiGCZlZi8irGIav12lWPyMtFAQ==",
  child:
    "KLUv/WBvAQUIAOKOKx5gR9wGQQuHRBuJ4LvoY7FlzhiCXM3Jv4oDEQAeCRiEw+HZuTRmlyGQzgcpRJkuY7ofo99mM9copI5MFq6fgHTu15QhyE8t2NtbUPbz1rdLaSprnFD3sh02K4WxEWYM0kA4nGh2rKBa02HTBhurA9Ml3ZoIFjzO5d7yzwmKhNBAgYgCEQAGMp7eGGxOhvXPj4Uli3CpuG2efrAb0g/c5QDbz7GTUbqMOfnp2Q76hh8AgynE7UMYhsN+dl8qbgDlC2TXTvlxUK/QRn6w1D9rA3ToQGxmSfcFyGPG0lwPmoWkyaCCIdPckA6E8YXpwHJDAzrdzNz0Wk6E9cjVnQE=",
  boundary:
    "KLUv/WB0AFUGAJJMJh9gSdsGCHYYtH22+2PTLPZb5n+KgmUM2I0hUBHkEjgBhffew2MwIbuWWyq7wdOOtRdDpHTogUp1g3jQWztllyLZXDpkc7PBrpv3OlZp1cCNtCT1KoIaicJ7V5qgR1fFHLebEyAGACDEgYPFwULAQOPoSpLdNFl9c6YGxohiYXms44KjH+sJ9CP5sKRy82xN0vJqTdvRVVn6iREAegTgYTgMqE5JxQ2gfO0kgJ6yAnw47fsZSPaCBc1WxaRgjK+sVmFXPSgvFwU=",
};

async function setup(owner: string, kind?: "discovery" | "dedup") {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const scanDir = join(root, "scan");
  const state = join(root, "state");
  const native = join(root, "native.sqlite");
  const env = {
    ...process.env,
    CODEX_STATE_DB: native,
    CODEX_HOME: join(root, "home"),
    CODEX_SECURITY_STATE_DIR: state,
    CODEX_MCP_NODE_PATH: Bun.which("node")!,
  };
  await mkdir(repository);
  await mkdir(scanDir, { mode: 0o700 });
  const command = workbenchCommand(env);
  const registered = await command(
    scanRegistrationArguments(repository, scanDir, kind ? "deep" : "standard"),
  );
  const scanId = registered["scanId"] as string;
  const args = ["--scan-id", scanId, "--thread-id", owner];
  const artifacts = join(scanDir, "artifacts");
  const workerDir = join(artifacts, "worker");
  if (kind) {
    await command(["begin-deep-scan", ...args]);
    await mkdir(workerDir, { recursive: true });
    const prompt = join(workerDir, "prompt.md");
    await writeFile(prompt, "Review the fixture");
    await command([
      "upsert-deep-scan-worker",
      "--scan-id",
      scanId,
      "--worker-id",
      randomUUID(),
      "--kind",
      "discovery",
      "--status",
      "running",
      "--sdk-thread-id",
      "current-worker",
      "--prompt-path",
      prompt,
      "--artifact-dir",
      workerDir,
    ]);
  }
  const open = () => new Database(join(state, "workbench.sqlite3"));
  using db = open();
  db.query(
    "UPDATE scans SET started_at='2026-01-01T00:00:00.500123Z' WHERE id=?",
  ).run(scanId);
  if (kind)
    db.query(
      "UPDATE deep_scan_workers SET kind=?,attempt=2,started_at='2026-01-01T00:00:01Z' WHERE scan_id=?",
    ).run(kind, scanId);
  const readArgs = ["read-scan-usage", ...args];
  const read = () => command(readArgs);
  return {
    root,
    native,
    command,
    scanId,
    open,
    read,
    readArgs,
    env,
    cwd: kind === "dedup" ? artifacts : workerDir,
  };
}
const counts = (
  inputTokens: number,
  outputTokens: number,
  threadCount = 1,
) => ({
  inputTokens,
  outputTokens,
  totalTokens: inputTokens + outputTokens,
  threadCount,
});
const complete = {
  coverage: "complete",
  source: "codex_rollout",
  cachedInputTokens: 0,
  cacheWriteInputTokens: 0,
  reasoningOutputTokens: 0,
};
const cost = {
  inputTokens: 10,
  outputTokens: 2,
  cachedInputTokens: 0,
  cacheWriteInputTokens: 0,
  model: "test",
  estimatedUsd: 0.25,
};

type Thread = [id: string, path: string, cwd?: string, createdAt?: number];

function indexRollouts(
  database: string,
  threads: Thread[],
  edges: [string, string][] = [],
) {
  using db = new Database(database, { create: true });
  db.run(
    "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, created_at INTEGER)",
  );
  db.run(
    "CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT)",
  );
  const insert = db.query("INSERT INTO threads VALUES (?,?,?,?)");
  for (const [id, path, cwd, created] of threads)
    insert.run(id, path, cwd ?? null, created ?? null);
  const link = db.query("INSERT INTO thread_spawn_edges VALUES (?,?)");
  for (const [parent, child] of edges) link.run(parent, child);
}

async function interruptedScan(verifier = "verifier", turnId = "turn") {
  const { command, env, native, scanId, open } = await setup("owner");
  const args = ["--scan-id", scanId];
  await command(["set-scan-thread", ...args, "--thread-id", "owner"]);
  const home = env.CODEX_HOME;
  const timestamp = "2026-01-01T00:00:02Z";
  const task = {
    type: "event_msg",
    timestamp,
    payload: {
      type: "task_started",
      turn_id: turnId,
      started_at: Date.parse(timestamp) / 1000,
    },
  };
  const edges: [string, string][] = [
    ["owner", "worker"],
    ["worker", verifier],
  ];
  const threads: Thread[] = [
    ["owner", await writeSessionEvents(home, "owner")],
  ];
  for (const [parent, id] of edges) {
    const path = await writeSessionEvents(home, id, [task], {
      parent,
      timestamp: "2026-01-01T00:00:01Z",
    });
    threads.push([id, path]);
  }
  indexRollouts(native, threads, edges);
  const { scan } = await command(["fail-scan", ...args, "--message=stopped"]);
  for (const [, path] of threads.slice(0, 2)) await unlink(path);
  return {
    scan: scanLogSource.parse(scan),
    env,
    scanId,
    home,
    open,
    path: threads[2]![1],
    task,
  };
}

test("an interrupted scan recovers a verifier after both parent logs expire", async () => {
  const { scan, home } = await interruptedScan();
  const logs = await readSavedScanLogs(scan, home, {
    includeSavedSessions: true,
    allowMissingRoot: true,
  });
  expect(logs.sessions.map(({ threadId }) => threadId)).toEqual(["verifier"]);
});

test("an interrupted scan exports only selected records and reports missing logs", async () => {
  const { env, scanId, home, path, task } = await interruptedScan();
  const raw =
    '{ "type": "event_msg", "payload": { "value": 9007199254740993 } }\n';
  const expected = (await readFile(path, "utf8")) + raw;
  await appendFile(path, raw);
  await appendRecords(path, [{ ...task, timestamp: "2100-01-01T00:00:00Z" }]);
  await writeSessionEvents(home, "unrelated");
  const select = (...threadIds: string[]) =>
    exportScanSessions(scanId, { threadIds, environment: env });
  await expect(select("verifier", "unrelated")).rejects.toThrow("not indexed");
  expect(await select()).toEqual([]);
  expect(await select("worker")).toEqual([{ threadId: "worker", path: null }]);
  const entries = await readdir(env.CODEX_SECURITY_STATE_DIR);
  expect(entries.some((name) => name.startsWith("session-logs-"))).toBe(false);

  const result = await select("worker", "verifier", "verifier");
  expect(result).toEqual([
    { threadId: "worker", path: null },
    { threadId: "verifier", path: expect.any(String) },
  ]);
  const output = result[1]!.path!;
  expect(await readFile(output, "utf8")).toBe(expected);
  expect(await readdir(dirname(output))).toHaveLength(1);
  if (process.platform === "win32") {
    // Check both the protected directory and the actual inherited file ACL.
    const privateAccess = await runPowerShell(
      `
      $ErrorActionPreference = 'Stop'
      $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
      $dir = [IO.Directory]::GetAccessControl($env:LOG_DIR)
      $file = [IO.File]::GetAccessControl($env:LOG_FILE)
      if (!$dir.AreAccessRulesProtected) { throw 'Inherited directory ACL' }
      foreach ($acl in $dir, $file) {
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        $rules.Count -eq 1 -and $rules[0].IdentityReference -eq $sid
      }
    `,
      { LOG_DIR: dirname(output), LOG_FILE: output },
    );
    expect(privateAccess.split(/\s+/u)).toEqual(["True", "True"]);
  } else {
    expect((await stat(dirname(output))).mode & 0o777).toBe(0o700);
    expect((await stat(output)).mode & 0o777).toBe(0o600);
  }
});

test("a selected worker skips copied turns even without parent metadata in the replay", async () => {
  const { env, home, scanId, task } = await interruptedScan(
    childUuid7Thread,
    higherUuid7Turn,
  );
  const copied = [
    { ...legacyMessage("copied preamble"), timestamp: task.timestamp },
    { ...task, payload: { ...task.payload, turn_id: lowerUuid7Turn } },
    legacyMessage("private parent"),
  ];
  const owned = [task, legacyMessage("worker")];
  for (const parentField of ["source", "forked_from_id"] as const) {
    const path = await writeSessionEvents(home, childUuid7Thread, [], {
      parent: "worker",
      parentField,
      timestamp: task.timestamp,
    });
    const header = await readFile(path, "utf8");
    await appendRecords(path, [...copied, ...owned]);
    const [result] = await exportScanSessions(scanId, {
      threadIds: [childUuid7Thread],
      environment: env,
    });
    expect(await readFile(result!.path!, "utf8")).toBe(
      header + owned.map((event) => JSON.stringify(event) + "\n").join(""),
    );
  }
});

test("a worker-only export cannot claim a first-seen parent turn by its replay time", async () => {
  const { env, home, scanId, task } = await interruptedScan();
  const parent = "worker";
  const turn_id = "parent-turn";
  const inherited = (timestamp: string) => [
    {
      type: "event_msg",
      timestamp,
      payload: { type: "task_started", turn_id },
    },
    {
      type: "event_msg",
      timestamp,
      payload: { type: "user_message", message: "parent prompt" },
    },
    { ...legacyMessage("parent reply"), timestamp },
    {
      type: "event_msg",
      timestamp,
      payload: { type: "task_complete", turn_id },
    },
  ];
  await writeSessionEvents(home, parent, inherited("2026-01-01T00:00:00Z"));
  const path = await writeSessionEvents(home, "verifier", [], {
    parent,
    timestamp: "2026-01-01T00:00:01Z",
  });
  const header = await readFile(path, "utf8");
  await appendRecords(path, inherited(task.timestamp));
  const select = () =>
    exportScanSessions(scanId, { threadIds: ["verifier"], environment: env });
  expect(await select()).toEqual([{ threadId: "verifier", path: null }]);

  const owned = [task, legacyMessage("worker reply")];
  await appendRecords(path, owned);
  const [result] = await select();
  expect(await readFile(result!.path!, "utf8")).toBe(
    header + owned.map((event) => JSON.stringify(event) + "\n").join(""),
  );
});

test("a selected receiver's file excludes the sender's prompts and replies", async () => {
  const { env, scanId, task, home } = await interruptedScan();
  const delivery = {
    type: "response_item",
    timestamp: task.timestamp,
    payload: {
      type: "function_call_output",
      id: "delivery",
      namespace: "codex_app",
      name: "send_message_to_thread",
      output: "Review the fixture.",
      internal_chat_message_metadata_passthrough: {
        turn_id: task.payload.turn_id,
      },
    },
    metadata: {
      sender_user_messages: {
        receiver_turn_id: task.payload.turn_id,
        receiver_message_id: "delivery",
        text: "user: private prompt\nassistant: private reply",
      },
    },
  };
  const ordinary = { ...delivery, metadata: { user_input_order: 2 } };
  await writeSessionEvents(home, "owner", [task, delivery, ordinary]);
  const [result] = await exportScanSessions(scanId, {
    environment: env,
    threadIds: ["owner"],
  });
  const contents = await readFile(result!.path!, "utf8");
  expect(contents).not.toContain("private prompt");
  expect(contents).not.toContain("private reply");
  expect(contents).toContain(JSON.stringify(ordinary));
});

test("conflicting records within the same scan make just that export unavailable", async () => {
  const { env, scanId, task, home } = await interruptedScan();
  const metadata = { timestamp: task.timestamp };
  await writeSessionEvents(
    home,
    "owner",
    [task, legacyMessage("first")],
    metadata,
  );
  await writeSessionEvents(home, "owner", [task, legacyMessage("second")], {
    ...metadata,
    archived: true,
  });
  expect(
    await exportScanSessions(scanId, {
      environment: env,
      threadIds: ["owner", "verifier"],
    }),
  ).toEqual([
    { threadId: "owner", path: null },
    { threadId: "verifier", path: expect.any(String) },
  ]);
});

test("raw exports need a saved window and keep only turns that overlap it", async () => {
  const { scanId, env, open } = await interruptedScan();
  const time = (second: number) => `2026-01-01T00:00:0${second}Z`;
  const event = (type: string, second?: number) => ({
    type: "event_msg",
    ...(second !== undefined && { timestamp: time(second) }),
    payload: { type },
  });
  const scan = [
    event("task_started", 0),
    event("user_message", 1),
    event("task_complete", 3),
  ];
  const path = await writeSessionEvents(env.CODEX_HOME, "owner", scan);
  const expected = await readFile(path, "utf8");
  await appendRecords(path, [
    { type: "turn_context", timestamp: time(4), payload: { private: true } },
    event("task_started"),
    event("user_message", 4),
  ]);
  using db = open();
  const select = async (
    log: string | null,
    completion: string | null,
    updated = time(5),
  ) => {
    db.query(
      "UPDATE scans SET log_completed_at=?, completed_at=? WHERE id=?",
    ).run(log, completion, scanId);
    db.query("UPDATE scan_progress SET updated_at=? WHERE scan_id=?").run(
      updated,
      scanId,
    );
    const [result] = await exportScanSessions(scanId, {
      environment: env,
      threadIds: ["owner"],
    });
    return result!.path && readFile(result!.path, "utf8");
  };
  expect(await select(null, null, "")).toBeNull();
  expect(await select("invalid", time(2))).toBe(expected);
  expect(await select(null, "invalid")).toBeNull();
  expect(await select(null, null)).toBeNull();
  expect(await select(time(2), time(5))).toBe(expected);
});

test("canceling a session export removes its new private directory", async () => {
  const { scanId, env } = await interruptedScan();
  const controller = new AbortController();
  const create = runtime.createPrivateExportDirectory;
  let created: string | undefined;
  using _spy = spyOn(
    runtime,
    "createPrivateExportDirectory",
  ).mockImplementation(async (...args) => {
    created = await create(...args);
    controller.abort(new Error("canceled export"));
    return created;
  });
  await expect(
    exportScanSessions(scanId, {
      threadIds: ["verifier"],
      environment: env,
      signal: controller.signal,
    }),
  ).rejects.toThrow("canceled export");
  expect(created).toBeDefined();
  expect(existsSync(created!)).toBe(false);
});

async function nodeReader({
  root,
  env,
  readArgs,
}: Awaited<ReturnType<typeof setup>>) {
  const runtime = await buildNodeModule("src/runtime.ts");
  // Observe the selected executable in the process that actually reads the rollout.
  const mcp = join(root, "mcp");
  await mkdir(mcp);
  await writeFile(
    join(mcp, "helpers.mjs"),
    `
    import assert from "node:assert/strict";
    import {realpathSync} from "node:fs";
    import {toNamespacedPath} from "node:path";
    import {fileURLToPath} from "node:url";
    const canonical = path => toNamespacedPath(realpathSync.native(path));
    assert.equal(canonical(process.execPath),canonical(process.env.EXPECTED_RUNTIME));
    const helper=${JSON.stringify(pathToFileURL(join(PLUGIN_ROOT, "mcp", "helpers.mjs")).href)};
    process.argv[1]=fileURLToPath(helper);
    await import(helper);
  `,
  );
  const script = `
import { basename, dirname, sep } from "node:path";
import { runWorkbench } from ${JSON.stringify(pathToFileURL(runtime).href)};
const [pluginRoot, mode, ...args] = process.argv.slice(1);
const node = process.execPath;
const selected = mode === "configured" ? dirname(node) + sep + "." + sep + basename(node) : undefined;
const environment = { ...process.env, EXPECTED_RUNTIME: selected ?? node };
if (selected) environment.CODEX_MCP_NODE_PATH = selected;
const usage = await runWorkbench({ pluginRoot, environment: Object.freeze(environment) }, args);
console.log(JSON.stringify(usage));`;
  const node = env.CODEX_MCP_NODE_PATH;
  const childEnv: NodeJS.ProcessEnv = { ...env, PATH: "" };
  for (const key of Object.keys(childEnv)) {
    if (key.toUpperCase() === "CODEX_MCP_NODE_PATH") delete childEnv[key];
    if (key.toUpperCase() === "PATH") delete childEnv[key];
  }
  const invoke = ["--input-type=module", "--eval", script];
  return async (
    mode: "automatic" | "configured" | "bundled" | "untrusted",
    args = readArgs,
  ) => {
    const plugin = mode === "bundled" ? PLUGIN_ROOT : root;
    const { stdout } = await promisify(execFile)(
      node,
      [...invoke, plugin, mode, ...args],
      {
        env: {
          ...childEnv,
          PATH: mode === "untrusted" ? join(root, "repository") : "",
        },
      },
    );
    return JSON.parse(stdout);
  };
}

test.skipIf(process.platform !== "linux" || !existsSync("/usr/bin/flock"))(
  "SDK failure retains usage, observed scope and the first message without Python",
  async () => {
    const scan = await setup("compressed");
    const { scanId } = scan;
    const path = join(scan.root, "compressed.jsonl.zst");
    indexRollouts(scan.native, [["compressed", path]]);
    await writeFile(path, firstFrame);
    const repository = join(scan.root, "repository");
    using db = scan.open();
    db.query(
      `UPDATE scans SET continuation_thread_id='compressed',
      recipe_json=json_set(recipe_json, '$.target',json('{"kind":"paths","paths":["fixture.py"]}')) WHERE id=?`,
    ).run(scanId);
    await writeFile(
      join(scan.root, "scan/scoped-source-input.receipt.json"),
      JSON.stringify({ scanId, repository, count: 3 }),
    );
    const bundled = await nodeReader(scan);
    expect(
      await bundled("bundled", [
        "update-progress",
        "--scan-id",
        scanId,
        "--refresh-scope-file-count",
      ]),
    ).toEqual({ scopeFileCount: 3 });
    const failed = await bundled("bundled", [
      "fail-scan",
      "--scan-id",
      scanId,
      "--message=-stopped",
      "--cost-json",
      JSON.stringify(cost),
    ]);
    expect(failed.scan).toMatchObject({
      scanId,
      cost,
      failureMessage: "-stopped",
      usage: counts(10, 2),
      progress: { status: "failed", coverage: { filesTotal: 3 } },
    });
    const retry = await bundled("bundled", [
      "fail-scan",
      "--scan-id",
      scanId,
      "--message=retry",
    ]);
    expect(retry.scan).toMatchObject({
      failureMessage: "-stopped",
      logCompletedAt: failed.scan.logCompletedAt,
      cost,
    });
  },
);

test("reads complete compressed frames with the running Node when PATH is empty or points into the repository", async () => {
  const scan = await setup("compressed");
  const path = join(scan.root, "compressed.jsonl.zst");
  indexRollouts(scan.native, [["compressed", path]]);
  const executable = process.platform === "win32" ? "node.exe" : "node";
  await writeFile(join(scan.root, "repository", executable), "not a runtime", {
    mode: 0o700,
  });
  const readInNode = await nodeReader(scan);
  for (const [mode, bytes, expected] of [
    ["untrusted", firstFrame, counts(10, 2)],
    ["automatic", firstFrame.subarray(0, -3), null],
    ["automatic", firstFrame, counts(10, 2)],
    [
      "configured",
      Buffer.concat([firstFrame, laterFrame.subarray(0, -3)]),
      null,
    ],
    ["configured", Buffer.concat([firstFrame, laterFrame]), counts(30, 4)],
  ] as const) {
    await writeFile(path, bytes);
    const usage = await readInNode(mode);
    if (expected) expect(usage).toMatchObject({ ...complete, ...expected });
    else {
      expect(usage).toMatchObject({
        coverage: "unavailable",
        warnings: expect.arrayContaining(["rollout_unavailable"]),
      });
      expect(usage).not.toHaveProperty("totalTokens");
    }
  }
}, 30000);

test.skipIf(process.platform !== "linux")(
  "the bundled Node reader measures compressed usage without Python",
  async () => {
    const scan = await setup("compressed");
    const path = join(scan.root, "compressed.jsonl");
    indexRollouts(scan.native, [["compressed", path]]);
    const bundled = await nodeReader(scan);
    await writeFile(path + ".zst", Buffer.concat([firstFrame, laterFrame]));
    expect(await bundled("bundled")).toMatchObject({
      ...complete,
      ...counts(30, 4),
    });
    await writeFile(
      path + ".zst",
      Buffer.concat([firstFrame, laterFrame.subarray(0, -3)]),
    );
    expect(await bundled("bundled")).toMatchObject({
      coverage: "unavailable",
      warnings: expect.arrayContaining(["rollout_unavailable"]),
    });
  },
);

test.skipIf(process.platform !== "linux" || !existsSync("/usr/bin/flock"))(
  "a completion retry excludes later usage on the same thread while live reads include it",
  async () => {
    const scan = await setup("owner");
    const { scanId } = scan;
    await copyRegisteredDraft(join(scan.root, "scan"), scanId);
    await completeFixtureScans(scan.env, [{ scanId }]);
    using db = scan.open();
    const end = "2026-01-01T00:00:01Z";
    db.query(
      "UPDATE scans SET continuation_thread_id='owner', completed_at=?",
    ).run(end);
    const path = join(scan.root, "owner.jsonl");
    indexRollouts(scan.native, [["owner", path]]);
    await appendRecords(path, [
      { type: "session_meta", payload: { id: "owner" } },
      { ...token(10, 2), timestamp: end },
      token(30, 4),
    ]);
    const bundled = await nodeReader(scan);
    expect(await bundled("bundled")).toMatchObject(counts(30, 4));
    const retry = await bundled("bundled", [
      "complete-scan",
      "--scan-id",
      scanId,
      "--cost-json",
      JSON.stringify(cost),
    ]);
    expect(retry.scan.cost).toEqual(cost);
    expect(retry.scan.usage).toMatchObject({ ...complete, ...counts(10, 2) });
    expect(retry.scan.usage).not.toHaveProperty("warnings");
  },
);

test.skipIf(process.platform !== "linux" || !existsSync("/usr/bin/flock"))(
  "Node finalizes the bound turn once and keeps later turns out of saved usage",
  async () => {
    const scan = await setup("owner");
    using db = scan.open();
    const turnId = "finish";
    const completion = { threadId: "owner", turnId, finalized: false };
    const usage = {
      source: complete.source,
      coverage: "unavailable",
      threadCount: 0,
      completion,
    };
    const end = "2026-01-01T00:00:01Z";
    db.query(
      "UPDATE scans SET status='complete', completed_at=?,cost_json=?",
    ).run(end, JSON.stringify({ usage }));
    const path = join(scan.root, "owner.jsonl");
    indexRollouts(scan.native, [["owner", path]]);
    const task = (type: string, turn_id = "finish") => ({
      type: "event_msg",
      timestamp: "2026-01-01T00:00:02Z",
      payload: { type, turn_id },
    });
    await appendRecords(path, [
      { type: "session_meta", payload: { id: "owner" } },
      { ...task("task_started", "before"), timestamp: end },
      { ...token(4, 1), timestamp: end },
      { ...task("task_complete", "before"), timestamp: end },
      task("task_started"),
    ]);
    const bundled = await nodeReader(scan);
    const args = ["finalize-scan-usage", ...scan.readArgs.slice(1)];
    const finalize = (turn = turnId) =>
      bundled("bundled", [...args, "--turn-id", turn]);
    await expect(finalize("x")).rejects.toThrow("different completion turn");
    const pending = (await finalize()).scan.usage;
    expect(pending).toMatchObject({
      ...counts(4, 1),
      coverage: "partial",
      completion,
    });
    expect(pending.warnings).toContain("completion_turn_unavailable");
    await appendRecords(path, [
      token(10, 3),
      task("task_complete"),
      task("task_started", "later"),
      token(900, 500),
    ]);
    const context = await finalize();
    expect(context.scan.usage).toMatchObject({
      ...counts(10, 3),
      completion: { ...completion, finalized: true },
    });
    expect(context.workspace.results.usage).toEqual(context.scan.usage);
    expect((await finalize()).scan.usage).toEqual(context.scan.usage);
    // The workbench projection must see the committed receipt too.
    const savedContext = await scan.command([
      "get-scan",
      "--scan-id",
      scan.scanId,
    ]);
    expect(savedContext["scan"]).toMatchObject({ usage: context.scan.usage });
  },
);

const jan1 = 1767225600;
const earlier = jan1 - 86400;
const later = Math.floor(Date.now() / 1000) + 86400;
function token(input_tokens: number, output_tokens: number) {
  return {
    timestamp: "2026-01-01T00:00:02Z",
    ...legacyUsageRecord({
      input_tokens,
      output_tokens,
      total_tokens: input_tokens + output_tokens,
    }),
  };
}

test.each(["discovery", "dedup"] as const)(
  "includes replaced %s workers and children from compressed sessions inside the scan window",
  async (kind) => {
    const { root, cwd, native, read } = await setup("scan-parent", kind);
    const threads: Thread[] = [];
    for (const [id, frame] of [
      ["first-worker", workerFrames.first],
      ["worker-child", workerFrames.child],
      ["boundary-worker", workerFrames.boundary],
    ] as const) {
      const path = join(root, id + ".jsonl.zst");
      await writeFile(path, Buffer.from(frame, "base64"));
      threads.push([
        id,
        path,
        id === "worker-child" ? join(root, "child") : cwd,
        jan1,
      ]);
    }
    for (const [id, dir, created, receipts] of [
      ["scan-parent", cwd, jan1, [token(10, 3)]],
      ["current-worker", cwd, earlier, [token(20, 5), token(30, 8)]],
      ["other-worker", join(root, "other-scan"), jan1, [token(80000, 20000)]],
      ["archived-worker", cwd, earlier, [token(100, 10)]],
      ["later-worker", cwd, later, [token(300, 30)]],
    ] as const) {
      const path = join(root, id + ".jsonl");
      await appendRecords(path, [
        {
          type: "session_meta",
          payload: { id, timestamp: "2025-12-31T00:00:00Z", source: "exec" },
        },
        ...receipts,
      ]);
      threads.push([id, path, dir, created]);
    }
    threads.push(
      ["boundary-child", join(root, "boundary-child.jsonl"), undefined, jan1],
      ["archived-missing", join(root, "archived-missing.jsonl"), cwd, earlier],
      ["later-missing", join(root, "later-missing.jsonl"), cwd, later],
    );
    indexRollouts(native, threads, [
      ["first-worker", "worker-child"],
      ["boundary-worker", "boundary-child"],
    ]);
    expect(await read()).toMatchObject({
      ...complete,
      ...counts(67, 18, 4),
      coverageScope: [
        "thread:current-worker",
        "thread:first-worker",
        "thread:scan-parent",
        "thread:worker-child",
      ],
      byRole: {
        parent: counts(10, 3),
        workers: counts(57, 15, 3),
      },
    });
  },
  process.platform === "win32" ? 120_000 : 30_000,
);
