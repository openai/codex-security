import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { fixturePython } from "./support/python.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import { open, openRaw } from "./workbench-database-fixture.ts";

const { collectScanUsage } = await importSource("src/workbench/scan-usage.ts");
const { rolloutLines } = await importSource("src/workbench/rollout-files.ts");
const skip = process.platform !== "linux";
const id = "abcdef01-0001-4000-8000-000000000001";
const begin = "2026-05-01T00:00:00.100001Z";
const end = "2026-05-01T00:00:02+00:00";
const tokens = {
  input_tokens: 3,
  output_tokens: 2,
  total_tokens: 5,
  cache_write_tokens: 1,
};

test(
  "usage agrees with Python on worker attempts, ownership, inherited sessions and validation",
  { skip },
  async (t) => {
    const dirs = createTemporaryDirectories(true);
    t.after(() => dirs.cleanup());
    const state = await dirs.create("usage-");
    const db = open(t, join(state, "workbench.sqlite3"));
    db.exec(
      "INSERT INTO workspaces (id,created_at,updated_at) VALUES ('w','t','t')",
    );
    db.prepare(
      `
    INSERT INTO scans(id,workspace_id,mode,status,phase,target_path,target_revision,scope,scan_dir,
      started_at,created_at,updated_at,deep_scan_owner_thread_id,completed_at)
    VALUES (?, 'w', 'deep','complete','reporting','/synthetic','r','.','/scan',?,'t','t','owner',?)
  `,
    ).run(id, begin, begin);
    const graph = openRaw(t, join(state, "state_10.sqlite"));
    graph.exec(`
    CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, created_at INTEGER);
    CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT);
  `);
    await writeFile(join(state, "state_9.sqlite"), "");
    const env = {
      CODEX_SECURITY_STATE_DIR: state,
      CODEX_HOME: state,
      CODEX_STATE_DB: "",
      CODEX_SQLITE_HOME: "",
    };
    const request = {
      scanId: id,
      threadId: "owner",
      validationThreadId: "validation",
    };
    const reference = `
import sys, json, sqlite3
sys.path.insert(0, sys.argv[1])
from workbench_db import database_path, require_scan
from workbench_scan_usage import collect_scan_usage
with sqlite3.connect(database_path()) as db:
    db.row_factory = sqlite3.Row
    usage = collect_scan_usage(db, require_scan(db,sys.argv[2]), thread_id="owner", validation_thread_id="validation", completed_at=sys.argv[3])
    if "observedAt" in usage:
        usage["observedAt"] = sys.argv[3]
    print(json.dumps(usage))
`;
    async function compare() {
      const expected = execFileSync(
        fixturePython,
        [
          "-I",
          "-B",
          "-c",
          reference,
          join(import.meta.dirname, "../../scripts"),
          id,
          end,
        ],
        { env: { ...process.env, ...env }, encoding: "utf8" },
      );
      const result = await collectScanUsage(
        db,
        state,
        request,
        env,
        BigInt(Date.parse(end)) * 1000n,
      );
      assert.deepEqual(result, JSON.parse(expected));
      assert.ok(!JSON.stringify(result).includes("private content"));
      return result;
    }
    async function session(
      name: string,
      parent?: string,
      cwd?: string,
      time = begin,
    ) {
      const path = join(state, name + ".jsonl");
      const event = (type: string, payload: Record<string, unknown>) =>
        JSON.stringify({
          type,
          timestamp: time,
          payload: { ...payload, content: "private content" },
        }) + "\n";
      const body =
        event("session_meta", {
          id: name,
          parent_thread_id: parent,
          timestamp: time,
        }) +
        event("event_msg", { type: "task_started", turn_id: "turn" }) +
        event("event_msg", {
          type: "token_count",
          info: { total_token_usage: tokens },
          rate_limits: {
            primary: { used_percent: 15, window_minutes: 60, resets_at: 100 },
            plan_type: "private content",
          },
        }) +
        event("event_msg", { type: "task_complete", turn_id: "turn" });
      await writeFile(path, body);
      graph
        .prepare("INSERT INTO threads VALUES (?, ?, ?, ?)")
        .run(name, path, cwd ?? null, Math.floor(Date.parse(time) / 1000));
      if (parent)
        graph
          .prepare("INSERT INTO thread_spawn_edges VALUES (?, ?)")
          .run(parent, name);
    }
    await session("owner");
    await session("validation", undefined, undefined, end);
    await session("child", "owner");
    const cwd = "/scan/artifacts/deep_discovery";
    await session("comparison", undefined, cwd);
    await session("outside", undefined, cwd, "2026-05-01T00:00:00.099999Z");
    const complete = await compare();
    assert.equal(complete.coverage, "complete");
    assert.equal(complete.byRole.parent.threadCount, 2);
    assert.equal(complete.byRole.workers.threadCount, 2);
    const receipts = join(state, "codex-home", "worker-usage", id);
    await mkdir(receipts, { recursive: true });
    await writeFile(
      join(receipts, "attempt.json"),
      JSON.stringify({
        scanId: id,
        kind: "discovery",
        schemaVersion: 1,
        attemptId: "attempt",
        threadId: "child",
        source: "codex_sdk",
        usageScope: "thread_cumulative",
        startedAt: begin,
        observedAt: end,
        usage: { ...tokens, input_tokens: 8 },
      }),
    );
    await symlink(join(state, "owner.jsonl"), join(state, "link.jsonl"));
    graph
      .prepare("INSERT INTO threads(id,rollout_path) VALUES('linked',?)")
      .run(join(state, "link.jsonl"));
    graph.exec(
      "INSERT INTO thread_spawn_edges VALUES('owner','linked'), ('child','owner')",
    );
    const partial = await compare();
    assert.equal(partial.source, "codex_runtime");
    assert.equal(partial.coverage, "partial");
    assert.equal(partial.inputTokens, 17);
    assert.ok(partial.warnings.includes("rollout_unavailable"));
    assert.ok(partial.warnings.includes("thread_lineage_cycle"));
    env.CODEX_STATE_DB = join(state, "absent");
    assert.equal((await compare()).inputTokens, 8);
  },
);

test(
  "compressed usage verifies every frame even after the bound turn ends",
  { skip },
  async (t) => {
    const dirs = createTemporaryDirectories(true);
    t.after(() => dirs.cleanup());
    const root = await dirs.create("usage-zst-");
    const path = join(root, "session.jsonl.zst");
    const data = Buffer.concat([
      Buffer.from("KLUv/SAGMQAAZmlyc3QK", "base64"),
      Buffer.from("KLUv/SAGMQAAc2Vjb25k", "base64"),
    ]);
    await writeFile(path, data);
    const lines: string[] = [];
    for await (const line of rolloutLines(path)) lines.push(line.toString());
    assert.deepEqual(lines, ["first\n", "second"]);
    await writeFile(path, data.subarray(0, -1));
    await assert.rejects(async () => {
      for await (const _ of rolloutLines(path)) break;
    });
  },
);

test("worker attempts resolve saved receipt directory gaps", async () => {
  const { mergeScanUsageFields } = await importSource(
    "src/workbench/usage-merge.ts",
  );
  const saved = {
    usage: {
      coverage: "partial",
      coverageScope: ["worker-receipts", "thread:worker-receipts"],
    },
  };
  const merge = (coverageScope: string[]) =>
    mergeScanUsageFields(saved, {
      usage: { coverage: "complete", coverageScope },
    }).usage;
  assert.equal(merge([]).coverage, "partial");
  const recovered = merge(["worker-attempt:retry"]);
  assert.equal(recovered.coverage, "complete");
  assert.deepEqual(recovered.coverageScope, ["worker-attempt:retry"]);
});

test("worker directory matching follows Windows case and separator rules only on Windows", async (t) => {
  const { discoverRollouts } = await importSource(
    "src/workbench/usage-graph.ts",
  );
  const dirs = createTemporaryDirectories(true);
  const state = await dirs.create("worker-cwd-");
  const graph = join(state, "state.sqlite");
  const db = openRaw(t, graph);
  t.after(() => dirs.cleanup());
  db.exec(`
    CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, created_at INTEGER);
    CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT);
  `);
  const cwd = "C:\\Project\\worker";
  const variants = [
    cwd,
    "c:/PROJECT/worker/",
    "\\\\?\\C:\\Project\\Worker",
    cwd + "\0other",
  ];
  for (const [i, path] of variants.entries()) {
    const id = String(i);
    const file = join(state, id + ".jsonl");
    await writeFile(
      file,
      JSON.stringify({
        type: "session_meta",
        payload: { id, timestamp: begin },
      }) + "\n",
    );
    db.prepare("INSERT INTO threads VALUES (?,?,?,?)").run(
      id,
      file,
      path,
      Math.floor(Date.parse(begin) / 1000),
    );
  }
  const { sessions } = await discoverRollouts(
    graph,
    {
      scanDir: "C:\\Project",
      roots: new Set(),
      warnings: new Set(),
      directories: new Map([[cwd, true]]),
    },
    BigInt(Date.parse(begin)) * 1000n,
    BigInt(Date.parse(end)) * 1000n,
  );
  assert.deepEqual(
    [...sessions.keys()],
    process.platform === "win32" ? ["0", "1", "2"] : ["0"],
  );
});
