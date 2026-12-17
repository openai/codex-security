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
    usage = collect_scan_usage(db, require_scan(db,sys.argv[2]), thread_id="owner", additional_thread_ids=["validation"], completed_at=sys.argv[3])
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

const counts = (total: number) => ({
  ...tokens,
  input_tokens: total - tokens.output_tokens,
  total_tokens: total,
});

async function sessionUsage(
  t: import("node:test").TestContext,
  mode: string,
  encoding: "UTF-8" | "UTF-16le" | "UTF-16be" = "UTF-8",
) {
  const dirs = createTemporaryDirectories(true);
  const state = await dirs.create("session-usage-");
  const db = openRaw(t, join(state, "workbench.sqlite3"));
  db.exec(`PRAGMA encoding = '${encoding}'`);
  const { applyMigrations } = await import("./workbench-database-fixture.ts");
  applyMigrations(db);
  db.exec(
    "INSERT INTO workspaces (id, created_at, updated_at) VALUES ('w','t','t')",
  );
  db.prepare(
    `
    INSERT INTO scans(id,workspace_id,mode,status,phase,target_path,target_revision,scope,scan_dir,
      started_at,created_at,updated_at,continuation_thread_id,recipe_json,completed_at)
    VALUES (?, 'w', ?, 'complete','reporting','/synthetic','r','.',?,?,'t','t','scan-parent','{}',?)
  `,
  ).run(id, mode, join(state, "scan"), begin, end);
  const receipts = join(state, "codex-home", "worker-usage", id);
  await mkdir(receipts, { recursive: true });
  const index = join(state, "state_10.sqlite");
  const collect = () =>
    collectScanUsage(
      db,
      state,
      { scanId: id, threadId: "scan-parent" },
      { CODEX_STATE_DB: index },
      BigInt(Date.parse(end)) * 1000n,
    );
  function receipt(
    kind: string,
    threadId: string,
    total: number | null,
    attempt = 1,
  ) {
    const attemptId = "session-" + attempt;
    return writeFile(
      join(receipts, attemptId + ".json"),
      JSON.stringify({
        scanId: id,
        kind,
        schemaVersion: 1,
        attemptId,
        threadId,
        source: "codex_sdk",
        usageScope: "thread_cumulative",
        startedAt: begin,
        observedAt: end,
        usage: total === null ? null : counts(total),
      }),
    );
  }
  return { db, state, index, collect, receipt, cleanup: () => dirs.cleanup() };
}

test("saved session threads use the SQLite filename encoding", async (t) => {
  const { scanThreadFields } = await importSource(
    "src/workbench/scan-thread.ts",
  );
  for (const encoding of ["UTF-16le", "UTF-16be"] as const) {
    const { db, receipt, cleanup } = await sessionUsage(
      t,
      "standard",
      encoding,
    );
    t.after(cleanup);
    await receipt("review", "review", 50);
    assert.deepEqual(scanThreadFields(db, id).executionThreadIds, [
      "scan-parent",
      "review",
    ]);
  }
});

for (const mode of ["standard", "deep"]) {
  test(`${mode} reconciles cumulative session receipts with indexed turns`, async (t) => {
    const { scanThreadFields } = await importSource(
      "src/workbench/scan-thread.ts",
    );
    const { db, state, index, collect, receipt, cleanup } = await sessionUsage(
      t,
      mode,
    );
    const graph = openRaw(t, index);
    t.after(cleanup);
    graph.exec(`
      CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, created_at INTEGER);
      CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT);
    `);
    async function rollout(thread: string, total: number, parent?: string) {
      const path = join(state, thread + ".jsonl");
      const event = (type: string, payload: object) =>
        JSON.stringify({ type, timestamp: begin, payload }) + "\n";
      await writeFile(
        path,
        event("session_meta", {
          id: thread,
          parent_thread_id: parent,
          timestamp: begin,
        }) +
          event("event_msg", { type: "task_started", turn_id: "turn" }) +
          event("event_msg", {
            type: "token_count",
            info: { total_token_usage: counts(total) },
          }) +
          event("event_msg", { type: "task_complete", turn_id: "turn" }),
      );
      graph
        .prepare("INSERT INTO threads(id, rollout_path) VALUES (?,?)")
        .run(thread, path);
      if (parent)
        graph
          .prepare("INSERT INTO thread_spawn_edges VALUES (?,?)")
          .run(parent, thread);
    }
    await rollout("scan-parent", 10);
    await rollout("review", 20);
    await rollout("child", 5, "review");
    await receipt("scan", "scan-parent", 100);
    await receipt("review", "review", 20, 2);
    await receipt("review", "review", 50, 3);
    await receipt("validation", "validation", null, 4);
    const partial = await collect();
    assert.equal(partial.totalTokens, 155);
    assert.equal(partial.coverage, "partial");
    assert.equal(partial.missingThreadCount, 1);
    await rollout("validation", 30);
    await receipt("validation", "validation", 25, 4);
    const complete = await collect();
    assert.equal(complete.coverage, "complete");
    assert.equal(complete.totalTokens, 185);
    assert.equal(complete.byRole.parent.totalTokens, 180);
    assert.deepEqual(complete.coverageScope, [
      "thread:child",
      "thread:review",
      "thread:scan-parent",
      "thread:validation",
    ]);
    const saved = scanThreadFields(db, id);
    const expected = new Set(["scan-parent", "review", "validation"]);
    assert.deepEqual(new Set(saved.threadIds), expected);
    assert.deepEqual(new Set(saved.executionThreadIds), expected);
  });
}

test("receipts without an index only reopen coverage for new usage", async (t) => {
  const { mergeScanUsageFields } = await importSource(
    "src/workbench/usage-merge.ts",
  );
  const { collect, receipt, cleanup } = await sessionUsage(t, "standard");
  t.after(cleanup);
  const saved = {
    usage: {
      coverage: "complete",
      coverageScope: ["thread:scan-parent"],
      source: "codex_runtime",
      threadCount: 1,
      observedAt: begin,
      inputTokens: 20,
      outputTokens: 0,
      cacheWriteInputTokens: 0,
      cachedInputTokens: 0,
      reasoningOutputTokens: 0,
      totalTokens: 20,
    },
  };
  const merged = async () =>
    mergeScanUsageFields(saved, { usage: await collect() }).usage;
  await receipt("scan", "scan-parent", 10);
  assert.equal((await merged()).coverage, "complete");
  await receipt("scan", "scan-parent", 30);
  const higher = await merged();
  assert.equal(higher.coverage, "partial");
  assert.equal(higher.totalTokens, 30);
  await receipt("scan", "scan-parent", 10);
  await receipt("validation", "validation", null, 2);
  const additional = await merged();
  assert.equal(additional.coverage, "partial");
  assert.equal(additional.totalTokens, 20);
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
