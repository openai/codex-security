import { hash } from "node:crypto";
import assert from "node:assert/strict";
import { mkdir, symlink, unlink, writeFile } from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { expectedResult } from "./support/expected.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";
import { open, openRaw } from "./workbench-database-fixture.ts";

const { collectScanUsage } = await importSource("src/workbench/scan-usage.ts");
const { stateDatabase, rolloutLines } = await importSource(
  "src/workbench/rollout-files.ts",
);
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
  "usage includes worker attempts, ownership, inherited sessions and validation",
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
    const expected = expectedResult("scan-usage");
    async function compare(index: number) {
      const result = await collectScanUsage(
        db,
        state,
        request,
        env,
        BigInt(Date.parse(end)) * 1000n,
      );
      assert.deepEqual(result, expected[index]);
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
    const complete = await compare(0);
    assert.equal(complete.coverage, "complete");
    assert.equal(complete.byRole.parent.threadCount, 2);
    assert.equal(complete.byRole.workers.threadCount, 2);
    // Moving the scan after publication does not move cwd in the rollout index.
    for (const archived of [
      "/scan.previous-1",
      "/.previous-" + hash("sha256", "scan") + "-1",
    ]) {
      db.prepare("UPDATE scans SET scan_dir=?").run(archived);
      graph.exec("UPDATE threads SET cwd='/scan' WHERE id='owner'");
      await compare(0);
      graph.exec("UPDATE threads SET cwd=NULL WHERE id='owner'");
      const unbound = await collectScanUsage(
        db,
        state,
        request,
        env,
        BigInt(Date.parse(end)) * 1000n,
      );
      assert.equal(unbound.byRole.workers.threadCount, 1);
      assert.ok(!unbound.coverageScope.includes("thread:comparison"));
    }
    db.exec("UPDATE scans SET scan_dir='/scan'");
    const receipts = join(state, "codex-home", "worker-usage", id);
    const parent = dirname(receipts);
    await mkdir(dirname(parent), { recursive: true });
    await symlink(join(state, "missing"), parent, "dir");
    const gap = await collectScanUsage(
      db,
      state,
      request,
      env,
      BigInt(Date.parse(end)) * 1000n,
    );
    assert.equal(gap.coverage, "partial");
    assert.equal(gap.missingThreadCount, 1);
    assert.deepEqual(gap.coverageScope, [
      ...complete.coverageScope,
      "worker-receipts",
    ]);
    await unlink(parent);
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
    const partial = await compare(1);
    assert.equal(partial.source, "codex_runtime");
    assert.equal(partial.coverage, "partial");
    assert.equal(partial.inputTokens, 17);
    assert.ok(partial.warnings.includes("rollout_unavailable"));
    assert.ok(partial.warnings.includes("thread_lineage_cycle"));
    env.CODEX_STATE_DB = join(state, "absent");
    assert.equal((await compare(2)).inputTokens, 8);
    // Invalid siblings must not discard a valid SDK subtotal.
    await writeFile(join(receipts, "broken.json"), "private content");
    await symlink(
      join(receipts, "attempt.json"),
      join(receipts, "linked.json"),
    );
    const damaged = await collectScanUsage(
      db,
      state,
      request,
      env,
      BigInt(Date.parse(end)) * 1000n,
    );
    assert.equal(damaged.inputTokens, 8);
    assert.equal(damaged.coverage, "partial");
    assert.ok(damaged.warnings.includes("worker_usage_receipt_unavailable"));
    for (const attempt of ["broken", "linked"])
      assert.ok(damaged.coverageScope.includes("worker-attempt:" + attempt));
    assert.ok(!JSON.stringify(damaged).includes("private content"));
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

test("state discovery selects numeric versions and literal explicit paths", async (t) => {
  const dirs = createTemporaryDirectories(true);
  t.after(() => dirs.cleanup());
  const home = await dirs.create("usage-state-");
  const nested = join(home, "sqlite");
  await mkdir(nested);
  const chosen = join(nested, "state_１２.sqlite");
  const alternate = join(home, "state_8.sqlite");
  for (const path of [
    chosen,
    alternate,
    join(nested, "state_2.sqlite"),
    join(nested, "state_9000.sqlite.bak"),
  ])
    await writeFile(path, "");
  const env = { CODEX_HOME: home, CODEX_SQLITE_HOME: nested };
  assert.equal(stateDatabase(env), chosen);
  assert.equal(stateDatabase({ CODEX_HOME: home }), alternate);
  const explicit = join(home, "session #one.sqlite");
  const relativePath = relative(process.cwd(), explicit);
  assert.equal(
    stateDatabase({ ...env, CODEX_STATE_DB: relativePath }),
    undefined,
  );
  await writeFile(explicit, "");
  assert.equal(
    stateDatabase({ ...env, CODEX_STATE_DB: relativePath }),
    explicit,
  );
});

test("completion usage is tied to its turn, retryable when missing, and immutable after collection", async (t) => {
  const { state, request, command, openDatabase } =
    await createWorkbenchFixture(t);
  const {
    scan: { scanId },
  } = await command("start-headless-standard-scan", request);
  const db = openDatabase();
  const turn = { threadId: "owner", turnId: "turn" };
  const pending = {
    source: "codex_rollout",
    coverage: "unavailable",
    threadCount: 0,
    completion: { ...turn, finalized: false },
  };
  db.prepare(
    "UPDATE scans SET status='complete', phase='reporting', started_at=?, completed_at=?,cost_json=? WHERE id=?",
  ).run(begin, end, JSON.stringify({ usage: pending }), scanId);
  const { finalizeScanUsage } = await importSource(
    "src/workbench/usage-completion.ts",
  );
  const path = join(state, "state.sqlite");
  const previous = process.env.CODEX_STATE_DB;
  process.env.CODEX_STATE_DB = path;
  t.after(() => {
    if (previous === undefined) delete process.env.CODEX_STATE_DB;
    else process.env.CODEX_STATE_DB = previous;
  });
  const finalize = (changes = {}) =>
    finalizeScanUsage(db, state, { ...turn, scanId, ...changes });
  const saved = () =>
    JSON.parse(
      String(
        db.prepare("SELECT cost_json FROM scans WHERE id=?").get(scanId)!
          .cost_json,
      ),
    ).usage;
  await assert.rejects(
    finalize({ turnId: "other" }),
    /different completion turn/,
  );
  await assert.rejects(
    finalize({ threadId: "other" }),
    /different completion turn/,
  );
  await assert.rejects(
    finalize({ turnStatus: "other" }),
    /Invalid completion turn status/,
  );
  assert.deepEqual((await finalize()).scan.usage, pending);
  assert.deepEqual(saved(), pending);
  const graph = openRaw(t, path);
  graph.exec(
    "CREATE TABLE threads(id TEXT PRIMARY KEY,rollout_path TEXT); CREATE TABLE thread_spawn_edges(parent_thread_id TEXT,child_thread_id TEXT)",
  );
  const rollout = join(state, "turn.jsonl");
  graph.prepare("INSERT INTO threads VALUES (?,?)").run("owner", rollout);
  const event = (type: string, payload: unknown) =>
    JSON.stringify({ timestamp: begin, type, payload }) + "\n";
  const log =
    event("session_meta", { id: "owner", timestamp: begin }) +
    event("event_msg", { type: "task_started", turn_id: "turn" }) +
    event("event_msg", {
      type: "token_count",
      info: { total_token_usage: tokens },
    }) +
    event("event_msg", { type: "task_complete", turn_id: "turn" });
  await writeFile(rollout, log);
  const result = await finalize({ turnStatus: "interrupted" });
  const usage = saved();
  assert.deepEqual(usage.completion, { ...turn, finalized: true });
  assert.equal(usage.totalTokens, 5);
  assert.equal(usage.coverage, "partial");
  assert.ok(usage.warnings.includes("scan_turn_interrupted"));
  assert.deepEqual(result.scan.usage, usage);
  assert.deepEqual(result.workspace.results.usage, usage);
  await writeFile(rollout, "broken");
  await finalize();
  assert.deepEqual(saved(), usage);
});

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

  if (process.platform === "win32") {
    db.prepare("UPDATE threads SET cwd=? WHERE id='0'").run(
      "\\\\?\\C:\\PROJECT",
    );
    const archived = await discoverRollouts(
      graph,
      {
        scanDir: "C:\\Project.previous-1",
        roots: new Set(["0"]),
        warnings: new Set(),
        directories: new Map([["C:\\Project.previous-1\\worker", true]]),
      },
      BigInt(Date.parse(begin)) * 1000n,
      BigInt(Date.parse(end)) * 1000n,
    );
    assert.deepEqual([...archived.sessions.keys()], ["0", "1", "2"]);
  }
});
