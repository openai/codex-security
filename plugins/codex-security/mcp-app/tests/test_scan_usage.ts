import { hash } from "node:crypto";
import assert from "node:assert/strict";
import {
  appendFile,
  mkdir,
  rename,
  rm,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { importSource } from "./import-module.ts";
import { replaceEnvironment } from "./support/environment.ts";
import { jsonLines, writeJson, writeJsonLine } from "./support/json.ts";
import { testDirectories } from "./support/temporary-directories.ts";
import {
  createDeepScan,
  createWorkbenchFixture,
} from "./workbench-command-fixture.ts";
import {
  applyMigrations,
  open,
  openRaw,
} from "./workbench-database-fixture.ts";

const { collectScanUsage } = await importSource("src/workbench/scan-usage.ts");
const { stateDatabase, rolloutLines } = await importSource(
  "src/workbench/rollout-files.ts",
);
const { mergeScanUsageFields } = await importSource(
  "src/workbench/usage-merge.ts",
);
const { scanThreadFields } = await importSource("src/workbench/scan-thread.ts");
const dirs = testDirectories(test);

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

function writeReceipt(
  receipts: string,
  usage: object | null,
  {
    scanId = id,
    attemptId = "attempt",
    startedAt = begin,
    observedAt = end,
    kind = "discovery",
    threadId = "child",
  } = {},
) {
  return writeJson(join(receipts, attemptId + ".json"), {
    scanId,
    kind,
    schemaVersion: 1,
    attemptId,
    threadId,
    source: "codex_sdk",
    usageScope: "thread_cumulative",
    startedAt,
    observedAt,
    usage,
  });
}

test("attempt names do not decide between partial worker cache counts", async () => {
  const { usageReceipts } = await importSource(
    "src/workbench/usage-receipts.ts",
  );
  const { timestamp } = await importSource("src/workbench/usage-values.ts");
  const state = await dirs.create("worker-usage-");
  const files = join(state, "codex-home", "worker-usage", id);
  await mkdir(files, { recursive: true });
  // The final reading repeats the first with a weaker write minimum.
  // The intermediate correction to the read count is newer than the first.
  for (const names of ["abc", "cab"]) {
    for (let i = 0; i < 3; i++)
      await writeReceipt(
        files,
        {
          ...tokens,
          cached_input_tokens: i === 1 ? 1 : 0,
          cache_write_tokens: i === 0 ? 2 : 0,
          cache_write_input_tokens_reported: false,
        },
        { attemptId: names[i], observedAt: `2026-05-01T00:00:01.${i}Z` },
      );
    const { receipts } = usageReceipts(
      state,
      { id, mode: "deep", warnings: new Set() },
      timestamp(begin),
      timestamp(end),
    );
    assert.equal(receipts.get("child").tokens.cachedInputTokens, 1);
  }
});

const usageTimes = {
  window: { startedAt: "2026-05-01T00:00:00.100001+00:00", endedAt: end },
  observedAt: end,
  tokensUpdatedAt: end,
};
const rolloutPair = {
  inputTokens: 6,
  cachedInputTokens: 0,
  cacheWriteInputTokens: 2,
  outputTokens: 4,
  reasoningOutputTokens: 0,
  totalTokens: 10,
  threadCount: 2,
};
const completeRollout = {
  ...usageTimes,
  coverage: "complete",
  source: "codex_rollout",
  inputTokens: 12,
  cachedInputTokens: 0,
  cacheWriteInputTokens: 4,
  outputTokens: 8,
  reasoningOutputTokens: 0,
  totalTokens: 20,
  threadCount: 4,
  coverageScope: [
    "thread:child",
    "thread:comparison",
    "thread:owner",
    "thread:validation",
  ],
  byRole: { parent: rolloutPair, workers: rolloutPair },
  accountRateLimits: [
    {
      limitId: "codex",
      observedAt: end,
      primary: { usedPercent: 15, windowMinutes: 60, resetsAt: 100 },
      secondary: null,
    },
  ],
};
const partialRuntime = {
  ...completeRollout,
  coverage: "partial",
  source: "codex_runtime",
  inputTokens: 17,
  totalTokens: 25,
  coverageScope: [
    "thread:child",
    "thread:comparison",
    "thread:linked",
    "thread:owner",
    "thread:validation",
    "worker-attempt:attempt",
  ],
  byRole: {
    parent: rolloutPair,
    workers: { ...rolloutPair, inputTokens: 11, totalTokens: 15 },
  },
  missingThreadCount: 3,
  warnings: [
    "rollout_unavailable",
    "thread_lineage_cycle",
    "worker_rollout_usage_incomplete",
  ],
};
const sdkReceipt = {
  inputTokens: 8,
  cachedInputTokens: 0,
  cacheWriteInputTokens: 1,
  outputTokens: 2,
  reasoningOutputTokens: 0,
  totalTokens: 10,
  threadCount: 1,
};
const sdkOnly = {
  ...usageTimes,
  ...sdkReceipt,
  coverage: "partial",
  source: "codex_runtime",
  coverageScope: [
    "thread:child",
    "thread:owner",
    "thread:validation",
    "worker-attempt:attempt",
  ],
  byRole: {
    parent: {
      inputTokens: 0,
      cachedInputTokens: 0,
      cacheWriteInputTokens: 0,
      outputTokens: 0,
      reasoningOutputTokens: 0,
      totalTokens: 0,
      threadCount: 0,
    },
    workers: sdkReceipt,
  },
  accountRateLimits: [],
  missingThreadCount: 3,
  warnings: ["codex_state_unavailable", "worker_rollout_usage_incomplete"],
};

test(
  "usage includes worker attempts, ownership, inherited sessions and validation",
  { skip },
  async (t) => {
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
    const { graph, rollout } = indexedSessions(
      t,
      state,
      join(state, "state_10.sqlite"),
      begin,
      {
        primary: { used_percent: 15, window_minutes: 60, resets_at: 100 },
        plan_type: "private content",
      },
    );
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
    const observed = BigInt(Date.parse(end)) * 1000n;
    const collect = (completedAt?: string) =>
      collectScanUsage(db, state, request, env, observed, completedAt);
    async function compare(expected: unknown) {
      const result = await collect();
      assert.deepEqual(result, expected);
      assert.ok(!JSON.stringify(result).includes("private content"));
    }
    await rollout("owner", 5);
    await rollout("validation", 5, { at: end });
    await rollout("child", 5, { parent: "owner" });
    const cwd = "/scan/artifacts/deep_discovery";
    const { path, body } = await rollout("comparison", 5, { cwd });
    const earlier = "2026-05-01T00:00:00.099999Z";
    await rollout("outside", 5, { cwd, at: earlier });
    await compare(completeRollout);
    // Live reads include validation after completion, retries do not.
    assert.equal((await collect(begin)).totalTokens, 15);
    // Session discovery and accounting must use the same identity fallback.
    const events = body.slice(body.indexOf("\n"));
    await writeFile(path, "null" + events);
    const unowned = await collect();
    assert.equal(unowned.totalTokens, 15);
    assert.deepEqual(unowned.warnings, ["thread_identity_mismatch"]);
    const historical = {
      type: "session_meta",
      payload: { id: [], session_id: "comparison", timestamp: earlier },
    };
    await writeFile(path, JSON.stringify(historical) + events);
    const excluded = await collect();
    assert.equal(excluded.coverage, "complete");
    assert.equal(excluded.totalTokens, 15);
    await writeFile(path, body);
    // Moving the scan after publication does not move cwd in the rollout index.
    for (const archived of [
      "/scan.previous-1",
      "/.previous-" + hash("sha256", "scan") + "-1",
    ]) {
      db.prepare("UPDATE scans SET scan_dir=?").run(archived);
      graph.exec("UPDATE threads SET cwd='/scan' WHERE id='owner'");
      await compare(completeRollout);
      for (const invalid of ["/scan\0other", Buffer.from("/scan"), null]) {
        graph.prepare("UPDATE threads SET cwd=? WHERE id='owner'").run(invalid);
        const unbound = await collect();
        assert.equal(unbound.byRole.workers.threadCount, 1);
        assert.ok(!unbound.coverageScope.includes("thread:comparison"));
      }
    }
    db.exec("UPDATE scans SET scan_dir='/scan'");
    const receipts = join(state, "codex-home", "worker-usage", id);
    const parent = dirname(receipts);
    await mkdir(dirname(parent), { recursive: true });
    await symlink(join(state, "missing"), parent, "dir");
    const gap = await collect();
    assert.equal(gap.coverage, "partial");
    assert.equal(gap.missingThreadCount, 1);
    assert.deepEqual(gap.coverageScope, [
      ...completeRollout.coverageScope,
      "worker-receipts",
    ]);
    await unlink(parent);
    await mkdir(receipts, { recursive: true });
    // The complete child rollout covers an SDK attempt with no usage.
    await writeReceipt(receipts, null);
    assert.equal((await collect()).coverage, "complete");
    const receipt = (usage: typeof tokens) => writeReceipt(receipts, usage);
    // Three other threads contribute five tokens each. Overflow can occur
    // within the worker subtotal or only after adding the parent threads.
    const largeReceipt = (total: number) => receipt(counts(total));
    await largeReceipt(Number.MAX_SAFE_INTEGER - 15);
    assert.equal((await collect()).totalTokens, Number.MAX_SAFE_INTEGER);
    for (const remaining of [14, 0]) {
      await largeReceipt(Number.MAX_SAFE_INTEGER - remaining);
      const usage = await collect();
      assert.equal(usage.coverage, "unavailable");
      assert.ok(usage.warnings.includes("token_breakdown_unavailable"));
      assert.ok(!("totalTokens" in usage));
      assert.deepEqual(
        usage.accountRateLimits,
        completeRollout.accountRateLimits,
      );
    }
    await receipt({ ...tokens, input_tokens: 8 });
    await symlink(join(state, "owner.jsonl"), join(state, "link.jsonl"));
    graph
      .prepare("INSERT INTO threads(id,rollout_path) VALUES('linked',?)")
      .run(join(state, "link.jsonl"));
    graph.exec(
      "INSERT INTO thread_spawn_edges VALUES('owner','linked'), ('child','owner')",
    );
    await compare(partialRuntime);
    // An existing index without the session tables also leaves SDK receipts usable.
    env.CODEX_STATE_DB = join(state, "state_9.sqlite");
    await compare(sdkOnly);
    graph.prepare("VACUUM INTO ?").run(env.CODEX_STATE_DB);
    await compare(partialRuntime);
    env.CODEX_STATE_DB = join(state, "absent");
    await compare(sdkOnly);
    // Invalid siblings must not discard a valid SDK subtotal.
    await writeFile(join(receipts, "broken.json"), "private content");
    await symlink(
      join(receipts, "attempt.json"),
      join(receipts, "linked.json"),
    );
    const damaged = await collect();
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
  async () => {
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

test("state discovery selects numeric versions and literal explicit paths", async () => {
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
  // An unavailable optional root must not mask a valid one.
  assert.equal(stateDatabase({ ...env, CODEX_HOME: "\ud800" }), chosen);
  assert.equal(
    stateDatabase({ ...env, CODEX_SQLITE_HOME: "\ud800" }),
    alternate,
  );
  if (process.platform !== "win32") {
    // Follow the link before resolving ".." and testing the sqlite fallback.
    await unlink(alternate);
    const link = join(nested, "link");
    await symlink(nested, link);
    assert.equal(stateDatabase({ CODEX_HOME: link + "/.." }), chosen);
  }
});

function savedUsage(db: DatabaseSync, scanId: string) {
  const row = db.prepare("SELECT cost_json FROM scans WHERE id=?").get(scanId);
  return JSON.parse(String(row!.cost_json)).usage;
}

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
  t.after(replaceEnvironment({ CODEX_STATE_DB: path }));
  const finalize = (changes = {}) =>
    finalizeScanUsage(db, state, { ...turn, scanId, ...changes });
  const saved = () => savedUsage(db, scanId);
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
  const start = (id: string) =>
    event("session_meta", { id, timestamp: begin }) +
    event("event_msg", { type: "task_started", turn_id: "turn" });
  const finish =
    event("event_msg", {
      type: "token_count",
      info: { total_token_usage: tokens },
    }) + event("event_msg", { type: "task_complete", turn_id: "turn" });
  // Usage from the original thread must not finalize another thread's turn.
  db.prepare(
    "UPDATE scans SET continuation_thread_id='original' WHERE id=?",
  ).run(scanId);
  const original = join(state, "original.jsonl");
  graph.prepare("INSERT INTO threads VALUES (?,?)").run("original", original);
  await writeFile(original, start("original") + finish);
  for (const present of [false, true]) {
    if (present) await writeFile(rollout, start("owner"));
    assert.equal((await finalize()).scan.usage.totalTokens, 5);
    assert.deepEqual(saved().completion, pending.completion);
    assert.ok(saved().warnings.includes("completion_turn_unavailable"));
  }
  await writeFile(rollout, start("owner") + finish);
  const result = await finalize({ turnStatus: "interrupted" });
  const usage = saved();
  assert.deepEqual(usage.completion, { ...turn, finalized: true });
  assert.equal(usage.totalTokens, 10);
  assert.equal(usage.coverage, "partial");
  assert.ok(usage.warnings.includes("scan_turn_interrupted"));
  assert.deepEqual(result.scan.usage, usage);
  assert.deepEqual(result.workspace.results.usage, usage);
  await writeFile(rollout, "broken");
  await finalize();
  assert.deepEqual(saved(), usage);
});

for (const [when, beforeAbort, expected] of [
  ["only after restart", false, 12],
  ["before and after restart", true, 24],
] as const) {
  test(`resumed turn saves receipts ${when}`, async (t) => {
    const { state, registerDraft, command, openDatabase } =
      await createWorkbenchFixture(t);
    const { scanId } = await registerDraft("resumed");
    const turn = { threadId: "owner", turnId: "turn" };
    const owner = { scanId, threadId: turn.threadId };
    await command("set-scan-thread", owner);
    const index = join(state, "state.sqlite");
    t.after(replaceEnvironment({ CODEX_STATE_DB: index }));
    const timestamp = new Date().toISOString();
    const { scan } = await command("complete-scan", { scanId, ...turn });
    assert.equal(scan.usage.completion.finalized, false);

    // Index the rollout after completion so a saved subtotal cannot mask a loss.
    const path = join(state, "owner.jsonl");
    openSessionIndex(t, index)
      .prepare("INSERT INTO threads(id,rollout_path) VALUES (?,?)")
      .run(owner.threadId, path);
    const task = (type: string, turn_id = turn.turnId) => ({
      timestamp,
      type: "event_msg",
      payload: { type, turn_id },
    });
    const receipt = (response_id: string, turn_id = turn.turnId) => ({
      timestamp,
      type: "token_usage_record",
      payload: {
        thread_id: owner.threadId,
        turn_id,
        response_id,
        usage: counts(12),
      },
    });
    await writeFile(
      path,
      jsonLines([
        { type: "session_meta", payload: { id: owner.threadId } },
        task("task_started"),
        ...(beforeAbort ? [receipt("first")] : []),
        task("turn_aborted"),
        task("task_started"),
        receipt("resumed"),
        task("task_complete"),
      ]),
    );
    const live = await command("read-scan-usage", owner);
    assert.equal(live.totalTokens, expected);
    // Even with identical timestamps the next start closes this turn's window.
    await appendFile(
      path,
      jsonLines([
        task("task_started", "other"),
        receipt("unrelated", "other"),
        receipt("too-late"),
      ]),
    );
    const db = openDatabase();
    const finalize = () => command("finalize-scan-usage", { scanId, ...turn });
    const result = await finalize();
    const usage = savedUsage(db, scanId);
    assert.equal(usage.totalTokens, expected);
    assert.equal(usage.coverage, "partial");
    assert.deepEqual(usage.warnings, ["turn_interrupted"]);
    assert.deepEqual(usage.completion, { ...turn, finalized: true });
    assert.deepEqual(result.scan.usage, usage);
    assert.deepEqual((await finalize()).scan.usage, usage);
    assert.deepEqual(savedUsage(db, scanId), usage);
  });
}

test("worker attempts resolve saved receipt directory gaps", async () => {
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
  t: TestContext,
  mode: string,
  encoding: "UTF-8" | "UTF-16le" | "UTF-16be" = "UTF-8",
) {
  const state = await dirs.create("session-usage-");
  const db = openRaw(t, join(state, "workbench.sqlite3"));
  db.exec(`PRAGMA encoding = '${encoding}'`);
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
    return writeReceipt(receipts, total === null ? null : counts(total), {
      kind,
      threadId,
      attemptId: "session-" + attempt,
    });
  }
  return { db, state, index, collect, receipt };
}

test("saved session threads use the SQLite filename encoding", async (t) => {
  for (const encoding of ["UTF-16le", "UTF-16be"] as const) {
    const { db, receipt } = await sessionUsage(t, "standard", encoding);
    await receipt("review", "review", 50);
    assert.deepEqual(scanThreadFields(db, id).executionThreadIds, [
      "scan-parent",
      "review",
    ]);
  }
});

function openSessionIndex(t: TestContext, index: string) {
  const graph = openRaw(t, index);
  graph.exec(`
    CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, created_at INTEGER);
    CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT);
  `);
  return graph;
}

function indexedSessions(
  t: TestContext,
  state: string,
  index: string,
  defaultTime = begin,
  rateLimits?: object,
) {
  const graph = openSessionIndex(t, index);
  async function rollout(
    thread: string,
    total: number,
    {
      parent,
      cwd,
      at = defaultTime,
    }: { parent?: string; cwd?: string; at?: string } = {},
  ) {
    const path = join(state, thread + ".jsonl");
    const event = (type: string, payload: object) =>
      JSON.stringify({
        type,
        timestamp: at,
        payload: { ...payload, content: "private content" },
      }) + "\n";
    const body =
      event("session_meta", {
        id: thread,
        parent_thread_id: parent,
        timestamp: at,
      }) +
      event("event_msg", { type: "task_started", turn_id: "turn" }) +
      event("event_msg", {
        type: "token_count",
        info: { total_token_usage: counts(total) },
        rate_limits: rateLimits,
      }) +
      event("event_msg", { type: "task_complete", turn_id: "turn" });
    await writeFile(path, body);
    graph
      .prepare("INSERT INTO threads VALUES (?,?,?,?)")
      .run(thread, path, cwd ?? null, Math.floor(Date.parse(at) / 1000));
    if (parent)
      graph
        .prepare("INSERT INTO thread_spawn_edges VALUES (?,?)")
        .run(parent, thread);
    return { path, body };
  }
  return { graph, rollout };
}

async function terminalSessions(t: TestContext, state: string, scanId: string) {
  const index = join(state, "state.sqlite");
  t.after(replaceEnvironment({ CODEX_STATE_DB: index }));
  const at = new Date().toISOString();
  const directory = join(state, "codex-home", "worker-usage", scanId);
  await mkdir(directory, { recursive: true });
  const receipt = (
    threadId: string,
    fields: Parameters<typeof writeReceipt>[2] = {},
  ) =>
    writeReceipt(directory, fields.kind ? tokens : null, {
      scanId,
      threadId,
      kind: "validation",
      attemptId: fields.kind ? threadId : "session-" + threadId,
      startedAt: at,
      observedAt: at,
      ...fields,
    });
  return { directory, receipt, ...indexedSessions(t, state, index, at) };
}

test("terminal history retains registered and verified descendants after cleanup", async (t) => {
  const { state, command, registerDraft } = await createWorkbenchFixture(t);
  const { scanId, scanDir } = await registerDraft("history");
  const owner = { scanId, threadId: "owner" };
  await command("set-scan-thread", owner);
  const { directory, receipt, rollout, graph } = await terminalSessions(
    t,
    state,
    scanId,
  );
  await rollout("owner", 10);
  await rollout("validator", 20, { parent: "owner" });
  await rollout("unregistered", 5);
  // A spawn edge without matching native metadata cannot establish ownership.
  graph.exec("INSERT INTO thread_spawn_edges VALUES ('owner','unregistered')");
  await receipt("validator");
  await receipt("earlier-scan", { startedAt: "2020-01-01T00:00:00Z" });
  await receipt("foreign", { scanId: "other-scan" });
  await command("read-scan-usage", {
    ...owner,
    validationThreadId: "unregistered",
  });
  const saved = async () => (await command("get-scan", { scanId })).scan;
  const links = [
    { threadId: "owner", parentThreadId: null },
    { threadId: "validator", parentThreadId: "owner" },
  ];
  assert.deepEqual((await saved()).rolloutSessions, [
    { threadId: "owner", parentThreadId: null },
    { threadId: "validator", parentThreadId: null },
  ]);
  const { scan } = await command("complete-scan", { scanId });
  assert.deepEqual(scan.rolloutSessions, links);
  for (const { threadId } of links)
    await unlink(join(state, threadId + ".jsonl"));
  await command("complete-scan", {
    scanId,
    costJson: JSON.stringify({ usage: scan.usage }),
  });
  await rm(directory, { recursive: true });
  await rename(scanDir, scanDir + ".previous");
  await mkdir(scanDir);
  const after = await saved();
  assert.deepEqual(after.rolloutSessions, links);
  assert.deepEqual(after.threadIds, ["owner"]);
});

test("a coordinator failure saves worker descendants but excludes other Desktop tasks", async (t) => {
  const { scanId, scanDir, state, db, command } = await createDeepScan(t);
  const { directory, receipt, rollout } = await terminalSessions(
    t,
    state,
    scanId,
  );
  await rollout("owner", 10);
  await rollout("unrelated", 15, { parent: "owner" });
  const cwd = join(scanDir, "artifacts", "deep_discovery");
  await rollout("other", 20, { cwd });
  // Directory lookup sorts these descendants ahead of their receipt-only root.
  await rollout("analyst", 2, { parent: "assistant", cwd });
  await rollout("assistant", 2, { parent: "comparison", cwd });
  await rollout("comparison", 5, { cwd });
  await rollout("worker", 5, { parent: "owner" });
  await rollout("verifier", 3, { parent: "worker", cwd });
  db.prepare(
    "INSERT INTO deep_scan_worker_threads(scan_id,worker_id,sdk_thread_id) VALUES(?,?,?)",
  ).run(scanId, "discovery", "worker");
  const fail = () =>
    command("fail-deep-scan", {
      scanId,
      message: "interrupted",
      deepStatus: "interrupted",
    });
  await receipt("comparison", { kind: "compare" });
  // History without a saved index can still name a comparison. It must
  // not turn that receipt into a traversal root for automatic feedback.
  const unindexed = scanThreadFields(db, scanId);
  assert.deepEqual(unindexed.rolloutSessions.at(-1), {
    threadId: "comparison",
    parentThreadId: null,
  });
  assert.deepEqual(unindexed.executionThreadIds, ["worker"]);
  const saved = async () =>
    (await command("get-scan", { scanId })).scan.rolloutSessions;
  const initial = [
    { threadId: "owner", parentThreadId: null },
    { threadId: "worker", parentThreadId: "owner" },
    { threadId: "analyst", parentThreadId: "assistant" },
    { threadId: "assistant", parentThreadId: "comparison" },
    { threadId: "comparison", parentThreadId: null },
    { threadId: "verifier", parentThreadId: "worker" },
  ];
  await fail();
  await unlink(join(directory, "comparison.json"));
  assert.deepEqual(await saved(), initial);
  // Replaying the stop preserves expired links and adds late receipts.
  await unlink(join(state, "verifier.jsonl"));
  await receipt("worker-retry", { kind: "discovery" });
  await fail();
  await rm(directory, { recursive: true });
  assert.deepEqual(await saved(), [
    ...initial,
    { threadId: "worker-retry", parentThreadId: null },
  ]);
});

test("an unavailable session index cannot roll back scan completion", async (t) => {
  const { registerDraft, command, openDatabase } =
    await createWorkbenchFixture(t);
  const { scanId } = await registerDraft("interrupted-index");
  await command("set-scan-thread", { scanId, threadId: "owner" });
  openDatabase()
    .exec(`CREATE TRIGGER fail_index BEFORE INSERT ON scan_session_links
    BEGIN SELECT RAISE(ROLLBACK,'index unavailable'); END`);
  const { scan } = await command("complete-scan", { scanId });
  assert.equal(scan.progress.status, "complete");
  assert.deepEqual(scan.rolloutSessions, [
    { threadId: "owner", parentThreadId: null },
  ]);
});

test("unreadable links do not select another log or hide registered sessions", async (t) => {
  const { db } = await sessionUsage(t, "standard");
  db.prepare(
    "INSERT INTO scan_session_links VALUES (?, 'other', CAST(x'FF' AS TEXT))",
  ).run(id);
  const expected = [{ threadId: "scan-parent", parentThreadId: null }];
  assert.deepEqual(scanThreadFields(db, id).rolloutSessions, expected);
  db.exec(
    "ALTER TABLE scan_session_links RENAME COLUMN parent_thread_id TO damaged",
  );
  assert.deepEqual(scanThreadFields(db, id).rolloutSessions, expected);
});

test("saved Deep worker receipts never become validator roots on retry", async (t) => {
  const { scanId, state, command } = await createDeepScan(t);
  const { directory, receipt } = await terminalSessions(t, state, scanId);
  await receipt("worker", { kind: "discovery" });
  const stop = () => command("cancel-scan", { scanId, threadId: "owner" });
  await stop();
  await stop();
  await rm(directory, { recursive: true });
  const { scan } = await command("get-scan", { scanId });
  assert.deepEqual(scan.rolloutSessions, [
    { threadId: "owner", parentThreadId: null },
    { threadId: "worker", parentThreadId: null },
  ]);
  assert.equal(scan.usage.byRole.workers.totalTokens, 5);
  assert.equal(scan.usage.byRole.parent.totalTokens, 0);
});

async function indexedUsage(t: TestContext, mode: string) {
  const fixture = await sessionUsage(t, mode);
  const sessions = indexedSessions(t, fixture.state, fixture.index);
  await sessions.rollout("scan-parent", 10);
  return { ...fixture, ...sessions };
}

test("a damaged rollout path cannot select another file or erase other threads", async (t) => {
  const { state, graph, rollout, collect } = await indexedUsage(t, "standard");
  await rollout("child-\ufffd", 90, { parent: "scan-parent" });
  assert.equal((await collect()).totalTokens, 100);
  // Malformed UTF-8 must not open a different, literal U+FFFD filename.
  const bad = Buffer.concat([
    Buffer.from(join(state, "child-")),
    Buffer.from([0xff]),
    Buffer.from(".jsonl"),
  ]);
  graph
    .prepare("UPDATE threads SET rollout_path=CAST(? AS TEXT) WHERE id=?")
    .run(bad, "child-\ufffd");
  const partial = await collect();
  assert.equal(partial.totalTokens, 10);
  assert.equal(partial.coverage, "partial");
  assert.equal(partial.missingThreadCount, 1);
  assert.deepEqual(partial.warnings, ["rollout_unavailable"]);
  graph
    .prepare("UPDATE threads SET rollout_path=? WHERE id=?")
    .run(Buffer.from(join(state, "child-\ufffd.jsonl")), "child-\ufffd");
  assert.deepEqual(await collect(), partial);
});

test("non-text worker identities leave valid usage visible but incomplete", async (t) => {
  const { db, collect } = await indexedUsage(t, "deep");
  db.prepare(
    "INSERT INTO deep_scan_worker_threads(scan_id,worker_id,sdk_thread_id) VALUES(?,?,?)",
  ).run(id, "worker", Buffer.from("invalid"));
  const partial = await collect();
  assert.equal(partial.totalTokens, 10);
  assert.equal(partial.coverage, "partial");
  assert.deepEqual(partial.warnings, ["worker_thread_unavailable"]);
});

test("invalid scan and worker directories cannot claim sessions at replacement paths", async (t) => {
  const { db, state, rollout, collect, graph } = await indexedUsage(t, "deep");
  const other = join(state, "other-\ufffd");
  const damaged = Buffer.concat([
    Buffer.from(join(state, "other-")),
    Buffer.from([0xff]),
  ]);
  const worker = join(state, "worker");
  await rollout("comparison", 90, {
    cwd: join(other, "artifacts", "deep_discovery"),
  });
  await rollout("discovery", 80, { cwd: other });
  await rollout("valid", 20, { cwd: worker });
  const check = async (total: number) => {
    const usage = await collect();
    assert.equal(usage.totalTokens, total);
    assert.equal(usage.coverage, "partial");
    assert.deepEqual(usage.warnings, ["worker_directories_unavailable"]);
  };
  db.prepare(
    `INSERT INTO deep_scan_runs(scan_id,schema_version,workflow_version,status,phase,
    workers,subagents,stop_after_no_new,max_discovery_runs,created_at,updated_at)
    VALUES(?,1,'test','running','discovery',1,0,1,2,'t','t')`,
  ).run(id);
  db.prepare(
    `INSERT INTO deep_scan_workers(id,scan_id,kind,status,prompt_path,
    artifact_dir,attempt,started_at,created_at,updated_at)
    VALUES('worker',?,'discovery','running','prompt',CAST(? AS TEXT),1,'t','t','t')`,
  ).run(id, worker);
  const setDirectory = db.prepare("UPDATE scans SET scan_dir=CAST(? AS TEXT)");
  setDirectory.run(damaged);
  await check(30);
  // A damaged working directory cannot establish the original archive location.
  setDirectory.run(other + ".previous-1");
  graph
    .prepare("UPDATE threads SET cwd=CAST(? AS TEXT) WHERE id='scan-parent'")
    .run(damaged);
  await check(30);
  setDirectory.run(join(state, "scan"));
  for (const path of [damaged, ""]) {
    db.prepare("UPDATE deep_scan_workers SET artifact_dir=CAST(? AS TEXT)").run(
      path,
    );
    await check(10);
  }
});

test("SARIF-only usage does not require a worker directory index", async (t) => {
  const { db, graph, collect } = await indexedUsage(t, "standard");
  db.exec(
    `UPDATE scans SET recipe_json = '{"leadSources":["input.sarif"]}', scan_dir = x'ff'`,
  );
  graph.exec("ALTER TABLE threads DROP COLUMN cwd");
  const usage = await collect();
  assert.equal(usage.coverage, "complete");
  assert.equal(usage.totalTokens, 10);
});

for (const [name, leadSources, phase, validationThreadId, total, count] of [
  ["Standard", undefined, "threat_model", undefined, 10, 1],
  ["SARIF", ["input.sarif"], "discovery", undefined, 50, 2],
  ["Dependencies", ["dependencies"], "threat_model", "current", 105, 5],
  ["Mixed", ["input.sarif", "dependencies"], "threat_model", "current", 105, 5],
] as const) {
  test(`${name} scan starts in the right phase and counts its own review attempts`, async (t) => {
    const {
      state,
      targetPath: repository,
      scanRoot,
      command,
    } = await createWorkbenchFixture(t);
    const scanDir = join(scanRoot, "standard");
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const registration = await command("register-cli-scan", {
      repository,
      scanDir,
      recipeJson: JSON.stringify({
        repository,
        config: {},
        mode: "standard",
        target: { kind: "paths", paths: ["fixture.py"] },
        ...(leadSources ? { leadSources, validationMode: "custom" } : {}),
      }),
    });
    assert.equal(registration.phase, phase);
    const { scanId, contract } = registration;
    const owner = { scanId, threadId: "scan-parent" };
    await command("set-scan-thread", owner);
    const index = join(await dirs.create("lead-usage-"), "state.sqlite");
    t.after(replaceEnvironment({ CODEX_STATE_DB: index }));
    const { graph, rollout } = indexedSessions(
      t,
      state,
      index,
      new Date().toISOString(),
    );
    const review = join(state, "lead-review-" + scanId);
    await rollout("scan-parent", 10);
    await rollout("first", 20, { cwd: review });
    await rollout("current", 30);
    await rollout("validation", 40, { cwd: join(scanDir, "artifacts") });
    await rollout("other-scan", 100, { cwd: join(state, "lead-review-other") });
    await rollout("child", 5, { parent: "first" });
    // An explicit thread can be known before its working directory is indexed.
    if (validationThreadId) {
      const partial = await command("read-scan-usage", {
        ...owner,
        validationThreadId: ["unindexed", validationThreadId],
      });
      assert.equal(partial.coverage, "partial");
      assert.ok(partial.coverageScope.includes("thread:unindexed"));
      assert.equal(partial.totalTokens, total);
      graph
        .prepare("UPDATE threads SET cwd=? WHERE id=?")
        .run(review, validationThreadId);
    }
    const live = await command("read-scan-usage", {
      ...owner,
      validationThreadId,
    });
    await writeJson(join(scanDir, "findings.json"), { findings: [] });
    await writeJson(join(scanDir, "scan-manifest.json"), {
      scan: {
        target: { kind: contract.target.allowedKinds[0] },
        mode: "scoped_path",
        scope: { includePaths: ["fixture.py"], excludePaths: [] },
        reviewState: { surfaces: [], deferred: [] },
      },
    });
    // An explicit validator is a parent even when its directory is indexed.
    assert.equal(live.byRole.parent.totalTokens, validationThreadId ? 40 : 10);
    const { scan } = await command("complete-scan", { scanId });
    for (const usage of [live, scan.usage]) {
      assert.equal(usage.coverage, "complete");
      assert.equal(usage.totalTokens, total);
      assert.equal(usage.threadCount, count);
    }
  });
}

for (const mode of ["standard", "deep"]) {
  test(`${mode} reconciles cumulative session receipts with indexed turns`, async (t) => {
    const { db, collect, receipt, rollout } = await indexedUsage(t, mode);
    await rollout("review", 20);
    await rollout("child", 5, { parent: "review" });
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

test("an excluded fork cannot clear missing session coverage on retry", async (t) => {
  const { collect, receipt, rollout } = await indexedUsage(t, "standard");
  await receipt("review", "review", null);
  const initial = await collect();
  assert.equal(initial.coverage, "partial");
  await rollout("review", 90, {
    parent: "scan-parent",
    at: "2026-05-01T00:00:00Z",
  });
  const fresh = await collect();
  assert.deepEqual(fresh.coverageScope, ["thread:scan-parent"]);
  const { usage } = mergeScanUsageFields({ usage: initial }, { usage: fresh });
  assert.equal(usage.totalTokens, 10);
  assert.equal(usage.coverage, "partial");
  assert.ok(usage.warnings.includes("usage_scope_incomplete"));
});

test("receipts without an index only reopen coverage for new usage", async (t) => {
  const { collect, receipt } = await sessionUsage(t, "standard");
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
  const state = await dirs.create("worker-cwd-");
  const graph = join(state, "state.sqlite");
  const db = openSessionIndex(t, graph);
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
    await writeJsonLine(file, {
      type: "session_meta",
      payload: { id, timestamp: begin },
    });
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
