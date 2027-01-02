import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdtemp,
  realpath,
  mkdir,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { StructuredReviewRequest } from "../../src/kanban/review-executor.ts";
import { openBindings } from "../../src/kanban/thorough/bindings.ts";
import { inventory, start } from "../../src/kanban/thorough/engine.ts";
import type { page, summary } from "../../src/kanban/thorough/presentation.ts";
import type { PoolResult } from "../../src/kanban/thorough/pool.ts";
import { openLocalBoard, newId } from "../../src/kanban/index.ts";
import { toolsFor } from "../../src/server/tool-annotations.ts";
import { importModule } from "../import-module.ts";

// Use the real tool handlers, Git inventory, board and evidence validators.
// Only model responses and the injected storage fault are mocked.
const pluginRoot = fileURLToPath(new URL("../../../", import.meta.url));
const api = await importModule({
  stdin: {
    resolveDir: join(pluginRoot, "mcp-app/src"),
    contents: `
  export {registerThoroughTools} from "./kanban/thorough/mcp.ts";
  export {Store} from "./kanban/store.ts";
  export {CodexSdkWorkerExecutor} from "./deep-scan/executor.ts";
  export {DeepScanNonRetryableError} from "./deep-scan/errors.ts";
`,
  },
});
const code = "export const limit = 3;\n";
const metadata = (deny?: string) => ({
  "codex/sandbox-state-meta": {
    permissionProfile: {
      type: "managed",
      file_system: {
        type: "restricted",
        entries: [
          {
            path: { type: "special", value: { kind: "root" } },
            access: "read",
          },
          ...(deny
            ? [{ path: { type: "path", path: deny }, access: "deny" }]
            : []),
        ],
      },
    },
  },
});

async function fixture(t: TestContext) {
  const root = await mkdtemp(join(await realpath(tmpdir()), "thorough-tools-"));
  const repo = join(root, "repo"),
    state = join(root, "state"),
    sessions: [Client, McpServer][] = [];
  const saved = process.env.CODEX_SECURITY_STATE_DIR;
  process.env.CODEX_SECURITY_STATE_DIR = state;
  t.after(async () => {
    if (saved === undefined) delete process.env.CODEX_SECURITY_STATE_DIR;
    else process.env.CODEX_SECURITY_STATE_DIR = saved;
    for (const [client, server] of sessions) {
      await client.close();
      await server.close();
    }
    await rm(root, { recursive: true, force: true });
  });
  const git = (...args: string[]) =>
    execFileSync(
      "git",
      [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.autocrlf=false",
        ...args,
      ],
      {
        cwd: repo,
        windowsHide: true,
        encoding: "utf8",
        env: {
          ...process.env,
          GIT_CONFIG_GLOBAL: "/dev/null",
          GIT_CONFIG_NOSYSTEM: "1",
        },
      },
    ).trim();
  await mkdir(repo);
  git("init", "--quiet");
  for (const path of ["one.js", "two.js", "three.js"])
    await writeFile(join(repo, path), code);
  git("add", ".");
  git("commit", "-qm", "Initial tree");
  const session = async (signal: AbortSignal = t.signal, delegated = false) => {
    const server = new McpServer({ name: "parent", version: "1" });
    api.registerThoroughTools(toolsFor(server, "model"), {
      pluginRoot,
      hostSignal: signal,
      isSubagent: () => delegated,
      modelSettings: () => ({}),
    });
    const client = new Client({ name: "host", version: "1" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    sessions.push([client, server]);
    await server.connect(a);
    await client.connect(b);
    const raw = (
      action: string,
      args: Record<string, unknown>,
      _meta: Record<string, unknown> = metadata(),
    ) =>
      client.callTool({
        name: action + "_codex_security_thorough_scan",
        arguments: args,
        _meta,
      });
    const checked = async (...args: Parameters<typeof raw>) => {
      const result = await raw(...args);
      const [{ text }] = result.content as { text: string }[];
      if (result.isError) throw new Error(text);
      assert.ok(result.structuredContent);
      const data = result.structuredContent as ReturnType<typeof summary> &
        Partial<ReturnType<typeof page> & PoolResult> & {
          storePath: string;
        };
      assert.match(
        text,
        new RegExp(
          `^Coverage is ${data.complete ? "complete" : "incomplete"}\\. Reviewed ${data.totals.reviewed} of ${data.totals.files} files?\\b`,
        ),
      );
      assert.ok(text.includes(data.boardId) && text.includes(data.plan.commit));
      assert.equal(data.storePath, join(state, "kanban"));
      assert.equal(data.findingCountUnit, "reportable_candidate");
      if (data.view === "files" && !data.offset)
        assert.match(text, /- "one\.js" · /);
      return data;
    };
    return Object.assign(checked, { raw });
  };
  return {
    session,
    git,
    repo,
    storeDir: join(state, "kanban"),
    plan: { repo, ref: "HEAD", requestId: newId() },
  };
}

test("only a parent session can manage a scan or retrieve stored results", async (t) => {
  const f = await fixture(t);
  const parent = await f.session();
  const child = await f.session(t.signal, true);
  const { boardId } = await parent("plan", f.plan);
  await assert.rejects(child("plan", f.plan), /parent session/);
  await assert.rejects(
    child("run", { boardId, maxReviews: 1 }),
    /parent session/,
  );
  await assert.rejects(child("get", { boardId }), /parent session/);
});

async function review(
  { prompt, workingDirectory }: StructuredReviewRequest,
  { legacy = false } = {},
) {
  const { file } = JSON.parse(prompt.split("\n").at(-1)!);
  const path = file?.path ?? "one.js";
  const bytes = await readFile(join(workingDirectory, "source", path));
  const assessment = "The limit is constant at this boundary.";
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  return {
    delivery: [{ startByte: 0, endByte: bytes.length, sha256 }],
    finalResponse: JSON.stringify(
      file
        ? {
            path,
            blob: file.oid,
            sha256,
            assessment,
            ranges: [{ start: 1, end: 1, sha256, assessment }],
            functions: [],
            assumptions: legacy ? undefined : [],
            suspicions: [],
            deferred: [],
          }
        : {
            markdown: assessment,
            evidence: [
              { path, start: 1, end: 1, quote: bytes.toString().trim() },
            ],
          },
    ),
  };
}

test("Plan, Get and Run reopen a legacy board without claiming its assumptions were checked", async (t) => {
  const { session, storeDir, plan } = await fixture(t);
  const inv = await inventory({
    repo: plan.repo,
    commit: plan.ref,
    assumptionPolicy: null,
  });
  const c = openLocalBoard({ dataDir: storeDir });
  const bindings = openBindings(storeDir);
  let boardId: string;
  try {
    assert.ok(!Object.hasOwn(inv.plan, "assumptionPolicy"));
    const input = JSON.stringify([plan.repo, plan.ref, null, null]);
    const { runId } = bindings.reserve(plan.requestId, input, inv.plan);
    ({ boardId } = await start(c, inv, { runId }));
    bindings.bind(plan.requestId, boardId);
  } finally {
    bindings.close();
    c.close();
    await inv.dispose();
  }

  t.mock.method(
    api.CodexSdkWorkerExecutor.prototype,
    "review",
    (q: StructuredReviewRequest) => {
      assert.ok(!Object.hasOwn(q.schema.properties as object, "assumptions"));
      return review(q, { legacy: true });
    },
  );
  const first = await session();
  assert.equal((await first("plan", plan)).boardId, boardId);
  const part = await first("run", { boardId, maxReviews: 2 });
  assert.equal(part.totals.reviewed, 1);
  const next = await session();
  assert.deepEqual((await next("get", { boardId })).totals, part.totals);
  const final = await next("run", { boardId, maxReviews: 2 });
  assert.equal(final.complete, true);
  assert.equal(final.challenges, null);
  assert.equal(final.unresolvedChallenges, null);
  assert.deepEqual(final.plan, inv.plan);

  const fresh = await next("plan", { ...plan, requestId: newId() });
  assert.equal(fresh.plan.assumptionPolicy, "challenge-v1");
  assert.notEqual(fresh.plan.digest, inv.plan.digest);
  assert.equal(fresh.challenges, 0);
});

test("repeating an interrupted Plan repairs one board at its original commit", async (t) => {
  const { session, git, repo, plan, storeDir } = await fixture(t);
  const pinned = git("rev-parse", "HEAD");
  const first = await session();
  const dispatch = api.Store.prototype.dispatch;
  const fault = t.mock.method(
    api.Store.prototype,
    "dispatch",
    function (this: unknown, op: string, body: unknown) {
      if (op === "create-batch") throw new Error("interrupted seeding");
      return dispatch.call(this, op, body);
    },
  );
  await assert.rejects(first("plan", plan), /interrupted seeding/);
  fault.mock.restore();
  await writeFile(join(repo, "four.js"), code);
  git("add", ".");
  git("commit", "-qm", "Move branch");
  const call = await session();
  const result = await call("plan", plan);
  assert.equal(result.plan.commit, pinned);
  assert.equal(result.totals.pending, 3);
  assert.deepEqual(await call("plan", plan), result);
  await assert.rejects(
    call("plan", { ...plan, scope: ["one.js"] }),
    /different scan inputs/,
  );
  const db = openLocalBoard({ dataDir: storeDir });
  try {
    assert.deepEqual(
      (await db.call("boards", {})).map((b) => b.id),
      [result.boardId],
    );
    const original = await db.call("board", { board_id: result.boardId });
    const copy = await db.call("board-save", {
      request_id: newId(),
      board: { ...original, id: undefined, revision: undefined },
    });
    await assert.rejects(
      call("run", { boardId: copy.id, maxReviews: 1 }),
      /No Thorough scan/,
    );
  } finally {
    db.close();
  }
});

test(
  "the budget counts failed attempts, resumes across coordinators and never overruns parallelism",
  { timeout: 30_000 },
  async (t) => {
    const { session, plan } = await fixture(t);
    const call = await session();
    const pair = Promise.withResolvers<void>();
    let active = 0,
      peak = 0,
      turns = 0;
    t.mock.method(
      api.CodexSdkWorkerExecutor.prototype,
      "review",
      async (q: StructuredReviewRequest) => {
        if (++turns === 1) return { finalResponse: "missing evidence" };
        peak = Math.max(peak, ++active);
        try {
          if (turns >= 3) {
            if (active === 2) pair.resolve();
            await pair.promise;
          }
          return await review(q);
        } finally {
          active--;
        }
      },
    );
    const { boardId } = await call("plan", plan);
    const first = await call("get", { boardId, limit: 1 });
    assert.equal(first.threatModelGap?.status, "pending");
    assert.deepEqual(first.items, [
      { kind: "threatModel", ...first.threatModelGap },
    ]);
    assert.equal(first.nextOffset, 1);
    assert.equal(turns, 0);
    const initial = await call("run", {
      boardId,
      maxReviews: 2,
      concurrency: 5,
    });
    assert.equal(initial.threatModelGap, undefined);
    assert.deepEqual(initial.budget, {
      maxReviews: 2,
      attempted: 2,
      failed: 1,
      finished: 1,
    });
    await assert.rejects(
      call("get", { boardId, atCursor: first.cursor }),
      /board changed/,
    );

    const resume = await session();
    const part = await resume("run", {
      boardId,
      maxReviews: 2,
      concurrency: 2,
    });
    assert.equal(part.totals.reviewed, 2);
    assert.equal(peak, 2);
    assert.equal(turns, 4);
    const done = await resume("run", {
      boardId,
      maxReviews: 100,
      concurrency: 1_000_000,
    });
    assert.equal(done.budget?.attempted, 1);
    assert.equal(done.complete, true);
    assert.deepEqual((await call("get", { boardId })).items, []);
    assert.equal(turns, 5);
  },
);

test(
  "a refusal returns the held ticket, settled budget and checked progress",
  { timeout: 30_000 },
  async (t) => {
    const { plan, session } = await fixture(t),
      call = await session();
    const { boardId } = await call("plan", plan);
    const executor = api.CodexSdkWorkerExecutor.prototype;
    const initial = t.mock.method(executor, "review", review);
    const before = await call("run", {
      boardId,
      maxReviews: 2,
      concurrency: 1,
    });
    assert.equal(before.totals.reviewed, 1);
    initial.mock.restore();

    const provider = "The provider declined this review.\nRequest fixture-3";
    let declinedPath: string | undefined;
    const both = Promise.withResolvers<void>();
    const model = t.mock.method(
      executor,
      "review",
      async (q: StructuredReviewRequest) => {
        assert.ok(q.sourcePath);
        if (!declinedPath) {
          declinedPath = q.sourcePath;
          await both.promise;
          throw new api.DeepScanNonRetryableError(provider);
        }
        await new Promise((resolve) => {
          q.signal.addEventListener("abort", resolve, { once: true });
          both.resolve();
        });
        throw q.signal.reason;
      },
    );
    const result = await call.raw("run", {
      boardId,
      maxReviews: 9,
      concurrency: 2,
    });
    assert.equal(model.mock.callCount(), 2);
    assert.equal(result.isError, true);
    const after = await call("get", { boardId, view: "gaps" });
    const held = after.items?.find(
      (x) => typeof x !== "string" && "path" in x && x.path === declinedPath,
    );
    assert.ok(
      held &&
        typeof held !== "string" &&
        "ticketId" in held &&
        held.ticketId &&
        "reason" in held,
    );
    assert.equal(held.reason, "Needs attention");
    const data = result.structuredContent as typeof before;
    assert.equal(data.boardId, boardId);
    assert.equal(data.cursor, after.cursor);
    assert.ok(data.cursor > before.cursor);
    assert.deepEqual(data.totals, after.totals);
    assert.deepEqual(data.interruption, {
      ticketId: held.ticketId,
      message: provider,
    });
    assert.deepEqual(data.budget, {
      maxReviews: 9,
      attempted: 2,
      finished: 0,
      failed: 1,
      cancelled: 1,
    });
    const [{ text }] = result.content as { text: string }[];
    for (const part of [
      provider,
      boardId,
      held.ticketId,
      "Reviewed 1 of 3 files",
      "Used 2 of 9",
      "view=gaps",
    ])
      assert.ok(text.includes(part), part);
  },
);

test("a second failure checking coverage preserves the preflight diagnostic", async (t) => {
  const { session, plan, storeDir } = await fixture(t),
    call = await session();
  const { boardId } = await call("plan", plan);
  let unavailable = false;
  const provider = "Provider unavailable",
    storage = "Board read failed";
  t.mock.method(
    api.CodexSdkWorkerExecutor.prototype,
    "prepareParentTurn",
    async () => {
      unavailable = true;
      throw new Error(provider);
    },
  );
  const dispatch = api.Store.prototype.dispatch;
  t.mock.method(
    api.Store.prototype,
    "dispatch",
    function (this: unknown, op: string, body: unknown) {
      if (unavailable) throw new Error(storage);
      return dispatch.call(this, op, body);
    },
  );
  const result = await call.raw("run", { boardId, maxReviews: 1 });
  assert.equal(result.isError, true);
  assert.deepEqual(result.structuredContent, {
    boardId,
    storePath: storeDir,
    coverageError: storage,
    interruption: { message: provider },
    budget: { maxReviews: 1, attempted: 0, failed: 0, finished: 0 },
  });
  const [{ text }] = result.content as { text: string }[];
  for (const part of [storage, provider, boardId])
    assert.ok(text.includes(part));
});

test("cached coverage requires current permission to read the original paths", async (t) => {
  const { session, plan, repo } = await fixture(t);
  const call = await session();
  await assert.rejects(
    call("plan", plan, {}),
    /trusted parent sandbox metadata/,
  );
  const { boardId } = await call("plan", plan);
  const args = { boardId, view: "files" };
  assert.equal((await call("get", args)).total, 3);
  const denied = metadata(join(repo, "one.js"));
  await assert.rejects(
    call("get", args, denied),
    /denied|saved Thorough scan plan/,
  );
  await assert.rejects(
    call("run", { boardId, maxReviews: 1 }, denied),
    /denied|saved Thorough scan plan/,
  );
});

test(
  "progress polling and host cancellation coexist with an active review",
  { timeout: 30_000 },
  async (t) => {
    const { session, plan } = await fixture(t);
    const host = new AbortController(),
      started = Promise.withResolvers<void>();
    const call = await session(host.signal),
      poll = await session();
    const model = t.mock.method(
      api.CodexSdkWorkerExecutor.prototype,
      "review",
      async (q: StructuredReviewRequest) => {
        started.resolve();
        await new Promise((resolve) =>
          q.signal.addEventListener("abort", resolve, { once: true }),
        );
        return review(q);
      },
    );
    const { boardId } = await call("plan", plan);
    const running = call("run", { boardId, maxReviews: 10, concurrency: 3 });
    const outcome = assert.rejects(running, /host stopped/);
    await started.promise;
    try {
      assert.equal((await poll("get", { boardId })).totals.pending, 3);
    } finally {
      host.abort(new Error("host stopped"));
      await outcome;
    }
    assert.equal(model.mock.callCount(), 1);
    model.mock.mockImplementation(review);
    const resumed = await poll("run", { boardId, maxReviews: 4 });
    assert.equal(resumed.complete, true);
  },
);

test("one more attempt takes the waiting question before the next file", async (t) => {
  const { session, plan } = await fixture(t);
  const question = "Does the caller reject counts above the limit?";
  const reason = "None of the three files imports this constant.";
  t.mock.method(
    api.CodexSdkWorkerExecutor.prototype,
    "review",
    async (q: StructuredReviewRequest) => {
      const { challenge } = JSON.parse(q.prompt.split("\n").at(-1)!);
      if (challenge)
        return {
          finalResponse: JSON.stringify({
            challengeId: challenge.id,
            status: "deferred",
            reasoning: reason,
            evidence: [],
            suspicion: null,
          }),
        };
      const reply = await review(q);
      if (q.sourcePath === "one.js") {
        const report = JSON.parse(reply.finalResponse);
        report.assumptions.push({
          status: "open",
          condition: "A caller must enforce the exported limit.",
          consequence: "Defining the constant alone leaves counts unbounded.",
          at: { path: "one.js", start: 1, end: 1, quote: code.trim() },
          question,
        });
        reply.finalResponse = JSON.stringify(report);
      }
      return reply;
    },
  );
  const call = await session();
  const { boardId } = await call("plan", plan);
  const first = await call("run", { boardId, maxReviews: 2 });
  assert.equal(first.totals.reviewed, 1);
  assert.equal(first.challengeTotals?.pending, 1);

  const resume = await session();
  const next = await resume("run", { boardId, maxReviews: 1 });
  assert.deepEqual(next.totals, first.totals);
  assert.equal(next.challengeTotals?.deferred, 1);
  const all = await call("get", { boardId, view: "challenges" });
  const row = all.items?.[0];
  assert.ok(
    row && typeof row !== "string" && "question" in row && row.ticketId,
  );
  assert.equal(row.question, question);
  assert.equal(row.reason, reason);
  const gaps = await call("get", { boardId, limit: 1, atCursor: all.cursor });
  assert.deepEqual(gaps.items, [{ kind: "challenge", ...row }]);
  assert.equal(gaps.nextOffset, 1);

  const final = await resume("run", { boardId, maxReviews: 2 });
  assert.equal(final.fileReviewComplete, true);
  assert.equal(final.complete, false);
  assert.equal(final.unresolvedChallenges, 1);
  assert.equal(final.unresolvedCandidates, 0);
});
