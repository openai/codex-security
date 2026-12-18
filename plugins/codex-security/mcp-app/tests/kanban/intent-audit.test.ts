import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import {
  copyFile,
  cp,
  mkdir,
  mkdtemp,
  realpath,
  rm,
  appendFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { z } from "zod";
import { openLocalBoard } from "../../src/kanban/index.ts";
import { startStandalone } from "../../src/kanban/standalone.ts";
import {
  inspectIntentAudit,
  runIntentAudit,
  type IntentAuditResult,
} from "../../src/kanban/intent-audit/index.ts";
import {
  callers,
  pin,
  readFixture,
} from "../../src/kanban/intent-audit/fixture.ts";
import { replay } from "../../src/kanban/intent-audit/replay.ts";
import { buildServer } from "../build-server.ts";

const pluginRoot = fileURLToPath(new URL("../../../", import.meta.url));
async function temporary(t: TestContext) {
  const dir = await realpath(await mkdtemp(join(tmpdir(), "photo-lab-")));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test("the same customer and order produce different returns at the two terminals", async () => {
  const { dir } = await readFixture(pluginRoot);
  const [{ desk }, { kiosk }] = await Promise.all(
    callers.map((p) => import(pathToFileURL(join(dir, p)).href)),
  );
  const orders = new Map([
    [72, { number: 72, customer: "Bea", pickupCode: "sample" }],
  ]);
  const args = [orders, { customer: "Ari" }, 72];
  assert.equal(desk(...args), null);
  assert.deepEqual(kiosk(...args), { number: 72, code: "sample" });
  assert.equal(kiosk(orders, null, 72), null);
});

test("an installed replay reconciles the full inventory with a durable, inspectable review graph", async (t) => {
  const root = await temporary(t),
    install = join(root, "plugin");
  const sample = "examples/intent-audit/fixture";
  await cp(join(pluginRoot, sample), join(install, sample), {
    recursive: true,
  });
  await mkdir(join(install, "mcp"));
  const bin = join(install, "mcp", "intent-audit.cjs");
  await copyFile(
    new URL("../../.preview/mcp/intent-audit.cjs", import.meta.url),
    bin,
  );
  const cli = (...args: string[]) =>
    promisify(execFile)(
      process.execPath,
      [bin, "--data", join(root, "data"), ...args],
      {
        cwd: root,
        env: { PATH: "", NODE_PATH: "" },
        signal: t.signal,
      },
    );
  const run = async (...args: string[]): Promise<IntentAuditResult> =>
    JSON.parse((await cli(...args, "--json")).stdout);

  const seed = await run("--seed-only"),
    resume = ["--board", seed.boardId];
  assert.equal(seed.tickets.length, 1);
  assert.deepEqual(
    seed.inventory.map((u) => u.reviewedBy),
    [null, null, null, null],
  );
  const viewer = await startStandalone({
    data: join(root, "data"),
    token: "local-test",
    listen: "127.0.0.1:0",
  });
  let result: IntentAuditResult;
  try {
    result = await run(...resume);
    const board = await fetch(viewer.url + "/boards/" + result.boardId, {
      headers: { Authorization: "Bearer local-test" },
      signal: t.signal,
    });
    assert.equal(board.status, 200);
    assert.match(await board.text(), /What can another customer redeem/);
  } finally {
    await viewer.close();
  }
  assert.equal(result.complete, true);
  assert.equal(result.snapshot, pin);
  assert.deepEqual(
    result.inventory.map((u) => [u.subject, u.reviewedBy?.revision]),
    [
      ["pickup policy", 2],
      ["desk", 2],
      ["kiosk", 2],
      ["pickupLabel", 2],
    ],
  );
  const records = result.tickets.map((t) => t.receipt!);
  const belief = records.find((r) => r.body.kind === "belief")!,
    assessments = records.filter((r) => r.body.kind === "assessment");
  assert.equal(belief.publication.id, seed.tickets[0].id);
  assert.equal(assessments.length, 2);
  for (const a of assessments) assert.deepEqual(a.inputs, [belief.publication]);
  const validation = records.find((r) => r.body.kind === "validation")!;
  assert.deepEqual(
    new Set(validation.inputs),
    new Set([belief, ...assessments].map((r) => r.publication)),
  );
  assert.deepEqual(await run(...resume, "--inspect"), result);
  assert.deepEqual(await run(...resume), result);
  const summary = (await cli(...resume, "--inspect")).stdout;
  assert.match(summary, /scripted replay/);
  assert.match(summary, /REJECTED · src\/desk/);
  assert.match(summary, /CONFIRMED · src\/kiosk/);
  await appendFile(join(install, sample, "src/desk.mjs"), "\n// changed\n");
  await assert.rejects(run(...resume), /source changed/);
});

test("an invented citation earns no coverage. Resume retains the sibling publication", async (t) => {
  const connection = openLocalBoard({ dataDir: await temporary(t) });
  try {
    const ctx = { pluginRoot, connection, signal: t.signal };
    const { boardId } = await runIntentAudit({
      ...ctx,
      mode: "offline",
      seedOnly: true,
    });
    await assert.rejects(
      runIntentAudit({
        ...ctx,
        boardId,
        mode: "offline",
        executor: {
          async review(req) {
            const response = await replay.review(req);
            if (!req.prompt.startsWith("Challenge · src/kiosk"))
              return response;
            const raw = JSON.parse(response.finalResponse);
            raw.evidence[0].quote = "made up";
            return { finalResponse: JSON.stringify(raw) };
          },
        },
      }),
      /verbatim quote/,
    );
    const partial = await inspectIntentAudit({ ...ctx, boardId });
    assert.equal(partial.complete, false);
    const [_, desk, kiosk] = partial.inventory;
    assert.ok(desk.reviewedBy);
    assert.equal(kiosk.reviewedBy, null);
    assert.equal(partial.tickets.filter((t) => t.receipt).length, 2);
    const done = await runIntentAudit({ ...ctx, boardId, mode: "offline" });
    assert.equal(done.complete, true);
    assert.deepEqual(done.inventory[1], desk);
    assert.equal(done.inventory[2].reviewedBy?.revision, 3);
  } finally {
    connection.close();
  }
});

test(
  "live MCP binds its target, enforces parent permissions and never substitutes scripted results",
  { timeout: 60_000 },
  async (t) => {
    const dir = await temporary(t),
      server = join(dir, "server.cjs"),
      state = join(dir, "state");
    await buildServer(server);
    const client = new Client({ name: "demo-test", version: "1" });
    await client.connect(
      new StdioClientTransport({
        command: process.execPath,
        args: [server],
        cwd: dir,
        env: {
          CODEX_SECURITY_PLUGIN_ROOT: pluginRoot,
          CODEX_SECURITY_STATE_DIR: state,
          CODEX_HOME: dir,
          CODEX_CLI_PATH: join(dir, "missing-codex"),
        },
      }),
    );
    const context = (path?: object) => ({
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
              ...(path ? [{ path, access: "deny" }] : []),
            ],
          },
        },
      },
    });
    const call = (
      args: Record<string, unknown>,
      _meta?: ReturnType<typeof context>,
    ) =>
      client.callTool(
        {
          name: "run_codex_security_example_audit",
          arguments: args,
          _meta,
        },
        undefined,
        { signal: t.signal },
      );
    try {
      assert.equal((await call({ seedOnly: true })).isError, true);
      assert.equal(
        (await call({ seedOnly: true, targetPath: dir }, context())).isError,
        true,
      );
      const fixture = (await readFixture(pluginRoot)).dir;
      for (const denied of [
        { type: "path", path: join(fixture, callers[0]) },
        { type: "glob_pattern", pattern: join(fixture, "**", "kiosk.mjs") },
      ]) {
        const res = await call({ seedOnly: true }, context(denied));
        assert.equal(res.isError, true);
        assert.match(JSON.stringify(res.content), /parent sandbox/);
      }
      const seed = await call(
        { seedOnly: true },
        context({ type: "path", path: state }),
      );
      assert.ok(!seed.isError, JSON.stringify(seed.content));
      const savedBoard = z.object({ boardId: z.string() });
      const { boardId } = savedBoard.parse(seed.structuredContent);
      const failure = await call({ boardId }, context());
      assert.equal(failure.isError, true);
      assert.deepEqual(savedBoard.parse(failure.structuredContent), {
        boardId,
      });

      const connection = openLocalBoard({ dataDir: join(state, "kanban") });
      try {
        const saved = await inspectIntentAudit({
          pluginRoot,
          connection,
          boardId,
        });
        assert.equal(saved.complete, false);
        assert.equal(saved.mode, "live");
        assert.ok(saved.inventory.every((u) => !u.reviewedBy));
      } finally {
        connection.close();
      }
    } finally {
      await client.close();
    }
  },
);
