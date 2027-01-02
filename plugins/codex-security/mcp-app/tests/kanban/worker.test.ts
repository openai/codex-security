import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  mkdtemp,
  mkdir,
  readFile,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { Client, KanbanError } from "../../src/kanban/client.ts";
import type { Claim, Request } from "../../src/kanban/types.ts";
import { parseAgent } from "../../src/kanban/worker/agent.ts";
import { commands } from "../../src/kanban/worker/commands.ts";
import { openRegular, pin } from "../../src/kanban/worker/files.ts";
import { task } from "../../src/kanban/worker/inputs.ts";
import { sandboxArgs, seccomp } from "../../src/kanban/worker/isolation.ts";
import { workerOptions } from "../../src/kanban/worker/options.ts";
import {
  CodexEvents,
  nextRateDelay,
  terminalRateLimit,
} from "../../src/kanban/worker/progress.ts";
import { Session } from "../../src/kanban/worker/session.ts";
import { readVerdict } from "../../src/kanban/worker/verify.ts";
import { codexArgs } from "../../src/kanban/worker/codex.ts";

async function temp(t: TestContext) {
  const dir = await mkdtemp(join(tmpdir(), "worker-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}
const claim: Claim = {
  id: "lease",
  deadline: new Date(0).toISOString(),
  isolated: true,
  board: {
    id: "board",
    revision: 1,
    name: "test",
    stages: [
      { name: "check" },
      {
        name: "private",
        confidential: true,
        prompt: "private task",
        verifier: "private rule",
      },
      { name: "done", final: true },
    ],
  },
  ticket: {
    id: "self",
    revision: 1,
    board_id: "board",
    title: "test",
    assignment: "review",
    stage: "check",
    status: "running",
    closed: false,
  },
};
function setup(
  t: TestContext,
  rpc: (op: string, q: Request) => unknown = () => ({}),
) {
  const opts = workerOptions(["--board", "board", "--poll", "1ms"], {}),
    client = new Client(opts.url);
  t.mock.method(client, "call", async (op: string, req: unknown) =>
    rpc(op, typeof req === "string" ? JSON.parse(req) : (req as Request)),
  );
  return new Session(
    {
      client,
      opts,
      supervisor: { entrypoint: "unused", tini: "unused", lock: 0 },
    },
    structuredClone(claim),
    t.signal,
  );
}

test("worker settings distinguish an exact operator resume from a credentialed claim", async (t) => {
  const get = (...args: string[]) =>
    workerOptions(["--board", "board", ...args], {});
  assert.throws(() => get("--resume-revision", "1"), /requires/);
  assert.throws(() => get("--stall-timeout=-1s"), /negative/);
  assert.throws(() => get("--rate-limit-backoff", "16m"), /15m/);
  const options = get(
    "--resume-revision=2",
    "--ticket=id",
    "-once",
    "-model",
    "test",
    "-poll=1m.5s",
    "--hold-on-error=(?i)failed",
  );
  assert.ok(options.hold?.test("FAILED"));
  assert.ok(
    get("--hold-on-error=(?i:status) [[:digit:]]+").hold?.test(
      "HTTP STATUS 401",
    ),
  );
  assert.throws(() => get("--hold-on-error=(?=failure)"));
  assert.throws(() => get("--hold-on-error=["));
  assert.equal(
    get("--hold-on-error=^(a+)+b$").hold?.test("a".repeat(32_768)),
    false,
  );
  assert.equal(options.poll, 60500);
  assert.equal(options.verifierModel, "test");
  if (process.platform === "win32") return;
  const dir = await temp(t),
    file = join(dir, "credential"),
    id = "a".repeat(32);
  const c = {
    version: 1,
    worker_url: "http://127.0.0.1/worker",
    board_id: id,
    grant_id: id,
    expires_at: "2070-01-01",
    secret: "kb1_" + "a".repeat(64),
  };
  await writeFile(file, JSON.stringify(c), { mode: 0o600 });
  const args = ["--credential-file", file];
  assert.equal(workerOptions(args, {}).token, c.secret);
  assert.throws(() => get(...args), /must match/);
  assert.throws(
    () => workerOptions([...args, "--resume-revision=2"], {}),
    /operator/,
  );
});

test("only meaningful JSONL labels are progress; failures stay out of heartbeats", () => {
  const events: string[] = [],
    errors: string[] = [];
  const input = new CodexEvents(
    (s) => events.push(s),
    (s) => errors.push(s),
  );
  for (const part of [
    "not json\nx",
    "a".repeat(256 * 1024),
    '\n{"type":"turn.',
    'started"}\n',
    '{"type":"error","message":"retrying"}\n',
    "null\n",
    '{"type":"item.completed","item":{"type":"command_execution","command":"private"}}\n',
  ])
    input.write(Buffer.from(part));
  assert.deepEqual(events, ["turn started", "command completed"]);
  assert.deepEqual(errors, ["retrying\n"]);
  assert.ok(terminalRateLimit("error: 429\ntokens used\n12\nexit status 1"));
  assert.equal(terminalRateLimit("status 429\nfatal: disk full"), false);
  assert.equal(nextRateDelay(500, 0), 500);
  assert.equal(nextRateDelay(500, 800_000), 900_000);
});

test("agent commands retain claim ownership and withhold confidential prompts and mappings", async (t) => {
  const seen: [string, Request][] = [];
  const dir = await temp(t);
  const s = setup(t, (op, q) => {
    seen.push([op, q]);
    return op === "finish"
      ? { ticket: s.claim.ticket, created: { "@child": "private-id" } }
      : {};
  });
  const dispatch = commands(s, dir, dir);
  const run = async (...args: string[]) =>
    dispatch(await parseAgent(args, dir));
  const stage = JSON.parse(await run("stage", "private"));
  assert.deepEqual(stage, { name: "private", confidential: true });
  const file = join(dir, "assignment");
  await writeFile(file, "task");
  const proposal = [
    "prepare",
    "--ref=@a",
    "--title=Check",
    "--assignment",
    file,
  ];
  await assert.rejects(run(...proposal, "--stage=private"), /private verifier/);
  await run("show", "another");
  assert.equal(seen[0][0], "agent-show");
  assert.equal(seen[0][1].search, "another");
  assert.equal(seen[0][1].ticket_id, "self");
  await run(...proposal, "--stage=check");
  await run("discard", "@a");
  await run(...proposal, "--stage=check");
  const receipt = await run(
    "finish",
    "--stage=done",
    "--report",
    file,
    "--link=.,supports,@a",
  );
  assert.match(receipt, /created 1 tickets/);
  assert.doesNotMatch(receipt, /private-id/);
  assert.equal(seen.at(-1)?.[1].links?.[0].source, "self");
  await assert.rejects(run("discard", "@a"), /ended/);
});

test("lease loss fences a pending Finish, except for a lost successful receipt", async (t) => {
  for (const [state, pending, revoked] of [
    ["stopped", true, true],
    ["expired", true, true],
    ["finished", true, false],
    ["finished", false, true],
  ] as const) {
    const s = setup(t, () => {
      throw new KanbanError(409, "inactive", 0, state);
    });
    s.pending = pending;
    await s.renew();
    assert.equal(s.signal.aborted, revoked);
    assert.equal(s.stale, revoked);
  }
});

test("lost Finish followed by auth failure is never recast as an execution failure", async (t) => {
  const dir = await temp(t),
    reqs: Request[] = [];
  const s = setup(t, (op, q) => {
    assert.equal(op, "finish");
    reqs.push(q);
    if (reqs.length === 1) throw new Error("connection lost");
    throw new KanbanError(401, "grant revoked");
  });
  const report = join(dir, "report");
  await writeFile(report, "done");
  await assert.rejects(
    commands(
      s,
      dir,
      dir,
    )(await parseAgent(["finish", "--stage=done", "--report", report], dir)),
    /grant revoked/,
  );
  assert.deepEqual(reqs[0], reqs[1]);
  assert.ok(reqs[0].request_id);
  assert.ok(s.abandoned && s.signal.aborted && !s.committed);
});

test("index large handoffs on disk and show only a confidential dependency's output", async (t) => {
  const dir = await temp(t),
    s = setup(t);
  s.claim.ticket.assignment = "文".repeat(10_000); // measured in bytes
  s.claim.inputs = [
    {
      ...claim.ticket,
      id: "private-id",
      assignment: "private assignment",
      confidential: true,
      reports: [{ revision: 9, text: "answer" }],
    },
  ];
  const prompt = await task(s, dir);
  assert.ok(!prompt.includes("文"));
  assert.doesNotMatch(prompt, /private-id|private assignment/);
  assert.equal(
    await readFile(join(dir, "inputs/ticket/assignment.md"), "utf8"),
    s.claim.ticket.assignment,
  );
  assert.equal(
    await readFile(join(dir, "inputs/dependency-1/report-9.md"), "utf8"),
    "answer",
  );
  await assert.rejects(
    readFile(join(dir, "inputs/dependency-1/assignment.md")),
    { code: "ENOENT" },
  );
});

test(
  "anchored reads survive directory replacement, reject escapes, FIFOs and oversized verdicts",
  { skip: process.platform !== "linux" },
  async (t) => {
    const dir = await temp(t),
      work = join(dir, "work");
    await mkdir(work);
    const root = await pin(work);
    try {
      const verdict = JSON.stringify({ accept: true, feedback: "verified" });
      await writeFile(join(work, "verdict"), verdict);
      await writeFile(join(dir, "outside"), verdict);
      await symlink(dir, join(work, "escape"));
      execFileSync("mkfifo", [join(work, "fifo")]);
      await writeFile(join(work, "large"), "x".repeat(65537));
      await rename(work, join(dir, "previous"));
      await symlink(dir, work);
      assert.deepEqual(
        await readVerdict(root.path, "verdict", t.signal),
        JSON.parse(verdict),
      );
      for (const name of ["escape/outside", "../outside", "fifo"])
        await assert.rejects(openRegular(root.path, name), /inside/);
      await assert.rejects(
        readVerdict(root.path, "large", t.signal),
        /exceeds/,
      );
    } finally {
      await root.close();
    }
  },
);

test("bwrap owns the isolated sandbox and mounts a single writable verifier result", (t) => {
  const iso = {
    bwrap: "bwrap",
    root: "/image",
    socket: "/relay",
    privateDir: "/tmp",
  };
  const s = setup(t);
  assert.ok(codexArgs(s.r).includes("workspace-write"));
  assert.ok(codexArgs(s.r, "verdict").includes("read-only"));
  s.r.isolation = iso;
  assert.ok(codexArgs(s.r, "verdict").includes("danger-full-access"));
  if (process.platform === "win32") return;
  const args = sandboxArgs(iso, "/bundle", "/tmp/verifier", "/tmp/verifier/v");
  const i = args.indexOf("--bind");
  assert.deepEqual(args.slice(i + 1, i + 3), ["/tmp/verifier/v", "/work/v"]);
  assert.equal(args.lastIndexOf("--bind"), i);
  assert.ok(args.includes("--seccomp"));
  assert.throws(
    () => sandboxArgs(iso, "/bundle", "/tmp/verifier", "/outside"),
    /within/,
  );
  assert.throws(() => seccomp("ia32"), /require/);
});

test("guest seccomp programs check the audit ABI, syscall and socket family", () => {
  for (const [cpu, abi, socket, pair, denied] of [
    ["x64", 0xc000003e, 41, 53, [250, 248, 249, 425, 321, 298, 304]],
    ["arm64", 0xc00000b7, 198, 199, [219, 217, 218, 425, 280, 241, 265]],
  ] as const) {
    const bpf = seccomp(cpu);
    function evaluate(nr: number, family = 0, auditArch: number = abi) {
      const data: Record<number, number> = { 0: nr, 4: auditArch, 16: family };
      for (let pc = 0, a = 0; pc < bpf.length; pc += 8) {
        const op = bpf.readUInt16LE(pc),
          k = bpf.readUInt32LE(pc + 4);
        if (op === 0x06) return k;
        if (op === 0x20) {
          a = data[k];
          continue;
        }
        assert.ok(op === 0x15 || op === 0x45);
        const branch = op === 0x15 ? a === k : (a & k) !== 0;
        pc += 8 * bpf[pc + (branch ? 2 : 3)];
      }
      assert.fail("filter fell off end");
    }
    const allow = 0x7fff0000,
      deny = 0x50001;
    assert.equal(evaluate(0, 0, 0), 0x80000000);
    assert.equal(evaluate(0x40000000), deny);
    assert.equal(evaluate(0), allow);
    for (const nr of denied) assert.equal(evaluate(nr), deny);
    for (const nr of [socket, pair]) {
      for (const family of [1, 2, 10])
        assert.equal(evaluate(nr, family), allow);
      for (const family of [16, 17, 38, 40])
        assert.equal(evaluate(nr, family), deny);
    }
  }
});
