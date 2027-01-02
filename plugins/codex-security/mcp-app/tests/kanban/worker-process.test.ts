import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { constants } from "node:fs";
import {
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test, { type TestContext } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { Artifacts } from "../../src/kanban/artifacts.ts";
import { createHandler, standaloneAccess } from "../../src/kanban/server.ts";
import { Store } from "../../src/kanban/store.ts";
import { KanbanError, newId, type Request } from "../../src/kanban/types.ts";
import { lockDirectory } from "../../src/kanban/worker/supervisor.ts";

// Exercise the distributed program, including every agent, verifier and
// guardian re-entry. The test:kanban target builds it before this suite.
const cli = fileURLToPath(
  new URL("../../.preview/mcp/kanban.cjs", import.meta.url),
);
const linux = {
  timeout: 45_000,
  skip:
    process.platform !== "linux"
      ? "worker requires Linux"
      : ["tini", "flock"].some(
          (cmd) => spawnSync(cmd, ["--version"]).status !== 0,
        ) && "worker tests require tini and flock",
};
async function fixture(t: TestContext, protectedBoard = false) {
  const dir = await mkdtemp(join(tmpdir(), "worker-"));
  const token = newId(),
    calls: { op: string; q: Request }[] = [],
    work = join(dir, "work");
  const clean: (() => unknown)[] = [
    () => rm(dir, { recursive: true, force: true }),
  ];
  t.after(async () => {
    for (const f of clean.reverse()) await f();
  });
  const blobs = new Artifacts(join(dir, "blobs")),
    store = new Store(join(dir, "store"), (digest) => blobs.has(digest));
  clean.push(() => store.close());
  store.lease = 1_500_000;
  const access = standaloneAccess(store, token);
  let dropFinish = false;
  const server = createServer(
    createHandler(blobs, async (...args) => {
      const auth = await access(...args);
      return {
        ...auth,
        dispatch(op, body) {
          const q =
            body instanceof Uint8Array
              ? JSON.parse(Buffer.from(body).toString())
              : typeof body === "string"
                ? JSON.parse(body)
                : body;
          calls.push({ op, q });
          const response = auth.dispatch(op, body);
          if (op === "finish" && dropFinish) {
            dropFinish = false;
            throw new KanbanError(503, "lost reply");
          }
          return response;
        },
      };
    }),
  ).listen(0, "127.0.0.1");
  await once(server, "listening");
  clean.push(() => {
    server.close();
    server.closeAllConnections();
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const { port } = address;
  const board = store.dispatch("board-save", {
    board: {
      name: "worker",
      stages: [
        {
          name: "check",
          prompt: "Review the assignment.",
          verifier: "check inputs",
          confidential: protectedBoard,
        },
        { name: "done", final: true, confidential: protectedBoard },
      ],
    },
    request_id: newId(),
  });
  const ticket = store.dispatch("create", {
    board_id: board.id,
    ticket: { stage: "check", title: "review", assignment: "review inputs" },
    request_id: newId(),
  });
  const detail = () =>
    store.dispatch("show", { board_id: board.id, ticket_id: ticket.id });
  async function start(script: string, ...args: string[]) {
    const codex = join(dir, "codex-" + newId());
    await writeFile(codex, "#!/bin/sh\nset -eu\n" + script + "\n", {
      mode: 0o700,
    });
    const child = spawn(
      process.execPath,
      [
        cli,
        "worker",
        "--board",
        board.id!,
        "--url",
        "http://127.0.0.1:" + port,
        "--ticket",
        ticket.id,
        "--once",
        "--codex",
        codex,
        "--workdir",
        work,
        "--poll=10ms",
        ...args,
      ],
      {
        env: { ...process.env, KANBAN_TOKEN: token, FIXTURE: dir },
        stdio: ["ignore", "ignore", "pipe"],
        signal: t.signal,
      },
    );
    let stderr = "";
    child.stderr.on("data", (d) => {
      stderr += d;
    });
    const result = once(child, "close");
    clean.push(async () => {
      child.kill("SIGKILL");
      await result;
    });
    return {
      child,
      result,
      success: async () => {
        assert.equal((await result)[0], 0, stderr);
      },
      stderr: () => stderr,
    };
  }
  return {
    dir,
    work,
    calls,
    store,
    board,
    ticket,
    blobs,
    detail,
    start,
    clean,
    loseNextFinish() {
      dropFinish = true;
    },
  };
}

const verifier = `
unset out
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--output-last-message" ]; then out=$2; break; fi
  shift
done
`;

test(
  "prepare freezes verified bytes; generator and verifier retry independently; Finish replays",
  linux,
  async (t) => {
    const f = await fixture(t);
    f.loseNextFinish();
    const run = await f.start(
      verifier +
        `
[ -z "\${KANBAN_TOKEN+x}" ]
role=generator; if [ -n "\${out:-}" ]; then role=verifier; fi
marker="$FIXTURE/$role"
if ! [ -e "$marker" ]; then
  : > "$marker"
  printf '%s\\n' '{"type":"turn.failed","error":{"message":"quota exceeded"}}'
  exit 1
fi
cat >/dev/null
if [ "$role" = verifier ]; then
  test "$(cat files/file)" = evidence
  echo '{"accept":true,"feedback":"verified"}' > "$out"
  exit 0
fi
cd output
echo review > note; echo evidence > file
../kanban agent prepare --ref=@one --stage=check --title=child --assignment=note --file=file | grep verified
echo modified > file
../kanban agent finish --stage=done --report=note
`,
      "--rate-limit-backoff=5ms",
    );
    await run.success();
    const detail = f.detail();
    assert.equal(detail.ticket.closed, true, run.stderr());
    const finishes = f.calls.filter((x) => x.op === "finish");
    assert.equal(finishes.length, 2);
    assert.deepEqual(finishes[0], finishes[1]);
    assert.deepEqual(
      f.calls
        .filter((x) => x.q.kind === "observation")
        .map((x) => x.q.text?.split(" ")[0]),
      ["generator", "verifier"],
    );
    const child = f.store.dispatch("show", {
      board_id: f.board.id,
      ticket_id: detail.children![0],
    });
    const file = child.ticket.files![0];
    assert.equal(
      await readFile(f.blobs.path(file.digest), "utf8"),
      "evidence\n",
    );
    assert.deepEqual(await readdir(f.work), [".worker.lock"]);
  },
);

test(
  "a silent generator fails once despite reconnects and stderr",
  linux,
  async (t) => {
    const f = await fixture(t);
    const run = await f.start(
      `while :; do echo retry >&2; echo '{"type":"error","message":"retry"}'; sleep .05; done`,
      "--stall-timeout=1s",
      "--hold-on-error=silent",
    );
    await run.success();
    const failed = f.calls.filter((x) => x.op === "fail");
    assert.equal(failed.length, 1);
    assert.equal(failed[0].q.kind, "execution");
    assert.match(failed[0].q.text!, /silent.*last event: process started/);
  },
);

test(
  "a verifier timeout retries only verification and holds the ticket",
  linux,
  async (t) => {
    const f = await fixture(t);
    const run = await f.start(
      verifier +
        `
if [ -n "\${out:-}" ]; then echo '{"accept":true,"feedback":"stale result"}' > "$out"; exec sleep 30; fi
echo task > note
./kanban agent prepare --ref=@one --stage=check --title=child --assignment=note
`,
      "--stall-timeout=2s",
    );
    await run.success();
    assert.deepEqual(
      f.calls.filter((x) => x.op === "fail").map((x) => x.q.kind),
      ["verifier"],
      run.stderr(),
    );
    assert.equal(
      f.calls.filter((x) => x.q.text?.startsWith("Checking error:")).length,
      2,
    );
    assert.ok(f.calls.some((x) => x.q.progress?.phase === "verifying"));
  },
);

test(
  "worker SIGKILL releases its directory only after detached descendants are gone",
  linux,
  async (t) => {
    const f = await fixture(t);
    const run = await f.start(
      `setsid sh -c 'echo $$ > "$FIXTURE/pid"; exec sleep 20' & wait`,
    );
    let pid = 0;
    for (let i = 0; i < 500 && !pid; i++) {
      pid = Number(await readFile(join(f.dir, "pid"), "utf8").catch(() => ""));
      if (run.child.exitCode !== null) assert.fail(run.stderr());
      if (!pid) await sleep(20);
    }
    assert.ok(pid);
    assert.doesNotThrow(() => process.kill(pid, 0));
    await assert.rejects(lockDirectory(f.work), /in use/);
    run.child.kill("SIGKILL");
    await run.result;
    for (let i = 0; i < 500; i++) {
      const lock = await lockDirectory(f.work).catch(() => undefined);
      if (lock) {
        await lock.close();
        assert.throws(() => process.kill(pid, 0), { code: "ESRCH" });
        return;
      }
      await sleep(20);
    }
    assert.fail("workdir still locked");
  },
);

test("no claim before successful isolation preflight", linux, async (t) => {
  const f = await fixture(t, true);
  const run = await f.start("exit 0", "--isolated-rootfs", f.dir);
  assert.notEqual((await run.result)[0], 0);
  assert.match(run.stderr(), /required together/);
  assert.deepEqual(f.calls, []);
});

// Construct a clean guest from just the trusted test executables and their
// loader dependencies. Do not bind the host root into the worker's guest.
async function image(root: string) {
  for (const dir of ["proc", "dev", "tmp", "run", "home", "work"])
    await mkdir(join(root, dir), { recursive: true });
  const copy = async (src: string, dest = src) => {
    const file = join(root, dest);
    await mkdir(dirname(file), { recursive: true });
    await copyFile(src, file, constants.COPYFILE_FICLONE);
  };
  for (const [cmd, dest] of [
    [process.execPath, "/usr/bin/node"],
    ["/bin/sh", "/bin/sh"],
  ]) {
    await copy(cmd, dest);
    const libs =
      execFileSync("ldd", [cmd], { encoding: "utf8" }).match(/\/\S+/g) ?? [];
    for (const lib of libs) await copy(lib);
  }
}
test(
  "protected generator and verifier publish in distinct guests through an inference-only relay",
  linux,
  async (t) => {
    if (
      spawnSync("bwrap", [
        "--unshare-all",
        "--ro-bind",
        "/",
        "/",
        "--",
        "/bin/true",
      ]).status !== 0
    ) {
      t.skip("bubblewrap/user namespaces unavailable");
      return;
    }
    const f = await fixture(t, true),
      root = join(f.dir, "image"),
      socket = join(f.dir, "relay.sock");
    const requests: string[] = [];
    const relay = createServer((req, res) => {
      requests.push(req.method + " " + req.url);
      res.end("answer");
    }).listen(socket);
    await once(relay, "listening");
    f.clean.push(() => {
      relay.close();
      relay.closeAllConnections();
    });
    await image(root);
    await writeFile(
      join(root, "usr/bin/codex"),
      `#!/usr/bin/node
const assert=require("node:assert/strict"),fs=require("node:fs"),cp=require("node:child_process");
(async()=>{
  assert(!process.env.FIXTURE && !process.env.KANBAN_TOKEN);
  assert.strictEqual(process.cwd(),"/work");
  assert(!fs.existsSync("/tmp/marker")); fs.writeFileSync("/tmp/marker","");
  if(process.argv.includes("--version")) return;
  assert(process.argv.includes("danger-full-access"));
  const base=JSON.parse(process.argv.find(x=>x.startsWith("model_providers.kanban.base_url=")).split("=")[1]);
  assert.strictEqual((await fetch(base+"/other",{method:"POST"})).status,404);
  assert.strictEqual(await (await fetch(base+"/responses",{method:"POST"})).text(),"answer");
  const i=process.argv.indexOf("--output-last-message");
  if(i>0) {
    assert.throws(()=>fs.writeFileSync("/work/unauthorized",""));
    fs.writeFileSync(process.argv[i+1],JSON.stringify({accept:true,feedback:"accepted"})); return;
  }
  fs.writeFileSync("report","done");
  cp.execFileSync("./kanban",["agent","prepare","--ref=@one","--title=child","--stage=check","--assignment=report"]);
  const receipt=cp.execFileSync("./kanban",["agent","finish","--stage=done","--report=report"],{encoding:"utf8"});
  assert.match(receipt,/created 1 tickets/);
})().catch(e=>{console.error(e);process.exitCode=1});
`,
      { mode: 0o700 },
    );
    const run = await f.start(
      "exit 1",
      "--codex=codex",
      "--isolated-rootfs",
      root,
      "--inference-socket",
      socket,
    );
    await run.success();
    assert.equal(f.detail().ticket.closed, true, run.stderr());
    assert.deepEqual(requests, ["POST /v1/responses", "POST /v1/responses"]);
  },
);

test(
  "an operator can resume an exact held revision and revise a rejected proposal",
  linux,
  async (t) => {
    const f = await fixture(t);
    const failed = await f.start(
      "echo 'REVIEW 123 required' >&2; exit 1",
      "--hold-on-error=(?i:review) [[:digit:]]+",
    );
    await failed.success();
    const held = f.detail().ticket;
    assert.equal(held.hold, "Needs attention", failed.stderr());
    const recovered = await f.start(
      verifier +
        `
if [ -n "\${out:-}" ]; then
  if grep -q "sufficient evidence"; then echo '{"accept":true,"feedback":"accepted"}' > "$out";
  else echo '{"accept":false,"feedback":"missing evidence"}' > "$out"; fi
  exit 0
fi
prepare() { ./kanban agent prepare --ref=@one --stage=check --title=child --assignment=note; }
echo incomplete > note
if prepare 2>feedback; then exit 1; fi
grep -q "missing evidence" feedback
./kanban agent prepared | grep -q '^null$'
echo "sufficient evidence" > note
prepare
./kanban agent finish --stage=done --report=note
`,
      "--resume-revision",
      String(held.revision),
    );
    await recovered.success();
    const detail = f.detail();
    assert.equal(detail.ticket.closed, true, recovered.stderr());
    assert.equal(detail.children?.length, 1);
  },
);
