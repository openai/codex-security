import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  access,
  chmod,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { runCodexTicket } from "../../src/kanban/codex-worker.ts";
import {
  type BoardConnection,
  type OperationResults,
} from "../../src/kanban/index.ts";
import {
  CoverageCache,
  loadPlan,
  reconcile,
  start,
  seed,
  stages,
} from "../../src/kanban/thorough/engine.ts";
import { Evidence } from "../../src/kanban/thorough/evidence.ts";
import {
  page as reportPage,
  present,
} from "../../src/kanban/thorough/presentation.ts";
import { unsafeSourcePath } from "../../src/kanban/thorough/snapshot-path.ts";
import { resolveTrustedExecutable } from "../../src/trusted-executable.ts";
import {
  thoroughRepo as fixture,
  notes as code,
} from "./fixtures/thorough-repo.ts";

const pluginRoot = fileURLToPath(new URL("../../../", import.meta.url));
const sha = (x: string) => createHash("sha256").update(x).digest("hex");
const page = (startByte = 0, endByte = code.length) => ({
  startByte,
  endByte,
  sha256: sha(code.slice(startByte, endByte)),
});
const at = { path: "notes.js", start: 2, end: 2, quote: "notes[id]" };
const suspicion = {
  title: "Cross-tenant note read",
  hypothesis: "Changing the ID exposes another tenant’s note.",
  at,
  callerAndSink: "HTTP caller controls the ID used to index storage.",
  counterevidence: "The store might already be scoped.",
};
const model = {
  markdown: "Untrusted callers supply identifiers.",
  evidence: [at],
};

function review(blob: string, id: string) {
  return {
    path: "notes.js",
    blob,
    sha256: sha(code),
    assessment: "Tenant selector reaches a lookup.",
    ranges: [
      {
        start: 1,
        end: 2,
        sha256: sha(code),
        assessment: "All lines, including the comment, were examined.",
      },
    ],
    functions: [{ id, quote: at.quote, assessment: "No local tenant check." }],
    assumptions: [],
    suspicions: [suspicion],
    deferred: [] as string[],
  };
}

function movedToDone(c: BoardConnection, id: string): BoardConnection {
  return {
    ...c,
    async call(op, q, signal) {
      const reply = await c.call(op, q, signal);
      if (op === "ticket-page") {
        for (const t of (reply as OperationResults["ticket-page"]).tickets)
          if (t.id === id) t.stage = "Done";
      }
      return reply;
    },
  };
}

test("only require a threat model citation when the scope has text to quote", async (t) => {
  const f = await fixture(t, { "blank.js": " \n", "code.js": code });
  const model = { markdown: "No operations.", evidence: [] };
  const blank = await f.snapshot({ scope: ["blank.js"] });
  await new Evidence(blank).model(model);
  await assert.rejects(
    new Evidence(await f.snapshot()).model(model),
    /must cite/,
  );
});

test("an empty tree reports its pending or held threat-model ticket as the only gap", async (t) => {
  const f = await fixture(t, {}),
    inv = await f.snapshot();
  const { boardId: board_id } = await start(f.c, inv, { runId: "empty" });
  const claim = await f.c.call("claim", { board_id, worker: "test" });
  const ticketId = claim.ticket.id;
  const pending = await reconcile(f.c, inv, board_id);
  const query = { view: "gaps", offset: 0, limit: 1 } as const;
  assert.equal(reportPage(pending, query).total, 1);
  assert.equal(pending.threatModelGap?.ticketId, ticketId);

  await f.c.call("fail", {
    board_id,
    ticket_id: ticketId,
    expected: claim.ticket.revision,
    claim_id: claim.id,
    kind: "review",
    text: "Interrupted review",
  });
  f.restart();
  const held = reportPage(await reconcile(f.c, inv, board_id), query);
  assert.equal(held.complete, false);
  assert.equal(held.total, 1);
  assert.equal(held.threatModelGap?.status, "held");
  assert.deepEqual(held.items, [
    { kind: "threatModel", ...held.threatModelGap },
  ]);
  const { text } = present(held, f.root).content[0];
  assert.ok(
    text.includes("Threat model · Needs attention · Ticket " + ticketId),
  );
});

test("a reviewed file and a reportable finding have different completion points", async (t) => {
  const f = await fixture(t);
  let inv = await f.snapshot({ userContext: "Check tenant access." });
  const { boardId } = await start(f.c, inv, { runId: "run" });
  const progress = () => reconcile(f.c, inv, boardId);
  const run = (
    stage: string,
    value: unknown,
    delivery = [page(0, 11), page(11)],
  ) =>
    runCodexTicket({
      connection: f.c,
      boardId,
      stage,
      worker: "reviewer",
      workingDirectory: inv.workingDirectory,
      executor: {
        async review(req) {
          assert.ok(req.prompt.includes("Check tenant access."));
          assert.equal(
            await readFile(
              join(req.workingDirectory, "source", "notes.js"),
              "utf8",
            ),
            code,
          );
          if (stage === "Source review")
            assert.equal(req.sourcePath, "notes.js");
          return {
            finalResponse: JSON.stringify(value),
            delivery: req.sourcePath ? delivery : undefined,
          };
        },
      },
      prepare: stages(inv, { pluginRoot })[stage],
      signal: AbortSignal.timeout(30_000),
    });
  assert.equal(await run("Source review", {}), undefined); // Gated by threat model.
  assert.equal((await progress()).totals.pending, 1);
  await run("Threat model", model);
  const [e] = inv.files;
  const result = review(e.oid, e.functions[0].id);
  // Even a byte-perfect model response earns no credit without host reads.
  await assert.rejects(run("Source review", result, []), /read all pages/);
  assert.equal((await progress()).totals.reviewed, 0);
  await run("Source review", result);
  const p = await progress();
  assert.deepEqual(p.issues, []);
  assert.equal(p.fileReviewComplete, true);
  assert.equal(p.functionReviewComplete, true);
  assert.equal(p.complete, false);
  assert.equal(p.candidates[0].status, "unvalidated");

  // Destroy the worker snapshot, move HEAD, and reopen the same board.
  await inv.dispose();
  f.restart();
  await writeFile(join(f.repo, "notes.js"), "// new implementation");
  f.git(["commit", "-qam", "Change notes"]);
  const plan = await loadPlan(f.c, boardId);
  assert.equal(plan.commit, f.commit);
  inv = await f.snapshot(plan);
  await seed(f.c, inv, boardId);
  assert.equal(await run("Source review", {}), undefined);
  const candidateId = p.candidates[0].id;
  await run("Validation", {
    candidateId,
    status: "validated",
    reasoning: "The lookup has no tenant predicate.",
    counterevidence: "No upstream check.",
    evidence: [at],
  });
  assert.equal((await progress()).candidates[0].status, "validated");
  await run("Attack path", {
    candidateId,
    status: "reportable",
    path: "ID to lookup",
    prerequisites: "Authenticated tenant",
    impact: "Cross-tenant read",
    counterevidence: "Missing tenant check",
    evidence: [at],
    severity: "high",
  });
  const final = await progress();
  assert.equal(final.complete, true);
  assert.deepEqual(final.issues, []);
  assert.equal(final.candidates[0].severity, "high");
  const findingId = final.candidates[0].ticketId;
  assert.ok(findingId);
  const finding = await f.c.call("show", {
    board_id: boardId,
    ticket_id: findingId,
  });
  assert.equal(finding.ticket.stage, "Findings");
  const hidden = await reconcile(movedToDone(f.c, findingId), inv, boardId);
  assert.match(hidden.issues.join(), /requires the Findings column/);
  assert.equal(hidden.candidates[0].severity, undefined);
  assert.ok(final.cursor > p.cursor);
  const again = await start(f.c, inv, { runId: "run" });
  assert.equal(again.boardId, boardId);
  assert.deepEqual(await progress(), final);
  const newer = await f.snapshot({ commit: "HEAD" });
  await assert.rejects(seed(f.c, newer, boardId), /differ/);

  // A valid-looking duplicate assignment invalidates the original file’s credit.
  const { ticket } = await f.c.call("show", {
    board_id: boardId,
    ticket_id: p.files[0].ticketId,
  });
  const { assignment, title, dependencies } = ticket;
  await f.c.call("create", {
    board_id: boardId,
    request_id: "duplicate",
    ticket: { assignment, title, dependencies, stage: "Done" },
  });
  const duplicate = await progress();
  assert.equal(duplicate.totals.invalid, 1);
  assert.equal(duplicate.complete, false);
  assert.deepEqual(duplicate.candidates, []);
  assert.match(duplicate.issues[0], /Duplicate file/);
});

test("coverage rejects forged endpoints, gaps, duplicate functions and bad anchors", async (t) => {
  const f = await fixture(t),
    inv = await f.snapshot();
  const [e] = inv.files,
    ev = new Evidence(inv),
    r = {
      ...review(e.oid, e.functions[0].id),
      delivery: [page(10), page(0, 11)],
    };
  assert.deepEqual(await ev.review(e, r), r);
  for (const patch of [
    { blob: "other" },
    { delivery: undefined },
    { delivery: [] },
    { delivery: [page(0, 11), page(12)] },
    { delivery: [{ ...page(), sha256: sha("other") }] },
    { delivery: [page(0, code.length + 1)] },
    { delivery: [page(0, 11)], deferred: ["Function unfinished."], ranges: [] },
    { sha256: sha(code.replace("\r", "")) },
    { ranges: [] },
    { ranges: [{ ...r.ranges[0], start: 2 }] },
    { ranges: [{ ...r.ranges[0], end: 3 }] },
    { ranges: [...r.ranges, ...r.ranges] },
    { functions: [] },
    { functions: [...r.functions, ...r.functions] },
    { functions: [{ ...r.functions[0], quote: "bounds" }] },
    { suspicions: [{ ...suspicion, at: { ...at, path: "../other" } }] },
    { suspicions: [{ ...suspicion, at: { ...at, quote: "other" } }] },
  ])
    await assert.rejects(ev.review(e, { ...r, ...patch }));
  await ev.review(e, {
    ...r,
    delivery: [page(0, 11)],
    ranges: [],
    functions: [],
    deferred: ["Need additional evidence."],
  });
  const path = join(inv.workingDirectory, "source", e.path);
  await chmod(path, 0o600);
  await writeFile(path, "changed");
  await assert.rejects(ev.review(e, r), /pinned blob/);
});

test("retry after a lost second batch reply leaves each of 501 files assigned once", async (t) => {
  const f = await fixture(t, {});
  const blob = f.git(["hash-object", "-w", "--stdin"], "");
  const tree = f.git(
    ["mktree"],
    Array.from(
      { length: 501 },
      (_, n) => "100644 blob " + blob + "\tf" + n + "\n",
    ).join(""),
  );
  const commit = f.git(["commit-tree", tree, "-m", "Many files"]),
    inv = await f.snapshot({ commit });
  let batches = 0;
  const flaky: BoardConnection = {
    ...f.c,
    async call(op, q, s) {
      const reply = await f.c.call(op, q, s);
      if (op === "create-batch" && ++batches === 2) throw Error("lost reply");
      return reply;
    },
  };
  await assert.rejects(start(flaky, inv, { runId: "retry" }), /lost reply/);
  f.restart();
  const { boardId } = await start(f.c, inv, { runId: "retry" });
  const p = await reconcile(f.c, inv, boardId);
  assert.deepEqual(p.issues, []);
  assert.equal(p.totals.pending, 501);
  assert.equal(new Set(p.files.map((r) => r.ticketId)).size, 501);
  const cancelled = new AbortController();
  const aborting: BoardConnection = {
    ...f.c,
    async call(op, q, s) {
      if (op === "ticket-page") setImmediate(() => cancelled.abort());
      return f.c.call(op, q, s);
    },
  };
  await assert.rejects(
    reconcile(aborting, inv, boardId, { signal: cancelled.signal }),
    { name: "AbortError" },
  );
});

test("Python AST byte spans survive non-ASCII paths, a BOM and CRLF", async (t) => {
  const first = "lambda: '☕'",
    second = "async def serve():\r\n    return '☕'";
  const body =
    "\ufeffπ = " +
    first +
    "\r\n" +
    second +
    "\r\nraise Exception('Parse only')\r\n";
  const f = await fixture(t, { "端.py": body });
  const tool = await resolveTrustedExecutable(
    process.platform === "win32" ? "python" : "python3",
    process.env,
    f.repo,
  );
  const args = [
    "-I",
    "-S",
    "-c",
    "import sys; sys.exit(sys.version_info < (3, 8))",
  ];
  if (
    !tool ||
    spawnSync(tool.executable, args, {
      env: tool.environment,
      windowsHide: true,
    }).status !== 0
  )
    return t.skip("Optional parser needs a trusted Python 3.8 or newer.");
  const [entry] = (await f.snapshot()).files;
  assert.equal(entry.unknownFunctions, undefined);
  assert.deepEqual(
    entry.functions
      .toSorted((a, b) => a.start - b.start)
      .map((f) => {
        const [lo, hi] = f.id.split(":").map(Number);
        return [f.start, f.end, Buffer.from(body).subarray(lo, hi).toString()];
      }),
    [
      [1, 1, first],
      [2, 3, second],
    ],
  );
});

test("ambient declarations describe signatures without adding executable functions", async (t) => {
  const paths = ["api.d.ts", "api.d.mts", "api.d.cts"];
  const api = "export const port: number;\nexport function read(): string;\n";
  const f = await fixture(t, {
    ...Object.fromEntries(paths.map((path) => [path, api])),
    "broken.d.ts": "export function (",
    "api.ts": 'export function read() { return "ok"; }',
    "uninitialized.ts": api,
  });
  const entries = new Map((await f.snapshot()).files.map((e) => [e.path, e]));
  for (const path of paths) {
    const entry = entries.get(path)!;
    assert.equal(entry.lines, 2);
    assert.equal(entry.unknownFunctions, undefined, path);
    assert.deepEqual(entry.functions, []);
  }
  assert.equal(entries.get("api.ts")?.functions.length, 1);
  assert.ok(entries.get("broken.d.ts")?.unknownFunctions);
  assert.ok(entries.get("uninitialized.ts")?.unknownFunctions);
});

test("snapshots cannot activate Git metadata through filesystem aliases", () => {
  assert.ok(unsafeSourcePath("src/.g\u200cit/config", "darwin"));
  for (const name of ["git~1/config", ".git::$INDEX_ALLOCATION", "AUX.js"])
    assert.ok(unsafeSourcePath("src/" + name, "win32"), name);
  for (const platform of ["darwin", "linux", "win32"] as const)
    assert.equal(
      unsafeSourcePath("src/.github/workflows/ci.yml", platform),
      false,
    );
});

test("inventory accounts for gaps, including committed entries absent from the checkout", async (t) => {
  const f = await fixture(t, {
    "notes.js": code,
    "unparsed.rs": "fn read() {}",
    "invalid.ts": "function (",
    opaque: "x\0y",
    pointer:
      "version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 1024\n",
    "blocked.js": code,
    "nested.ts":
      "const s='☕'; export class C { #p(){ return [()=>1,()=>2]; } }",
    empty: "",
  });
  const link = f.git(["hash-object", "-w", "--stdin"], "../../outside");
  f.git(["update-index", "--add", "--cacheinfo", "120000", link, "link"]);
  f.git(["update-index", "--add", "--cacheinfo", "160000", f.commit, "child"]);
  f.git(["commit", "-qm", "References"]);
  await writeFile(join(f.repo, "notes.js"), "working tree differs");
  const checkRead = (p: string) => {
    if (p === join(f.repo, "blocked.js")) throw Error("denied");
  };
  const inv = await f.snapshot({ commit: "HEAD", checkRead }),
    entries = new Map(inv.files.map((e) => [e.path, e]));
  assert.equal(entries.size, 10);
  assert.equal(
    await readFile(join(inv.workingDirectory, "source", "notes.js"), "utf8"),
    code,
  );
  for (const path of ["opaque", "pointer", "blocked.js", "link", "child"]) {
    assert.ok(entries.get(path)?.unsupported, path);
    await assert.rejects(access(join(inv.workingDirectory, "source", path)));
  }
  for (const path of ["unparsed.rs", "invalid.ts"]) {
    assert.ok(entries.get(path)?.unknownFunctions, path);
    assert.equal(entries.get(path)?.unsupported, undefined);
  }
  const path = "nested.ts",
    body = await readFile(join(inv.workingDirectory, "source", path));
  const callables = entries.get(path)!.functions;
  assert.deepEqual(
    callables.map((f) => {
      const [i, j] = f.id.split(":").map(Number);
      return body.subarray(i, j).toString();
    }),
    ["#p(){ return [()=>1,()=>2]; }", "()=>1", "()=>2"],
  );
  assert.equal(entries.get("empty")?.lines, 0);
  assert.equal(entries.get("empty")?.unknownFunctions, undefined);

  const { boardId } = await start(f.c, inv, { runId: "mixed" });
  const p = await reconcile(f.c, inv, boardId);
  assert.deepEqual(
    [
      p.totals.files,
      p.totals.pending,
      p.totals.unsupported,
      p.totals.filesWithUnknownFunctions,
    ],
    [10, 5, 5, 7],
  );
  assert.deepEqual(p.issues, []);
  await assert.rejects(
    reconcile(f.c, await f.snapshot({ commit: "HEAD" }), boardId),
    /differ/,
  );

  const cache = new CoverageCache();
  cache.save(inv, p);
  await inv.dispose();
  const cached = (guard = checkRead) =>
    cache.lookup(f.c, boardId, p.plan, guard);
  assert.equal(await cached(), p);
  assert.equal(await cached(() => {}), undefined); // Newly readable file changes the denominator.
  assert.equal(
    await cached((p) => {
      checkRead(p);
      if (p.includes("objects")) throw Error("denied");
    }),
    undefined,
  );
  await f.c.call("create", {
    board_id: boardId,
    request_id: "extra",
    ticket: { title: "Unexpected", assignment: "Inspect", stage: "Done" },
  });
  assert.equal(await cached(), undefined); // Board changed.
});

test("packed refs and SHA-256 repositories work without reading target config", async (t) => {
  const f = await fixture(
    t,
    { "notes.js": code, extra: "Other file." },
    "sha256",
  );
  f.git(["tag", "-a", "release", "-m", "Synthetic"]);
  f.git(["pack-refs", "--all"]);
  f.git(["gc"]);
  await writeFile(join(f.repo, ".git", "config"), "[broken syntax");
  const inv = await f.snapshot({ commit: "release", scope: ["./notes.js"] });
  assert.equal(inv.plan.commit, f.commit);
  assert.equal(inv.files.length, 1);
  assert.equal(inv.files[0].oid.length, 64);
  const whole = await f.snapshot({ scope: ["./", "notes.js"] });
  assert.deepEqual(whole.plan, (await f.snapshot()).plan);
  for (const scope of [["../escape"], ["no-such-file"], ["*"], ["/absolute"]])
    await assert.rejects(f.snapshot({ scope }));
  const next = await f.snapshot({
    commit: "refs/tags/release",
    scope: ["notes.js/"],
  });
  assert.deepEqual(next.plan, inv.plan);
  await assert.rejects(
    f.snapshot({
      checkRead(p) {
        if (p.includes("objects")) throw Error("no read");
      },
    }),
    /no read/,
  );

  await writeFile(
    join(f.repo, ".git", "objects", "info", "alternates"),
    f.root,
  );
  await assert.rejects(f.snapshot(), /Alternate Git object stores/);
});

test("linked worktree metadata needs both read permission and its registered backlink", async (t) => {
  const f = await fixture(t);
  const repo = join(f.root, "linked");
  f.git(["worktree", "add", "-q", "--detach", repo, f.commit]);
  assert.equal(
    (await f.snapshot({ repo, commit: "HEAD" })).plan.commit,
    f.commit,
  );
  const admin = join(f.repo, ".git", "worktrees", "linked", "gitdir");
  // Registration can retain an alias such as macOS /var instead of /private/var.
  const alias = join(f.root, "linked-alias");
  await symlink(repo, alias, "junction");
  await writeFile(admin, join(alias, ".git") + "\r\n");
  assert.equal((await f.snapshot({ repo })).plan.commit, f.commit);

  // Opening a linked checkout must never execute tools in the primary one.
  await writeFile(
    join(f.repo, process.platform === "win32" ? "git.exe" : "git"),
    "",
    { mode: 0o755 },
  );
  const path = process.env.PATH;
  assert.ok(path);
  try {
    process.env.PATH = f.repo + delimiter + path;
    assert.equal((await f.snapshot({ repo })).plan.commit, f.commit);
  } finally {
    process.env.PATH = path;
  }
  await assert.rejects(
    f.snapshot({
      repo,
      checkRead(p) {
        if (p === admin) throw Error("no backlink read");
      },
    }),
    /no backlink read/,
  );
  await writeFile(admin, "unrelated\n");
  await assert.rejects(f.snapshot({ repo }), /Unregistered/);
});

test(
  "symlinked object files cannot redirect reads",
  { skip: process.platform === "win32" },
  async (t) => {
    const f = await fixture(t);
    const file = join(
      f.repo,
      ".git",
      "objects",
      f.commit.slice(0, 2),
      f.commit.slice(2),
    );
    await rm(file);
    await symlink(join(f.repo, "notes.js"), file);
    await assert.rejects(f.snapshot(), /Unsupported link in Git metadata/);
  },
);

for (const kind of ["commit", "subtree"])
  test(
    "a corrupt " + kind + " cannot stand in for a pinned object",
    async (t) => {
      const f = await fixture(t);
      const sourceTree = f.git(["rev-parse", "HEAD^{tree}"]);
      const parent = f.git(["mktree"], "040000 tree " + sourceTree + "\tdir\n");
      const commit = f.git(["commit-tree", parent, "-m", "nested"]);
      assert.deepEqual(
        (await f.snapshot({ commit })).files.map((e) => e.path),
        ["dir/notes.js"],
      );
      const object = (id: string) =>
        join(f.repo, ".git", "objects", id.slice(0, 2), id.slice(2));
      const original = object(kind === "commit" ? commit : sourceTree);
      const substitute = object(
        kind === "commit" ? f.commit : f.git(["mktree"], ""),
      );
      await rm(original);
      await writeFile(original, await readFile(substitute));
      await assert.rejects(f.snapshot({ commit }));
    },
  );

for (const stage of ["Source review", "Validation", "Attack path"]) {
  test(
    stage + " deferrals remain visible on the board and block completion",
    async (t) => {
      const f = await fixture(t),
        inv = await f.snapshot();
      const { boardId } = await start(f.c, inv, { runId: stage });
      const [e] = inv.files,
        r = review(e.oid, e.functions[0].id),
        prepare = stages(inv, { pluginRoot });
      const progress = () => reconcile(f.c, inv, boardId);
      async function run(stage: string, reply: unknown) {
        assert.ok(
          await runCodexTicket({
            stage,
            prepare: prepare[stage],
            connection: f.c,
            boardId,
            workingDirectory: inv.workingDirectory,
            executor: {
              async review() {
                return {
                  finalResponse: JSON.stringify(reply),
                  delivery: [page()],
                };
              },
            },
            worker: "reviewer",
            signal: AbortSignal.timeout(30_000),
          }),
        );
      }
      await run("Threat model", model);
      const reviewed = stage !== "Source review";
      if (!reviewed) {
        r.deferred.push("The lookup still needs review.");
        r.suspicions = [];
        r.ranges = [];
        r.functions = [];
      }
      await run("Source review", r);
      if (reviewed) {
        const candidateId = (await progress()).candidates[0].id;
        const validated = stage === "Attack path";
        await run("Validation", {
          candidateId,
          status: validated ? "validated" : "deferred",
          reasoning: validated
            ? "No tenant check in lookup."
            : "Caller outside scope.",
          counterevidence: "May supply a tenant-scoped store.",
          evidence: [at],
        });
        if (validated)
          await run("Attack path", {
            candidateId,
            status: "deferred",
            evidence: [at],
            severity: null,
            path: "Caller outside scope.",
            prerequisites: "Unknown.",
            impact: "Possible cross-tenant read.",
            counterevidence: "Store may be scoped.",
          });
      }
      const p = await progress();
      assert.deepEqual(p.issues, []);
      assert.equal(p.fileReviewComplete, reviewed);
      assert.equal(p.functionReviewComplete, reviewed);
      assert.equal(p.workflowComplete, false);
      const row = reviewed ? p.candidates[0] : p.files[0];
      assert.equal(row.status, "deferred");
      assert.ok(row.ticketId);
      const { ticket } = await f.c.call("show", {
        board_id: boardId,
        ticket_id: row.ticketId,
      });
      assert.ok(ticket.closed);
      assert.equal(ticket.stage, "Deferred");

      const moved = movedToDone(f.c, ticket.id);
      const invalid = await reconcile(moved, inv, boardId);
      assert.match(invalid.issues.join(), /requires the Deferred column/);
      assert.equal(invalid.workflowComplete, false);
    },
  );
}

test("function budget leaves large text reviewable with an explicit unknown count", async (t) => {
  const f = await fixture(t, { "generated.ts": ";".repeat(256 * 1024 + 1) });
  const [e] = (await f.snapshot()).files;
  assert.equal(e.unsupported, undefined);
  assert.match(e.unknownFunctions ?? "", /AST budget/);
});
