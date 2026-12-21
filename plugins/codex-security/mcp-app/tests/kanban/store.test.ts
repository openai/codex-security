import assert from "node:assert/strict";
import {
  mkdtempSync,
  readdirSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { Worker } from "node:worker_threads";
import { Store, type AttachmentCheck } from "../../src/kanban/store.ts";
import { filterPublicRefs } from "../../src/kanban/store-model.ts";
import { openBoardDB, sqliteDB } from "../../src/kanban/schema.ts";
import {
  KanbanError,
  newId,
  type Board,
  type Claim,
  type EmptyClaim,
  type Proposal,
  type Request,
} from "../../src/kanban/types.ts";
import { cyberRefusal } from "./fixtures/cyber-refusal.ts";

const definition: Board = {
  name: "Audit",
  stages: [
    { name: "Read", prompt: "Read assigned source" },
    { name: "Done", final: true },
  ],
};
const protectedBoard: Board = {
  ...definition,
  stages: [
    ...definition.stages,
    { name: "Review", prompt: "Check independently", confidential: true },
  ],
};
const proposal = (title: string, stage = "Read"): Proposal => ({
  title,
  stage,
  assignment: "Investigate " + title,
});
function fixture(
  t: TestContext,
  hasFile: (id: string) => boolean = (id) => id === "known",
  check?: AttachmentCheck,
) {
  const dir = mkdtempSync(join(tmpdir(), "kanban-store-"));
  let s = new Store(dir, hasFile, false, check);
  const reopen = () => {
    s.close();
    return (s = new Store(dir, hasFile, false, check));
  };
  t.after(() => {
    s.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return {
    dir,
    get store() {
      return s;
    },
    reopen,
  };
}
function board(s: Store, b: Board = definition) {
  const { id } = s.dispatch("board-save", { board: b, request_id: newId() });
  assert.ok(id);
  return { board_id: id };
}
function seed(s: Store, b: { board_id: string }, p = proposal("entry")) {
  return s.dispatch("create", { ...b, ticket: p, request_id: newId() });
}
function take(s: Store, b: { board_id: string }, options: Request = {}) {
  const c = s.dispatch("claim", { ...b, worker: "reader", ...options });
  assert.ok(c.id);
  return c;
}
function attempt(c: Claim | EmptyClaim) {
  return {
    board_id: c.ticket.board_id,
    ticket_id: c.ticket.id,
    expected: c.ticket.revision,
    claim_id: c.id,
    request_id: newId(),
  };
}
const status =
  (code: number, revision?: number, claimState?: string) => (e: unknown) => {
    assert.ok(e instanceof KanbanError);
    assert.equal(e.status, code);
    if (revision !== undefined) assert.equal(e.revision, revision);
    if (claimState) assert.equal(e.claim_state, claimState);
    return true;
  };

test("board receipts bind exact request bytes and survive restart and deletion", (t) => {
  const f = fixture(t);
  let s = f.store;
  const raw = JSON.stringify({ board: definition, request_id: "new" });
  const saved = s.dispatch("board-save", raw);
  const b = { board_id: saved.id! };
  s = f.reopen();
  assert.deepEqual(s.dispatch("board-save", Buffer.from(raw)), saved);
  assert.throws(() => s.dispatch("board-save", raw + " "), status(409));
  assert.throws(() => seed(s, { board_id: "../not-a-shard" }), status(404));
  const rejected = { ...b, name: "Other", expected: 2, request_id: "rejected" };
  assert.throws(() => s.dispatch("board-save", rejected), status(409, 1));
  s.dispatch("board-save", { ...rejected, expected: 1, request_id: "rename" });
  assert.throws(() => s.dispatch("board-save", rejected), status(409, 1));
  assert.equal(s.dispatch("board", { ...b, revision: 1 }).name, "Audit");
  s.dispatch("template-save", {
    ...b,
    template: " saved ",
    expected: 2,
    request_id: "template",
  });
  assert.deepEqual(s.dispatch("templates"), ["saved"]);
  const other = s.dispatch("board-create", {
    template: "saved",
    name: "Sibling",
    request_id: "sibling",
  });
  seed(s, b);
  const claim = take(s, b);
  const del = { ...b, name: "Other", expected: 2, request_id: "delete" };
  assert.throws(() => s.dispatch("board-delete", del), status(409, 2));
  s.dispatch("stop", attempt(claim));
  assert.throws(
    () =>
      s.dispatch("board-delete", {
        ...del,
        name: "other",
        request_id: "wrong-case",
      }),
    status(400),
  );
  const confirmed = { ...del, request_id: "confirm" };
  s.dispatch("board-delete", confirmed);
  s = f.reopen();
  assert.deepEqual(s.dispatch("board-delete", confirmed), {});
  assert.throws(() => s.dispatch("board-save", raw), /board deleted/);
  assert.deepEqual(s.dispatch("boards"), [other]);
  assert.deepEqual(s.dispatch("template", { template: "saved" }), {
    ...definition,
    name: "saved",
  });
  assert.deepEqual(readdirSync(join(f.dir, "boards")), [other.id + ".sqlite"]);
});

test("filtering dependencies checks visibility only for the referenced tickets", (t) => {
  const { store, dir } = fixture(t);
  const b = board(store, protectedBoard);
  const first = seed(store, b, proposal("first"));
  const second = seed(store, b, proposal("second"));
  const secret = seed(store, b, proposal("private", "Review"));
  const unrelated = seed(store, b, proposal("unrelated"));
  const ticket = seed(store, b, {
    ...proposal("dependent"),
    dependencies: [second.id, secret.id, first.id],
  });
  const db = sqliteDB(join(dir, "boards", b.board_id + ".sqlite"));
  try {
    // Count visibility checks on the real shard without timing the query.
    const visited = new Set<string>();
    db.function("observe_visibility", (id, confidential) => {
      visited.add(String(id));
      return confidential;
    });
    db.exec(`CREATE TEMP VIEW tickets AS SELECT id,board,
      observe_visibility(id,confidential) AS confidential FROM main.tickets`);
    const filtered = filterPublicRefs(db, ticket);
    assert.deepEqual(filtered.dependencies, [second.id, first.id]);
    assert.ok(
      !visited.has(unrelated.id),
      "Read an unrelated ticket while filtering dependencies.",
    );
    assert.ok(visited.has(secret.id));
  } finally {
    db.close();
  }
});

test("absent boards and invalid definitions reserve durable rejections without orphan shards", (t) => {
  const { store: s, dir } = fixture(t);
  const q = {
    board_id: newId(),
    ticket: proposal("unknown"),
    request_id: "absent",
  };
  assert.throws(() => s.dispatch("create", q), status(404));
  assert.throws(
    () =>
      s.dispatch("board-save", { board: definition, request_id: q.request_id }),
    status(409),
  );
  for (const stages of [
    [],
    [{ name: "Missing prompt" }],
    [...definition.stages, { ...definition.stages[0] }],
  ])
    assert.throws(() => board(s, { name: "Invalid", stages }), status(400));
  assert.throws(() => s.dispatch("claim", { expected: 1.5 }), status(400));
  assert.throws(
    () =>
      s.dispatch("board-save", {
        board: { stages: [{ confidential: "false" }] },
      }),
    status(400),
  );
  const q2 = { board: protectedBoard, request_id: "try-again" };
  // A policy denial must leave the ID available to an authorized request.
  assert.throws(() => s.tokenless().dispatch("board-save", q2), status(403));
  assert.deepEqual(readdirSync(join(dir, "boards")), []);
  assert.equal(s.dispatch("board-save", q2).name, "Audit");
});

test("atomic finish resolves forward references, rolls back invalid graphs and publishes once", (t) => {
  const f = fixture(t);
  let s = f.store;
  const b = board(s),
    entry = seed(s, b),
    c = take(s, b);
  const q = {
    ...attempt(c),
    stage: "Read",
    text: "Started two reviews",
    dependencies: ["@gather"],
    prepared: [
      { ...proposal("gather"), ref: "@gather", dependencies: ["@child"] },
      { ...proposal("child"), ref: "@child" },
    ],
  };
  const before = s.dispatch("changes", b);
  for (const extra of [
    {
      prepared: [q.prepared[0], { ...q.prepared[1], dependencies: ["@self"] }],
    },
    { links: [{ kind: "supports", target: "@missing" }] },
    { links: [{ kind: "supports", target: "@child", revision: 1 }] },
    { links: [{ kind: "supports", target: "@child", source: "unrelated" }] },
    { files: [{ name: "../bad", digest: "known" }] },
    { files: [{ name: "safe", digest: "missing" }] },
    { dependencies: ["@child", "@child"] },
  ]) {
    assert.throws(
      () => s.dispatch("finish", { ...q, ...extra, request_id: newId() }),
      status(400),
    );
    assert.deepEqual(s.dispatch("changes", b), before);
    assert.deepEqual(
      s.dispatch("find", b).map((t) => t.id),
      [entry.id],
    );
    assert.equal(
      s.dispatch("show", { ...b, ticket_id: entry.id }).ticket.status,
      "Claimed",
    );
  }
  const good = {
    ...q,
    links: [{ kind: "supports", source: "@child", target: "@gather" }],
  };
  const result = s.dispatch("finish", good);
  assert.equal(result.ticket.status, "Waiting");
  s = f.reopen();
  assert.deepEqual(s.dispatch("finish", good), result);
  assert.equal(s.dispatch("find", b).length, 3);
  assert.equal(
    s.dispatch("show", { ...b, ticket_id: entry.id, revision: 1 }).children,
    undefined,
  );
  for (const id of [
    result.created["@child"],
    result.created["@gather"],
    entry.id,
  ]) {
    const next = take(s, b);
    assert.equal(next.ticket.id, id);
    if (id !== result.created["@child"])
      assert.equal(next.inputs?.[0].reports?.at(-1)?.text, "reviewed");
    s.dispatch("finish", { ...attempt(next), stage: "Done", text: "reviewed" });
  }
  const rel = s.dispatch("show", {
    ...b,
    ticket_id: result.created["@gather"],
    detail_part: "relationships",
  });
  assert.deepEqual(rel.links, [
    {
      kind: "supports",
      source: result.created["@child"],
      target: result.created["@gather"],
      revision: 1,
    },
  ]);
  assert.equal(rel.peers?.[entry.id].briefing, entry.assignment);
  assert.equal(s.dispatch("claim", { ...b, worker: "idle" }).id, "");
});

test("lease loss during attachment validation rolls back the publication", (t) => {
  let now = 1_000_000;
  const { store: s } = fixture(t, () => {
    now += s.lease;
    return true;
  });
  s.now = () => now;
  const b = board(s),
    v = seed(s, b),
    c = take(s, b);
  const finish = {
    ...attempt(c),
    stage: "Done",
    text: "too late",
    files: [{ name: "test", digest: "known" }],
    prepared: [{ ...proposal("child"), ref: "@child" }],
  };
  assert.throws(() => s.dispatch("finish", finish), status(409, 1, "expired"));
  const list = s.dispatch("find", b);
  assert.deepEqual(
    list.map(({ id, status, failures }) => [id, status, failures]),
    [[v.id, "Ready", 1]],
  );
  assert.equal(
    s.dispatch("show", { ...b, ticket_id: v.id }).ticket.reports,
    undefined,
  );
  assert.throws(() => s.dispatch("finish", finish), status(409, 1, "expired")); // Same rejection even after expiration.
  assert.throws(
    () => s.dispatch("renew", attempt(c)),
    status(409, 2, "expired"),
  );
});

test("attachment policy and existence must both approve the actual destination board", (t) => {
  let allowed = "";
  const { store: s } = fixture(
    t,
    (id) => id === "known",
    (tx, b) => !tx.principal && b === allowed,
  );
  const own = board(s),
    other = board(s);
  allowed = own.board_id;
  const p = { ...proposal("blob"), files: [{ name: "test", digest: "known" }] };
  seed(s, own, p);
  assert.throws(() => seed(s, other, p), /missing file/);
  assert.throws(
    () => seed(s, own, { ...p, files: [{ name: "x", digest: "unknown" }] }),
    /missing file/,
  );
});

async function concurrentIDs(
  dir: string,
  op: "claim" | "board-save",
  requests: Request[],
) {
  const gate = new Int32Array(
    new SharedArrayBuffer(2 * Int32Array.BYTES_PER_ELEMENT),
  );
  const url = new URL("./concurrent-store-worker.ts", import.meta.url);
  const threads: Worker[] = [];
  const send = (request: Request) =>
    new Promise<string>((resolve, reject) => {
      const thread = new Worker(url, {
        execArgv: ["--experimental-strip-types"],
        workerData: { dir, op, request, gate, count: requests.length },
      });
      threads.push(thread);
      thread.once("message", resolve);
      thread.once("error", reject);
      thread.once("exit", (code) =>
        reject(new Error(`worker exited without a reply (${code})`)),
      );
    });
  try {
    return await Promise.all(requests.map(send));
  } finally {
    // A failed worker would leave its peers waiting at the next barrier.
    await Promise.all(threads.map((thread) => thread.terminate()));
  }
}

test("a current catalog can open while another connection holds the write lock", (t) => {
  const { store, dir } = fixture(t);
  store.db.exec("BEGIN IMMEDIATE");
  try {
    new Store(dir).close();
  } finally {
    store.db.exec("ROLLBACK");
  }
});

test("concurrent first opens publish a single catalog and board", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "kanban-first-open-"));
  t.after(() => rmSync(dir, { recursive: true }));
  const q = { board: definition, request_id: "first" };
  const ids = await concurrentIDs(dir, "board-save", [q, q, q]);
  assert.ok(ids[0]);
  assert.equal(new Set(ids).size, 1);
  assert.deepEqual(readdirSync(join(dir, "boards")), [ids[0] + ".sqlite"]);
});

for (const catalog of ["current", "legacy"]) {
  test(`simultaneous claims on independent connections have one winner (${catalog} catalog)`, async (t) => {
    const { store: s, dir } = fixture(t);
    const b = board(s),
      ticket = seed(s, b);
    if (catalog === "legacy")
      s.db.exec(`
          DROP TABLE receipt_actors;
          DROP TABLE worker_claims;
          DROP TABLE worker_grants;
          DROP TABLE members;
          DROP TABLE hosted_instance;
          PRAGMA user_version=0;
        `);
    const workers = ["A", "B", "C"].map((worker) => ({ ...b, worker }));
    const winners = await concurrentIDs(dir, "claim", workers);
    assert.equal(s.db.prepare("PRAGMA user_version").get()?.user_version, 1);
    const { claim_id } = s.dispatch("show", {
      ...b,
      ticket_id: ticket.id,
    }).ticket;
    assert.ok(claim_id);
    assert.deepEqual(winners.filter(Boolean), [claim_id]);
  });
}

test("failed targeted resumes leave held revisions intact; stopped attempts cannot publish", (t) => {
  const { store: s } = fixture(t),
    b = board(s),
    v = seed(s, b);
  let c = take(s, b);
  const fail = { ...attempt(c), kind: "execution" };
  s.dispatch("fail", fail);
  assert.deepEqual(s.dispatch("fail", fail), {});
  c = take(s, b);
  assert.equal(c.ticket.failures, 1);
  s.dispatch("fail", { ...attempt(c), kind: "review" });
  const resume = {
    ...b,
    worker: "reader",
    ticket_id: v.id,
    expected: 3,
    request_id: "target",
  };
  assert.throws(
    () => s.dispatch("claim", { ...resume, stage: "Done" }),
    status(409, 3),
  );
  const held = s.dispatch("show", resume).ticket;
  assert.deepEqual([held.revision, held.hold], [3, "Needs attention"]);
  c = take(s, b, resume);
  assert.equal(c.ticket.revision, 4);
  assert.equal(c.ticket.failures, undefined);
  assert.deepEqual(s.dispatch("claim", resume), c);
  assert.throws(
    () => s.dispatch("claim", { ...resume, expected: 0 }),
    status(409, 4),
  );
  s.dispatch("fail", { ...attempt(c), kind: "execution" });
  assert.equal(s.dispatch("show", resume).ticket.hold, "Needs attention");
  s.dispatch("resume", { ...resume, expected: 5, request_id: "release" });
  c = take(s, b);
  const stopped = s.dispatch("stop", attempt(c));
  assert.equal(stopped.status, "Stopped");
  assert.throws(
    () => s.dispatch("finish", { ...attempt(c), text: "stale", stage: "Done" }),
    status(409, stopped.revision, "stopped"),
  );
});

test("a cyber refusal explains the current hold across restart and edit until review resumes", (t) => {
  const f = fixture(t);
  let s = f.store;
  const b = board(s);
  const q = { ...b, ticket_id: seed(s, b).id };
  const diagnostic = () => s.dispatch("viewer-show", q).hold_diagnostic;
  s.dispatch("fail", {
    ...attempt(take(s, b)),
    kind: "review",
    text: cyberRefusal.message,
  });
  s = f.reopen();
  const held = s.dispatch("viewer-show", { ...q, detail_part: "ticket" });
  assert.equal(held.ticket.hold, "Needs attention");
  assert.equal(held.ticket.reports, undefined);
  assert.equal(held.activity, undefined);
  assert.deepEqual(held.hold_diagnostic, cyberRefusal);
  assert.equal(
    s.dispatch("viewer-show", { ...q, revision: 1 }).hold_diagnostic,
    undefined,
  );
  const edited = s.dispatch("edit", {
    ...q,
    expected: held.ticket.revision,
    request_id: newId(),
    ticket: proposal("renamed"),
  });
  assert.deepEqual(diagnostic(), cyberRefusal);

  const retry = take(s, b, { ...q, expected: edited.revision });
  assert.equal(diagnostic(), undefined);
  s.dispatch("fail", {
    ...attempt(retry),
    kind: "review",
    text: "Authentication required.",
  });
  assert.equal(
    diagnostic(),
    undefined,
    "an earlier refusal does not explain a new hold",
  );
});

test("workers cannot publish private logs or relabel a failure through activity", (t) => {
  const { store: s } = fixture(t);
  let now = Date.now() * 1000;
  s.now = () => now;
  const b = board(s);
  for (const [kind, text] of [
    ["review", "Review blocked by content policy."],
    ["review", "Worker log quotes " + cyberRefusal.message],
    ["review", cyberRefusal.message + "\nPrivate stage instructions."],
    ["verifier", cyberRefusal.message],
  ]) {
    const q = { ...b, ticket_id: seed(s, b).id };
    const c = take(s, b, q);
    s.dispatch("fail", { ...attempt(c), kind, text });
    assert.equal(s.dispatch("show", q).activity?.[0].text, text);
    now++;
    s.dispatch("activity", {
      ...attempt(c),
      kind: "failed-review",
      text: cyberRefusal.message,
    });
    const viewer = s.dispatch("viewer-show", q);
    assert.equal(viewer.ticket.hold, "Needs attention");
    assert.equal(viewer.hold_diagnostic, undefined, text);
    assert.ok(!JSON.stringify(viewer).includes(text));
  }
});

test("a claim pins instructions; a changed destination role or late privacy switch is rejected", (t) => {
  const { store: s } = fixture(t),
    b = board(s),
    v = seed(s, b),
    replay = { worker: "one", request_id: "pin" },
    c = take(s, b, replay);
  const save = (d: Board, expected = 1) =>
    s.dispatch("board-save", { ...b, board: d, expected, request_id: newId() });
  assert.throws(() => save(protectedBoard), /drain active claims/);
  assert.throws(
    () => save({ ...definition, stages: [definition.stages[1]] }),
    /open tickets still occupy/,
  );
  save({
    ...definition,
    stages: [
      { name: "Read", prompt: "Updated" },
      { name: "Done", prompt: "Review" },
      { name: "New", final: true },
    ],
  });
  assert.deepEqual(take(s, b, replay), c);
  assert.throws(
    () => s.dispatch("finish", { ...attempt(c), stage: "Done", text: "ok" }),
    /role changed/,
  );
  assert.throws(
    () => s.dispatch("finish", { ...attempt(c), stage: "New", text: "ok" }),
    /unknown stage/,
  );
  s.dispatch("finish", {
    ...attempt(c),
    stage: "Read",
    text: "ready for new instructions",
  });
  assert.equal(
    s.dispatch("show", { ...b, ticket_id: v.id }).ticket.status,
    "Ready",
  );
});

test("an isolated fanout delivers only closing outputs to its designated recipient", (t) => {
  const { store: s } = fixture(t),
    b = board(s, protectedBoard),
    gather = seed(s, b),
    ordinary = seed(s, b, proposal("ordinary"));
  assert.throws(
    () => s.dispatch("claim", { ...b, worker: "unconfined" }),
    status(412),
  );
  const isol = { isolated: true };
  const parent = take(s, b, { ...isol, ticket_id: gather.id });
  const { created, ticket } = s.dispatch("finish", {
    ...attempt(parent),
    stage: "Read",
    text: "launch independent reviewers",
    prepared: ["@a", "@b"].map((ref) => ({
      ...proposal("secret assignment " + ref, "Review"),
      ref,
    })),
    dependencies: ["@b", "@a"],
    links: [{ source: "@a", kind: "reviews", target: "@self" }],
  });
  assert.equal(ticket.dependencies, undefined);
  const a = created["@a"],
    other = created["@b"];
  const cq = { ...b, ticket_id: gather.id, detail_part: "relationships" };
  assert.deepEqual(s.dispatch("viewer-show", cq).children, undefined);
  assert.deepEqual(s.dispatch("viewer-show", cq).links, undefined);
  assert.throws(
    () => s.dispatch("viewer-show", { ...cq, ticket_id: a }),
    status(404),
  );

  const ca = take(s, b, { ...isol, ticket_id: a }),
    agent = attempt(ca);
  assert.deepEqual(
    s.dispatch("agent-find", { ...agent, search: "secret" }),
    [],
  );
  assert.equal(s.dispatch("agent-show", { ...agent, search: a }).ticket.id, a);
  assert.throws(
    () => s.dispatch("agent-show", { ...agent, search: other }),
    status(404),
  );
  assert.throws(
    () =>
      s.dispatch("finish", {
        ...agent,
        stage: "Review",
        text: "try",
        dependencies: [other],
      }),
    /unknown ticket reference/,
  );
  s.dispatch("finish", {
    ...attempt(ca),
    stage: "Review",
    text: "draft for A",
  });
  assert.throws(
    () => s.dispatch("agent-find", agent),
    status(409, 2, "finished"),
  );
  const files = [{ name: "evidence", digest: "known" }];
  const ca2 = take(s, b, { ...isol, ticket_id: a });
  s.dispatch("finish", {
    ...attempt(ca2),
    stage: "Done",
    text: "A verdict",
    files,
  });
  const cb = take(s, b, { ...isol, ticket_id: other });
  assert.deepEqual(s.dispatch("viewer-active-runs", b), []);
  s.dispatch("finish", { ...attempt(cb), stage: "Done", text: "B verdict" });
  const received = take(s, b, { ...isol, ticket_id: gather.id });
  assert.equal(received.ticket.confidential, true);
  assert.deepEqual(
    received.inputs?.map((v) => v.id),
    [other, a],
  );
  assert.doesNotMatch(
    JSON.stringify(received.inputs),
    /draft for A|secret assignment/,
  );
  assert.deepEqual(received.inputs?.[1].reports, [
    { revision: 3, text: "A verdict", files },
  ]);
  s.dispatch("finish", {
    ...attempt(received),
    stage: "Done",
    text: "final",
    prepared: [{ ...proposal("private descendant"), ref: "@child" }],
  });
  assert.deepEqual(
    s.dispatch("viewer-find", b).map((t) => t.id),
    [ordinary.id],
  );
  assert.throws(
    () => s.dispatch("viewer-show", { ...cq, revision: 1 }),
    status(404),
  );
});

test("a wait edge and an unrelated title edit do not authorize future private output", (t) => {
  const { store: s } = fixture(t);
  const b = board(s, {
    ...protectedBoard,
    stages: [
      ...protectedBoard.stages,
      { name: "Sealed", final: true, confidential: true },
    ],
  });
  const producer = seed(s, b),
    observer = seed(s, b, proposal("observer"));
  const isolated = (id: string) =>
    take(s, b, { isolated: true, ticket_id: id });
  const { ticket } = s.dispatch("finish", {
    ...attempt(isolated(observer.id)),
    stage: "Read",
    text: "wait",
    dependencies: [producer.id],
  });
  s.dispatch("edit", {
    ...b,
    request_id: newId(),
    ticket_id: ticket.id,
    expected: ticket.revision,
    ticket: { ...ticket, title: "renamed" },
  });
  s.dispatch("finish", {
    ...attempt(isolated(producer.id)),
    stage: "Sealed",
    text: "withheld report",
  });
  const next = isolated(observer.id);
  assert.equal(next.ticket.confidential, undefined);
  assert.equal(next.inputs, undefined);
  assert.ok(!JSON.stringify(next).includes(producer.id));
  const approved = seed(s, b, {
    ...proposal("recipient"),
    dependencies: [producer.id],
  });
  assert.equal(
    isolated(approved.id).inputs?.[0].reports?.[0].text,
    "withheld report",
  );
});

test("read projections keep telemetry out of viewer cards and ticket revisions", (t) => {
  const { store: s } = fixture(t);
  let now = Date.parse("2026-01-01T00:00:00Z") * 1000;
  s.now = () => now;
  const b = board(s),
    old = seed(s, b),
    recent = seed(s, b, proposal("recent")),
    c = take(s, b);
  const req = attempt(c);
  now += 1_234_000;
  const progress = {
    phase: "verifying",
    event: "tool completed",
    idle_ms: 5000,
  };
  const reply = s.dispatch("renew", { ...req, progress });
  assert.equal(Date.parse(reply.deadline) * 1000, now + s.lease);
  const [active] = s.dispatch("active-runs", b),
    [visible] = s.dispatch("viewer-active-runs", b);
  assert.equal(active.worker, "reader");
  assert.deepEqual(visible, {
    ...active,
    worker: "Worker 1",
    progress: { ...progress, idle_ms: 1234 },
  });
  for (const invalid of [
    { ...progress, event: "raw filename" },
    { ...progress, idle_ms: -1 },
    { phase: "setup", idle_ms: 1 },
  ]) {
    s.dispatch("renew", { ...req, progress: invalid });
    assert.equal(s.dispatch("active-runs", b)[0].progress, undefined);
  }

  const activity = { ...req, kind: "diagnostic", text: "opaque worker log" };
  s.dispatch("activity", activity);
  s.dispatch("activity", activity);
  assert.throws(
    () => s.dispatch("activity", { ...activity, text: "different" }),
    status(409),
  );
  const headers = s.dispatch("show", {
    ...req,
    detail_part: "activity",
  }).activity!;
  assert.equal(headers.length, 2); // includes the original human creation event
  assert.deepEqual([headers[0].id, headers[0].text], [req.request_id, ""]);
  const event = { ...req, detail_part: "event", activity_id: req.request_id };
  assert.equal(s.dispatch("show", event).activity?.[0].text, activity.text);
  assert.throws(
    () => s.dispatch("show", { ...event, ticket_id: recent.id }),
    status(404),
  );
  assert.throws(() => s.dispatch("viewer-show", event), status(404));
  const detail = s.dispatch("viewer-show", req);
  assert.equal(detail.activity, undefined);
  assert.equal(detail.ticket.revision, old.revision);
  assert.equal(detail.ticket.claim_id, undefined);
  assert.equal(
    s.dispatch("find", { ...b, board_order: true, limit: 1 })[0].id,
    old.id,
  );
  assert.equal(s.dispatch("find", { ...b, limit: 1 })[0].id, recent.id);
  assert.deepEqual(
    s
      .dispatch("find", {
        ...b,
        board_order: true,
        search: "INVESTIGATE RECENT",
      })
      .map((row) => [row.id, row.assignment]),
    [[recent.id, ""]],
  );
});

test("change pages preserve nanosecond bounds and the caller's original upper cursor", (t) => {
  const { store: s } = fixture(t);
  let now = Date.parse("2026-01-01T00:00:00Z") * 1000;
  s.now = () => now;
  const b = board(s);
  now++;
  const first = seed(s, b);
  now++;
  const second = seed(s, b);
  const from = "2026-01-01T01:00:00.000000999+01:00";
  const to = "2026-01-01T00:00:00.000002Z";
  const filtered = s.dispatch("changes", { ...b, from, to });
  assert.deepEqual(
    filtered.items.map((c) => c.ticket_id),
    [first.id],
  );
  assert.throws(
    () => s.dispatch("changes", { ...b, from: to, to: from }),
    status(400),
  );
  const start = s.dispatch("changes", { ...b, limit: 1 });
  const late = seed(s, b);
  const rest = s.dispatch("changes", {
    ...b,
    upper: start.upper,
    cursor: start.next,
  });
  assert.deepEqual(
    rest.items.map((c) => c.ticket_id),
    [first.id, second.id],
  );
  assert.deepEqual(
    s
      .dispatch("changes", { ...b, cursor: rest.next })
      .items.map((c) => c.ticket_id),
    [late.id],
  );
});

test("relationship pages count visible peers and preserve their original assignments", (t) => {
  const { store: s } = fixture(t),
    b = board(s, protectedBoard);
  const assignment = "📚".repeat(1601),
    focus = seed(s, b, { ...proposal("focus"), assignment });
  const visible = ["one", "two"].map((title) =>
    seed(s, b, { ...proposal(title), dependencies: [focus.id] }),
  );
  seed(s, b, { ...proposal("hidden", "Review"), dependencies: [focus.id] });
  const [first, second] = visible.map((v) => v.id).sort();
  s.dispatch("edit", {
    ...b,
    ticket: { ...proposal("renamed"), dependencies: [focus.id] },
    request_id: newId(),
    expected: 1,
    ticket_id: second,
  });
  const q = {
    ...b,
    ticket_id: focus.id,
    limit: 1,
    detail_part: "relationships",
  };
  const a = s.dispatch("viewer-show", q);
  assert.deepEqual(a.dependents, [first]);
  assert.equal(a.more_relations, true);
  assert.equal(a.focus_briefing, "📚".repeat(1600));
  const next = s.dispatch("viewer-show", { ...q, offset: 1 });
  assert.equal(next.more_relations, undefined);
  assert.deepEqual(Object.keys(next.peers ?? {}), [second]);
  assert.deepEqual(next.peers?.[second], {
    title: "renamed",
    stage: "Read",
    briefing: visible.find((v) => v.id === second)!.assignment,
  });
  const raw = JSON.stringify(q).replace(/}$/, ',"offset":9223372036854775807}');
  assert.deepEqual(s.dispatch("viewer-show", raw), {
    ticket: a.ticket,
    focus_briefing: a.focus_briefing,
  });
  assert.throws(
    () => s.dispatch("viewer-show", raw.replace("5807", "5808")),
    status(400),
  );
});

test("a schema upgrade preserves active leases and never grants old dependencies", (t) => {
  const f = fixture(t);
  let s = f.store;
  const b = board(s, protectedBoard),
    v = seed(s, b),
    c = take(s, b, { isolated: true });
  seed(s, b, { ...proposal("dependent"), dependencies: [v.id] });
  const path = join(f.dir, "boards", b.board_id + ".sqlite");
  const shard = sqliteDB(path);
  try {
    shard.exec(
      "ALTER TABLE dependencies DROP COLUMN deliver_private; ALTER TABLE claims DROP COLUMN checked_in; ALTER TABLE claims DROP COLUMN progress",
    );
  } finally {
    shard.close();
  }
  s = f.reopen();
  assert.equal(s.dispatch("active-runs", b)[0].ticket_id, v.id);
  s.dispatch("renew", attempt(c));
  const inspected = openBoardDB(path, b.board_id);
  try {
    assert.equal(
      inspected.prepare("SELECT deliver_private FROM dependencies").get()
        ?.deliver_private,
      0,
    );
  } finally {
    inspected.close();
  }
});

test("storage faults cannot be mistaken for empty boards or durable business rejections", (t) => {
  const { store: s, dir } = fixture(t),
    b = board(s);
  const path = join(dir, "boards", b.board_id + ".sqlite");
  const shard = sqliteDB(path);
  const create = { ...b, ticket: proposal("input"), request_id: "publish" };
  try {
    shard.exec(
      "CREATE TRIGGER fail_receipt BEFORE INSERT ON outcomes BEGIN SELECT RAISE(ABORT, 'write failed'); END",
    );
    assert.throws(() => s.dispatch("create", create), /write failed/);
    assert.deepEqual(s.dispatch("find", b), []);
    assert.equal(
      s.db.prepare("SELECT 1 FROM request_boards WHERE id='publish'").get(),
      undefined,
    );
    shard.exec("DROP TRIGGER fail_receipt");
    assert.equal(s.dispatch("create", create).status, "Ready");
  } finally {
    shard.close();
  }
  unlinkSync(path);
  assert.throws(() => s.dispatch("find", b), /unavailable/);
  assert.deepEqual(readdirSync(join(dir, "boards")), []);
});

test("missing policy tables, orphaned blobs and restore fences block ordinary opens", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "kanban-catalog-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, ".instance-restore-pending"), "");
  assert.throws(() => new Store(dir), /fenced/);
  const s = new Store(dir, undefined, true);
  s.db.exec("DROP TABLE members");
  s.close();
  unlinkSync(join(dir, ".instance-restore-pending"));
  assert.throws(() => new Store(dir), /incomplete catalog/);
  unlinkSync(join(dir, "catalog.sqlite"));
  writeFileSync(join(dir, "catalog.sqlite"), "");
  assert.throws(() => new Store(dir), /incomplete catalog/);
  unlinkSync(join(dir, "catalog.sqlite"));
  writeFileSync(join(dir, "boards", newId() + ".sqlite"), "orphan");
  assert.throws(() => new Store(dir), /without catalog/);
});
