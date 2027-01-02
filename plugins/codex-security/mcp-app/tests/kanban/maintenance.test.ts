import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { test, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { Artifacts } from "../../src/kanban/artifacts.ts";
import {
  backupInstance,
  restoreInstance,
  reopenInstance,
} from "../../src/kanban/instance.ts";
import { exportBoard, importBoard } from "../../src/kanban/transfer.ts";
import { acquireServerLock } from "../../src/kanban/register.ts";
import { migrateLegacy } from "../../src/kanban/migration.ts";
import { Store } from "../../src/kanban/store.ts";
import { newId, openLocalBoard } from "../../src/kanban/index.ts";
import { writeArchive } from "../../src/kanban/archive.ts";

const entry = fileURLToPath(
  new URL("../../src/kanban/main.ts", import.meta.url),
);
const digestOf = (s: string | Buffer) =>
  createHash("sha256").update(s).digest("hex");
const body = "attachment content",
  digest = digestOf(body),
  stream = () => Readable.from([Buffer.from(body)]);
const employee = { employee_id: "owner" };

function directory(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "kanban-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
async function setup(t: TestContext) {
  const dir = directory(t);
  const blobs = new Artifacts(join(dir, "files"));
  const store = new Store(dir, (id) => blobs.published(id));
  await blobs.put(digest, stream());
  try {
    const board = store.dispatchAs(employee, "board-save", {
      request_id: newId(),
      board: {
        name: "Private review",
        stages: [
          { name: "Review", prompt: "Read the input.", confidential: true },
          { name: "Done", final: true },
        ],
      },
    });
    const board_id = board.id!;
    const ticket = store.dispatchAs(employee, "create", {
      board_id,
      request_id: newId(),
      ticket: {
        stage: "Review",
        assignment: "Read the attachment.",
        title: "First review",
        files: [{ name: "evidence", digest }],
      },
    });
    const grant = store.dispatchAs(employee, "worker-grant", { board_id });
    store.dispatchAs({ grant_id: grant.id }, "claim", {
      board_id,
      isolated: true,
      worker: "a",
    });
    return { dir, blobs, board_id, grant, ticket_id: ticket.id };
  } finally {
    store.close();
  }
}
function verifyRestored(
  dir: string,
  q: { board_id: string; ticket_id: string },
) {
  const restored = new Store(dir);
  try {
    const { ticket } = restored.dispatchAs(employee, "show", q);
    assert.equal(ticket.confidential, true);
    assert.equal(ticket.files?.[0].digest, digest);
    assert.equal(ticket.claim_id, undefined);
    assert.ok(restored.hasProtectedDefinitions());
    assert.equal(
      readFileSync(new Artifacts(join(dir, "files")).path(digest), "utf8"),
      body,
    );
  } finally {
    restored.close();
  }
}

test("concurrent duplicate uploads, failed digests, interrupted streams, and same-size corruption", async (t) => {
  const blobs = new Artifacts(directory(t));
  await Promise.all([blobs.put(digest, stream()), blobs.put(digest, stream())]);
  assert.equal(blobs.published(digest), true);
  await assert.rejects(blobs.put(digestOf("different"), stream()), /mismatch/);
  await assert.rejects(
    blobs.put(digest, stream(), { signal: AbortSignal.abort() }),
    { name: "AbortError" },
  );
  writeFileSync(blobs.path(digest), body.toUpperCase());
  await assert.rejects(blobs.put(digest, stream()), /mismatch/);
  assert.equal(blobs.published(digest), false);
  assert.deepEqual(readdirSync(join(blobs.root, ".tmp")), []);
});

test("live export round-trips private history and releases the restored lease", async (t) => {
  const { dir, board_id, ticket_id } = await setup(t),
    archive = join(dir, "board.zip");
  const store = new Store(dir);
  try {
    await exportBoard(dir, board_id, archive, entry);
    assert.ok(
      store.dispatchAs(employee, "show", { board_id, ticket_id }).ticket
        .claim_id,
    );
    await assert.rejects(exportBoard(dir, board_id, archive, entry), {
      code: "EEXIST",
    });
  } finally {
    store.close();
  }
  const dest = directory(t);
  assert.equal(
    await importBoard(dest, archive, employee.employee_id),
    board_id,
  );
  verifyRestored(dest, { board_id, ticket_id });
  await assert.rejects(
    importBoard(dest, archive, employee.employee_id),
    /already exists/,
  );
});

test("cold restore fences serving, requires reviewed access, and revokes old credentials", async (t) => {
  const { dir, board_id, ticket_id, grant } = await setup(t),
    dest = directory(t),
    file = join(dir, "instance.zip");
  await assert.rejects(backupInstance(dir, file, true), /active claim/);
  await backupInstance(dir, file);
  await restoreInstance(dest, file);
  assert.throws(() => new Store(dest), /fenced/);
  const bad = join(dest, "incomplete.json");
  writeFileSync(bad, "{}");
  assert.throws(() => reopenInstance(dest, bad), /every board/);
  assert.throws(() => new Store(dest), /fenced/);
  reopenInstance(dest, join(dest, "recovery-members.json"));
  verifyRestored(dest, { board_id, ticket_id });
  const store = new Store(dest);
  try {
    assert.throws(
      () => store.authenticateGrant(grant.secret),
      /authentication required/,
    );
  } finally {
    store.close();
  }
  await assert.rejects(restoreInstance(dest, file), /fresh empty/);
});

test("a local instance stays local unless the operator assigns an owner", async (t) => {
  const dir = directory(t);
  const local = openLocalBoard({ dataDir: dir });
  const { id } = await local.call("board-save", {
    request_id: newId(),
    board: { name: "Local", stages: [{ name: "Done", final: true }] },
  });
  local.close();
  assert.ok(id);
  const file = join(dir, "backup.zip");
  await backupInstance(dir, file);
  for (const hosted of [false, true]) {
    const dest = directory(t);
    await restoreInstance(dest, file);
    const members = join(dest, "recovery-members.json");
    if (hosted)
      writeFileSync(
        members,
        JSON.stringify({ [id]: [{ ...employee, role: "owner" }] }),
      );
    reopenInstance(dest, members);
    const open = () => openLocalBoard({ dataDir: dest });
    if (hosted) assert.throws(open, /hosted/);
    else {
      const restored = open();
      assert.equal((await restored.call("boards", {}))[0].id, id);
      restored.close();
    }
  }
});

test("reject corrupt backups without publishing or extracting arbitrary files", async (t) => {
  const { dir, board_id, blobs } = await setup(t),
    archive = join(dir, "board.zip");
  writeFileSync(blobs.path(digest), "corrupt");
  await assert.rejects(
    exportBoard(dir, board_id, archive, entry),
    /checksum mismatch/,
  );
  assert.ok(!readdirSync(dir).includes("board.zip"));
  const path = join(dir, "catalog.sqlite");
  await writeArchive(
    archive,
    [
      { name: "catalog.sqlite", path },
      { name: "unexpected", path },
    ],
    "kanban-instance-v1.json",
    (sums) => JSON.stringify(sums),
  );
  const dest = directory(t);
  await assert.rejects(restoreInstance(dest, archive), /unexpected/);
  assert.deepEqual(readdirSync(dest), []);
});

test("legacy split preserves source bytes, protected board and request history", async (t) => {
  const { dir, board_id, ticket_id } = await setup(t),
    dest = directory(t),
    source = join(dest, "kanban.sqlite");
  copyFileSync(join(dir, "boards", board_id + ".sqlite"), source);
  const original = digestOf(readFileSync(source));
  const lock = acquireServerLock(dest);
  try {
    assert.throws(() => acquireServerLock(dest), /exclusively/);
    migrateLegacy(dest);
  } finally {
    lock.close();
  }
  assert.equal(digestOf(readFileSync(source)), original);
  const s = new Store(dest);
  try {
    assert.deepEqual(s.dispatch("show", { board_id, ticket_id }).ticket.files, [
      { name: "evidence", digest },
    ]);
    assert.equal(s.hasProtectedDefinitions(), true);
  } finally {
    s.close();
  }
  assert.throws(() => migrateLegacy(dest), /already exists/);
});

// Optional differential check. Ordinary tests and distributed packages need no Go toolchain.
test(
  "board and instance archives transfer in both directions with a reference executable",
  { skip: !process.env.KANBAN_REFERENCE_CLI },
  async (t) => {
    const go = (...args: string[]) =>
      promisify(execFile)(process.env.KANBAN_REFERENCE_CLI!, args);
    const { dir, board_id, ticket_id } = await setup(t),
      query = { board_id, ticket_id };
    const archive = (name: string) => join(dir, name + ".zip");
    const tsDest = directory(t),
      goDest = directory(t);
    await exportBoard(dir, board_id, archive("ts"), entry);
    await go(
      "board-import",
      "--data",
      goDest,
      "--owner",
      employee.employee_id,
      "--file",
      archive("ts"),
    );
    verifyRestored(goDest, query);
    await go(
      "board-export",
      "--data",
      dir,
      "--board",
      board_id,
      "--file",
      archive("go"),
    );
    await importBoard(tsDest, archive("go"), employee.employee_id);
    verifyRestored(tsDest, query);

    const coldGo = directory(t),
      coldTs = directory(t);
    await backupInstance(dir, archive("ts-instance"));
    await go(
      "instance-restore",
      "--data",
      coldGo,
      "--file",
      archive("ts-instance"),
    );
    await go(
      "instance-reopen",
      "--data",
      coldGo,
      "--members",
      join(coldGo, "recovery-members.json"),
    );
    verifyRestored(coldGo, query);
    await go(
      "instance-backup",
      "--data",
      dir,
      "--file",
      archive("go-instance"),
    );
    await restoreInstance(coldTs, archive("go-instance"));
    reopenInstance(coldTs, join(coldTs, "recovery-members.json"));
    verifyRestored(coldTs, query);
  },
);
