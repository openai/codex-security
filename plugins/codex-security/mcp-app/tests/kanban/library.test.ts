import { equal, deepEqual, rejects, throws } from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { test } from "node:test";
import { openLocalBoard, connectBoard, newId } from "../../src/kanban/index.ts";
import { acquireServerLock } from "../../src/kanban/register.ts";
import { startStandalone } from "../../src/kanban/standalone.ts";

test("atomic seeding, bounded reads, and attachments across embedded and authenticated coordinators", async (t) => {
  const data = await mkdtemp(join(tmpdir(), "board-library-"));
  const options = {
    data,
    listen: "127.0.0.1:0",
    token: "editor",
    viewerToken: "reader",
  };
  const local = openLocalBoard({ dataDir: data });
  let closeServer: (() => Promise<void>) | undefined;
  t.after(async () => {
    local.close();
    await closeServer?.();
    await rm(data, { recursive: true, force: true });
  });
  const { id: board_id } = await local.call("board-save", {
    request_id: newId(),
    board: {
      name: "Audit",
      stages: [
        { name: "Reveal", prompt: "Inspect.", confidential: true },
        { name: "Done", final: true },
      ],
    },
  });
  throws(() => acquireServerLock(data), /exclusively/);
  await rejects(startStandalone({ ...options, token: "", viewerToken: "" }));
  const { url, close } = await startStandalone(options);
  closeServer = close;
  await rejects(startStandalone(options));
  const remote = connectBoard({ url, token: options.token });
  const viewer = connectBoard({ url, token: options.viewerToken });
  await writeFile(join(data, "report"), "evidence");
  const file = await local.put(join(data, "report"));
  const a = {
    title: "a",
    stage: "Reveal",
    assignment: "Check.",
    files: [file],
  };
  const b = { ...a, title: "b" };
  await rejects(
    remote.call("create-batch", {
      board_id,
      request_id: newId(),
      tickets: [a, { ...b, stage: "typo" }],
    }),
  );
  deepEqual((await local.call("ticket-page", { board_id })).tickets, []);
  const seed = { board_id, request_id: newId(), tickets: [a, b] };
  const created = await remote.call("create-batch", seed);
  deepEqual(await local.call("create-batch", seed), created);
  const {
    tickets,
    next: cursor,
    upper,
  } = await remote.call("ticket-page", { board_id, limit: 1 });
  equal(tickets.length, 1);
  equal(tickets[0].id, created[0].id);
  await local.call("create", {
    board_id,
    request_id: newId(),
    ticket: { ...a, title: "later" },
  });
  const next = await local.call("ticket-page", { board_id, cursor, upper });
  deepEqual(
    next.tickets.map((t) => t.id),
    [created[1].id],
  );
  equal(next.next, upper);
  deepEqual(await local.call("viewer-stage-counts", { board_id }), []);
  deepEqual(await remote.call("stage-counts", { board_id }), [
    { stage: "Reveal", total: 3 },
  ]);
  await rejects(viewer.call("ticket-page", { board_id }));
  await rejects(viewer.call("create-batch", { ...seed, request_id: newId() }));
  await remote.get(file, join(data, "copy"));
  equal(await readFile(join(data, "copy"), "utf8"), "evidence");

  local.close();
  await rejects(local.call("ticket-page", { board_id }), /closed/);
  const reopened = openLocalBoard({ dataDir: data });
  try {
    equal((await reopened.call("ticket-page", { board_id })).tickets.length, 3);
  } finally {
    reopened.close();
  }
  await close();
  closeServer = undefined;
  acquireServerLock(data).close();
});
