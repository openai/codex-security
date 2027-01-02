import assert from "node:assert/strict";
import { test } from "node:test";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";
import { pipedWorkbench } from "./support/commands.ts";

test("observed paths survive retries without changing confirmed scan coverage", async (t) => {
  const { registerStandard, command, state, openDatabase } =
    await createWorkbenchFixture(t);
  const { scanId } = await registerStandard("first");
  const read = async () => (await command("get-scan", { scanId })).scan;
  const save = (id: string, paths: string[], threadId = "parent") =>
    pipedWorkbench(state, "record-observed-files", {
      scanId: id,
      files: paths.map((path) => ({ path, threadId, callId: "read" })),
    });
  const initial = await read();
  assert.deepEqual(initial.observedFilesRead, {
    count: null,
    observedAt: null,
  });
  assert.equal(save(scanId, []).count, 0);
  const db = openDatabase();
  for (const invalid of [
    "../secret",
    "/outside",
    "C:/drive",
    "src\\a.py",
    "",
    ".",
    "src/../a.py",
    "./file",
    "bad\0name",
  ])
    assert.throws(() => save(scanId, ["never-recorded.py", invalid]));
  assert.equal((await read()).observedFilesRead.count, 0);
  assert.equal(save(scanId, ["a.py", "a.py"]).count, 1);
  assert.equal(save(scanId, ["a.py", "b.py"], "worker").count, 2);
  assert.equal(save(scanId, ["c.py"], "resumed").count, 3);
  const summary = save(scanId, []);
  assert.equal(summary.count, 3);
  assert.ok(summary.observedAt);
  const saved = await read();
  assert.deepEqual(saved.observedFilesRead, summary);
  assert.deepEqual(saved.progress.coverage, initial.progress.coverage);
  assert.equal(saved.updatedAt, initial.updatedAt);
  const other = await registerStandard("other");
  assert.equal(save(other.scanId, ["a.py"]).count, 1);
  assert.equal((await read()).observedFilesRead.count, 3);
  assert.equal(
    db
      .prepare(
        "SELECT thread_id FROM scan_observed_files WHERE scan_id=? AND path='a.py'",
      )
      .get(scanId)?.thread_id,
    "parent",
  );
  db.prepare("DELETE FROM scans WHERE id=?").run(scanId);
  assert.equal(
    db.prepare("SELECT count(*) AS n FROM scan_observed_files").get()?.n,
    1,
  );
});
