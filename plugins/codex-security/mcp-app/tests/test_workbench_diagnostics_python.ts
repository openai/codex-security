import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test, type TestContext } from "node:test";
import { importSource } from "./import-module.ts";
import {
  createWorkbenchFixture,
  createWorkerFixture,
} from "./workbench-command-fixture.ts";

const { WorkbenchDeepScanStore } = await importSource("src/deep-scan/store.ts");
const longMessage =
  "Synthetic diagnostic detail.\n".repeat(200) + "Final diagnostic cause.";
const legacyMessage = `${"Saved diagnostic. ".repeat(100)}\n...[truncated; sha256:${"0".repeat(64)}]`;

test("standard failure replay retains a saved legacy diagnostic", async (t) => {
  const { command, targetPath, scanRoot, openDatabase } =
    await createWorkbenchFixture(t);
  const workspaceId = randomUUID();
  const setup = { workspaceId, targetPath, scope: ".", mode: "standard" };
  await command("create-workspace", setup);
  await command("save-workspace", setup);
  const { results } = await command("start-scan", { workspaceId, scanRoot });
  const { scanId } = results;
  openDatabase()
    .prepare("UPDATE scans SET handoff_status = 'delivered' WHERE id = ?")
    .run(scanId);
  for (const message of [legacyMessage, "Different later error"]) {
    const { scan } = await command("fail-scan", { scanId, message });
    assert.equal(scan.failureMessage, legacyMessage);
  }
});

async function diagnosticRun(t: TestContext) {
  const fixture = await createWorkbenchFixture(t);
  const observed = t.mock.fn(fixture.runWorkbench);
  const store = new WorkbenchDeepScanStore(observed);
  const run = await store.begin(fixture.request);
  const { scanId } = run;
  const { threadId, scanRoot } = fixture.request;
  const resume = () => store.begin({ scanId, threadId, scanRoot });
  async function replay() {
    const { arguments: args, result } = observed.mock.calls.at(-1)!;
    const repeated = await fixture.runWorkbench(...args);
    assert.deepEqual(repeated.deepScan, (await result).deepScan);
  }
  return { ...fixture, store, run, scanId, threadId, resume, replay };
}

for (const [label, status, message] of [
  ["full", "failed", longMessage],
  ["legacy", "canceled", legacyMessage],
] as const) {
  const changed = message + " Extra detail.";
  test(`a ${status} worker retains its ${label} diagnostic on replay and resume`, async (t) => {
    const { store, run, replay, resume } = await diagnosticRun(t);
    const worker = await createWorkerFixture(run, label, "discovery");
    await store.updateWorker({ ...worker, status: "running" });
    const replaceableFailureKind =
      status === "canceled" ? "transient_error" : undefined;
    const fail = (error: string) =>
      store.updateWorker({ ...worker, status, replaceableFailureKind, error });
    assert.equal((await fail(message)).error, message);
    await replay();
    assert.equal((await resume()).persistedWorkers[0].error, message);
    await assert.rejects(fail(changed), /terminal state is immutable/);
  });

  test(`a failed run retains its ${label} diagnostic on replay and resume`, async (t) => {
    const { store, scanId, threadId, command, openDatabase, replay, resume } =
      await diagnosticRun(t);
    const failed = await store.fail(scanId, message);
    assert.equal(failed.status, "failed");
    assert.equal(failed.error, message);
    const { scan } = await command("get-scan", { scanId });
    assert.equal(scan.failureMessage, message);
    await replay();
    assert.equal((await resume()).error, message);
    await assert.rejects(
      store.fail(scanId, changed),
      /terminal failure state is immutable/,
    );
    if (label === "legacy") return;

    const publication = message.replaceAll("diagnostic", "publication");
    const expected = publication + "\nOriginal Deep Scan failure:\n" + message;
    const recorded = await store.recordStoppedPublicationFailure(
      scanId,
      publication,
    );
    assert.equal(recorded.error, expected);
    assert.equal((await store.get(scanId, threadId)).error, expected);
    const stored = openDatabase()
      .prepare(
        "SELECT error_message, publication_error_message FROM deep_scan_runs WHERE scan_id = ?",
      )
      .get(scanId);
    assert.equal(stored?.error_message, message);
    assert.equal(stored?.publication_error_message, publication);
  });
}
