import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test, type TestContext } from "node:test";
import {
  createWorkbenchFixture,
  createWorkerFixture,
} from "./workbench-command-fixture.ts";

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
  const { command, request, openDatabase } = await createWorkbenchFixture(t);
  const { deepScan } = await command("begin-deep-scan", request);
  const { scanId } = deepScan;
  const byId = { threadId: request.threadId, scanId };
  return { command, scanId, deepScan, openDatabase, byId };
}

for (const [label, status, message] of [
  ["full", "failed", longMessage],
  ["legacy", "canceled", legacyMessage],
] as const) {
  const changed = message + " Extra detail.";
  test(`a ${status} worker retains its ${label} diagnostic on replay and resume`, async (t) => {
    const { command, scanId, deepScan, byId } = await diagnosticRun(t);
    const worker = await createWorkerFixture(deepScan, label, "discovery");
    const { id: workerId, kind, promptPath, artifactDir } = worker;
    const fields = { scanId, workerId, kind, promptPath, artifactDir };
    const update = "upsert-deep-scan-worker";
    await command(update, { ...fields, status: "running" });
    const replaceableFailureKind =
      status === "canceled" ? "transient_error" : undefined;
    const terminal = { ...fields, status, replaceableFailureKind };
    const fail = (errorMessage: string) =>
      command(update, { ...terminal, errorMessage });
    const { deepScan: failed } = await fail(message);
    assert.equal(failed.workers[0].error, message);
    assert.deepEqual((await fail(message)).deepScan, failed);
    assert.equal(
      (await command("begin-deep-scan", byId)).deepScan.workers[0].error,
      message,
    );
    await assert.rejects(fail(changed), /terminal state is immutable/);
  });

  test(`a failed run retains its ${label} diagnostic on replay and resume`, async (t) => {
    const { scanId, command, byId, openDatabase } = await diagnosticRun(t);
    const fail = (message: string) =>
      command("fail-deep-scan", { scanId, message });
    const { deepScan: failed } = await fail(message);
    assert.equal(failed.status, "failed");
    assert.equal(failed.error, message);
    const { scan } = await command("get-scan", { scanId });
    assert.equal(scan.failureMessage, message);
    assert.deepEqual((await fail(message)).deepScan, failed);
    assert.equal(
      (await command("begin-deep-scan", byId)).deepScan.error,
      message,
    );
    await assert.rejects(fail(changed), /terminal failure state is immutable/);
    if (label === "legacy") return;

    const publication = message.replaceAll("diagnostic", "publication");
    const expected = publication + "\nOriginal Deep Scan failure:\n" + message;
    const { deepScan } = await command("record-deep-scan-publication-failure", {
      scanId,
      message: publication,
    });
    assert.equal(deepScan.error, expected);
    const fetched = await command("get-deep-scan", byId);
    assert.equal(fetched.deepScan.error, expected);
    const stored = openDatabase()
      .prepare(
        "SELECT error_message, publication_error_message FROM deep_scan_runs WHERE scan_id = ?",
      )
      .get(scanId);
    assert.equal(stored?.error_message, message);
    assert.equal(stored?.publication_error_message, publication);
  });
}
