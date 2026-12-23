import assert from "node:assert/strict";
import { test } from "node:test";
import {
  createWorkbenchFixture,
  createWorkerFixture,
} from "./workbench-command-fixture.ts";

const long =
  "Synthetic diagnostic detail.\n".repeat(200) + "Final diagnostic cause.";
const legacy =
  "Saved diagnostic. ".repeat(100) +
  "\n...[truncated; sha256:" +
  "0".repeat(64) +
  "]";

for (const [status, message] of [
  ["failed", long],
  ["canceled", legacy],
] as const) {
  test(
    "Deep worker diagnostics survive replay and resume for " +
      status +
      " workers",
    async (t) => {
      const { command, request } = await createWorkbenchFixture(t);
      const { deepScan } = await command("begin-deep-scan", request);
      const { scanId } = deepScan;
      const {
        id: workerId,
        artifactDir,
        promptPath,
      } = await createWorkerFixture(deepScan, "diagnostic-worker", "discovery");
      const worker = {
        scanId,
        workerId,
        artifactDir,
        promptPath,
        kind: "discovery",
      };
      await command("upsert-deep-scan-worker", {
        ...worker,
        status: "running",
      });
      const failure = (errorMessage: string) =>
        command("upsert-deep-scan-worker", {
          ...worker,
          status,
          errorMessage,
          ...(status === "canceled"
            ? { replaceableFailureKind: "transient_error" }
            : {}),
        });
      const { workers } = (await failure(message)).deepScan;
      assert.equal(workers[0].error, message);
      assert.deepEqual((await failure(message)).deepScan.workers, workers);
      const resumed = await command("begin-deep-scan", {
        scanId,
        threadId: request.threadId,
      });
      assert.equal(resumed.deepScan.workers[0].error, message);
      await assert.rejects(
        failure(message + " Extra detail."),
        /terminal state is immutable/,
      );
    },
  );
  test(
    "Deep failures retain " +
      (message === long ? "long" : "legacy") +
      " diagnostics on exact replay",
    async (t) => {
      const { command, request, openDatabase } =
        await createWorkbenchFixture(t);
      const { scanId } = (await command("begin-deep-scan", request)).deepScan;
      const fail = async (message: string) =>
        (await command("fail-deep-scan", { scanId, message })).deepScan;
      const stopped = await fail(message);
      assert.equal(stopped.status, "failed");
      assert.equal(stopped.error, message);
      assert.equal(
        (await command("get-scan", { scanId })).scan.failureMessage,
        message,
      );
      assert.deepEqual(await fail(message), stopped);
      const owner = { scanId, threadId: request.threadId };
      assert.equal(
        (await command("begin-deep-scan", owner)).deepScan.error,
        message,
      );
      await assert.rejects(
        fail(message + " Extra detail."),
        /terminal failure state is immutable/,
      );
      if (message !== long) return;
      const publication =
        "Synthetic publication detail.\n".repeat(200) +
        "Final publication cause.";
      const recorded = await command("record-deep-scan-publication-failure", {
        scanId,
        message: publication,
      });
      const expected =
        publication + "\nOriginal Deep Scan failure:\n" + message;
      assert.equal(recorded.deepScan.error, expected);
      assert.equal((await fail(message)).error, expected);
      assert.equal(
        (await command("get-deep-scan", owner)).deepScan.error,
        expected,
      );
      const stored = openDatabase()
        .prepare(
          "SELECT error_message, publication_error_message FROM deep_scan_runs WHERE scan_id=?",
        )
        .get(scanId)!;
      assert.equal(stored.error_message, message);
      assert.equal(stored.publication_error_message, publication);
    },
  );
}
