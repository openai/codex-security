import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, writeFileSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { bundledMcpUrl } from "./import-module.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

const helper = fileURLToPath(bundledMcpUrl("helpers"));
test(
  "stopping scans checks ownership, defers evidence before writes and keeps the first outcome",
  { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
  async (t) => {
    const { command, request, openDatabase, state } =
      await createWorkbenchFixture(t);
    const { deepScan } = await command("begin-deep-scan", request);
    const scanId = deepScan.scanId;
    const db = openDatabase();
    const invoke = (name: string, fields: Record<string, string>) =>
      JSON.parse(
        execFileSync(process.execPath, [helper, name], {
          encoding: "utf8",
          stdio: "pipe",
          env: { ...process.env, CODEX_HOME: join(state, "../codex-home") },
          input: JSON.stringify({
            stateDirectory: state,
            payload: { scanId, ...fields },
          }),
        }),
      );
    const stateOfScan = () =>
      db.prepare("SELECT * FROM scans WHERE id=?").get(scanId);
    const claimToken = randomUUID();
    db.prepare(
      "UPDATE scans SET handoff_claim_token=?, continuation_thread_id='owner' WHERE id=?",
    ).run(claimToken, scanId);
    const before = stateOfScan();
    assert.throws(
      () => invoke("cancel-scan", { threadId: "other" }),
      /owning Codex thread/,
    );
    assert.throws(
      () => invoke("fail-scan", { message: "no claim" }),
      /another continuation/,
    );
    assert.throws(
      () =>
        invoke("fail-scan", {
          claimToken,
          message: "bad receipt",
          costJson: "{}",
        }),
      /must include a model/,
    );
    const path = join(deepScan.scanDir, "checkpoint-head.json");
    writeFileSync(path, "{}");
    assert.deepEqual(invoke("cancel-scan", { threadId: "owner" }), {
      requiresPython: true,
    });
    assert.deepEqual(stateOfScan(), before);
    unlinkSync(path);
    const result = invoke("cancel-scan", { threadId: "owner" });
    assert.equal(result.canceledScanId, scanId);
    assert.ok(result.results.canceledAt);
    assert.equal(
      db
        .prepare("SELECT status FROM deep_scan_runs WHERE scan_id=?")
        .get(scanId)?.status,
      "canceled",
    );
    assert.deepEqual(
      result,
      await command("cancel-scan", { scanId, threadId: "owner" }),
    );
    assert.deepEqual(
      invoke("fail-scan", { claimToken, message: "late failure" }),
      await command("get-scan", { scanId }),
    );
  },
);
