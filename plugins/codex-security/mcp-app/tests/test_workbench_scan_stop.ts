import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  existsSync,
  writeFileSync,
  unlinkSync,
  mkdirSync,
  readFileSync,
} from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { bundledMcpUrl, importSource } from "./import-module.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

const helper = fileURLToPath(bundledMcpUrl("helpers"));
test(
  "failure between import draft writes records Python's warning without publishing",
  { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
  async (t) => {
    const { stopScan } = await importSource("src/workbench/scan-stop.ts");
    const {
      command,
      openDatabase,
      scanRoot,
      state,
      targetPath: repository,
    } = await createWorkbenchFixture(t);
    const message = "interrupted import";
    async function draft(name: string) {
      const scanDir = join(scanRoot, name);
      mkdirSync(scanDir, { recursive: true, mode: 0o700 });
      const { scanId } = await command(
        "register-cli-scan",
        { repository, scanDir, registrationJsonStdin: true },
        JSON.stringify({
          recipe: {
            repository,
            mode: "standard",
            target: { kind: "repository", paths: [] },
            config: {},
            import: { format: "json" },
          },
        }),
      );
      const path = join(scanDir, "scan-manifest.json");
      const manifest = JSON.stringify({
        scan: {
          target: { kind: "directory_snapshot" },
          reviewState: { surfaces: [], deferred: [], explicitExclusions: [] },
        },
      });
      writeFileSync(path, manifest);
      return { scanId, scanDir, path, manifest };
    }
    const { scanId, scanDir, path, manifest } = await draft("native");
    const reference = await draft("python");
    const expected = await command("fail-scan", {
      scanId: reference.scanId,
      message,
    });
    const db = openDatabase();
    const fail = () => stopScan(db, state, "fail-scan", { scanId, message });
    const checkpoint = join(scanDir, "checkpoint-head.json");
    writeFileSync(checkpoint, "{}");
    assert.deepEqual(await fail(), { requiresPython: true });
    unlinkSync(checkpoint);
    writeFileSync(path, JSON.stringify({ scan: { artifacts: [{}] } }));
    assert.deepEqual(await fail(), { requiresPython: true });
    writeFileSync(path, manifest);
    db.prepare("UPDATE scans SET seal_manifest_digest='pinned' WHERE id=?").run(
      scanId,
    );
    assert.deepEqual(await fail(), { requiresPython: true });
    db.prepare("UPDATE scans SET seal_manifest_digest=NULL WHERE id=?").run(
      scanId,
    );
    await assert.rejects(
      stopScan(db, state, "fail-scan", {
        scanId,
        message,
        claimToken: randomUUID(),
      }),
      /another continuation/,
    );
    assert.equal(
      db.prepare("SELECT status FROM scans WHERE id=?").get(scanId)!.status,
      "running",
    );
    const result = await fail();
    assert.deepEqual(result.scan.warnings, expected.scan.warnings);
    assert.equal(result.scan.resultsRecoveryNeeded, false);
    assert.deepEqual(result, await command("get-scan", { scanId }));
    assert.equal(readFileSync(path, "utf8"), manifest);
    assert.equal(existsSync(join(scanDir, "findings.json")), false);
    assert.deepEqual(await fail(), result);
  },
);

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
