import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import {
  readFile,
  readdir,
  rename,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { importPluginSource } from "./import-module.ts";
import {
  createWorkbenchFixture,
  createWorkerFixture,
  writePrivateFile,
} from "./workbench-command-fixture.ts";

const { deepScanCommand } = await importPluginSource(
  "src/workbench/deep-state.ts",
);
const linux = {
  skip: process.platform !== "linux" || !existsSync("/usr/bin/flock"),
};
async function fixture(t: TestContext) {
  const workbench = await createWorkbenchFixture(t);
  const { deepScan: run } = await workbench.command(
    "begin-deep-scan",
    workbench.request,
  );
  const { scanId, scanDir } = run;
  const db = workbench.openDatabase();
  const cmd = (command: string, fields = {}) =>
    deepScanCommand(command, workbench.state, { scanId, ...fields });
  const owner = { threadId: workbench.request.threadId };
  const read = async () => (await cmd("get-deep-scan", owner)).deepScan;
  const expire = (seconds = 300) =>
    db
      .prepare("UPDATE deep_scan_runs SET updated_at=?")
      .run(new Date(Date.now() - seconds * 1000).toISOString());
  const claim = () => cmd("claim-deep-scan-coordinator", owner);
  const worker = async (name: string) => {
    const { id, promptPath, artifactDir, resultPath } =
      await createWorkerFixture(run, name, "discovery");
    const update = (status: string, fields = {}) =>
      cmd("upsert-deep-scan-worker", {
        workerId: id,
        promptPath,
        artifactDir,
        kind: "discovery",
        status,
        ...fields,
      });
    await update("running");
    return { id, update, promptPath, artifactDir, resultPath };
  };
  return {
    db,
    cmd,
    read,
    expire,
    claim,
    worker,
    scanId,
    dir: scanDir as string,
  };
}

test(
  "a legacy Git scan without a resume digest stops at a subscription limit",
  linux,
  async (t) => {
    const { db, cmd, read } = await fixture(t);
    db.prepare(
      "UPDATE scans SET target_revision=?, source_scopes_json=json_remove(source_scopes_json, '$.resumeDigest')",
    ).run("a".repeat(40));
    await cmd("fail-deep-scan", {
      message: "You’ve hit your usage limit.",
      deepStatus: "interrupted",
    });
    const saved = await read();
    assert.equal(saved.status, "failed");
    assert.ok(!saved.resumeAvailable);
  },
);

test(
  "a worker refusal takes precedence over a concurrent subscription stop",
  linux,
  async (t) => {
    const { worker, cmd, read } = await fixture(t);
    const denied = await worker("denied");
    const errorMessage = "Request blocked by cyberPolicy.";
    await denied.update("failed", { errorMessage, terminalFailure: true });
    await cmd("fail-deep-scan", {
      message: "You’ve hit your usage limit.",
      deepStatus: "interrupted",
    });
    const saved = await read();
    assert.equal(saved.status, "failed");
    assert.equal(saved.error, errorMessage);
    assert.ok(!saved.resumeAvailable);
  },
);

test(
  "only the current valid heartbeat extends a coordinator lease",
  linux,
  async (t) => {
    const { claim, expire, dir } = await fixture(t);
    assert.equal((await claim()).deepScan.coordinatorGeneration, 2);
    const faults = ["link", "wrong generation", "malformed", "invalid date"];
    for (const [index, fault] of faults.entries()) {
      const generation = index + 2;
      expire();
      const name = `coordinator-heartbeat-${generation}.json`;
      const heartbeat = join(dir, "artifacts/deep_discovery", name);
      const current = {
        coordinatorGeneration: generation,
        updatedAt: new Date().toISOString(),
      };
      await writePrivateFile(heartbeat, JSON.stringify(current));
      assert.equal((await claim()).coordinatorDisposition, "observing");
      if (fault === "link") {
        await rename(heartbeat, heartbeat + ".saved");
        await symlink(heartbeat + ".saved", heartbeat);
      } else {
        if (fault === "wrong generation") current.coordinatorGeneration++;
        if (fault === "invalid date") current.updatedAt = "invalid";
        await writeFile(
          heartbeat,
          fault === "malformed" ? "{" : JSON.stringify(current),
        );
      }
      const results = await Promise.all([claim(), claim()]);
      assert.deepEqual(
        results.map((r) => r.coordinatorDisposition).sort(),
        ["adopted", "observing"],
        fault,
      );
      for (const { deepScan } of results)
        assert.equal(deepScan.coordinatorGeneration, generation + 1, fault);
    }
  },
);
test(
  "Legacy discovery observes the active-worker grace period and refunds an abandoned attempt",
  linux,
  async (t) => {
    const { worker, claim, expire } = await fixture(t);
    const w = await worker("abandoned");
    expire(60);
    const running = await claim();
    assert.equal(running.coordinatorDisposition, "observing");
    assert.equal(running.deepScan.workers[0].status, "running");
    expire(121);
    const successor = await claim();
    assert.equal(successor.coordinatorDisposition, "adopted");
    assert.equal(successor.deepScan.dispatchedCount, 0);
    assert.equal(successor.deepScan.workers[0].status, "canceled");
    await assert.rejects(w.update("running"), /current coordinator lease/);
  },
);

test(
  "Worker results and ordered merges accept only exact replays",
  linux,
  async (t) => {
    const { worker, cmd, read, dir } = await fixture(t);
    const w = await worker("immutable");
    const first = (await read()).workers[0];
    for (const sdkThreadId of [undefined, "worker-thread", "worker-thread"]) {
      const { deepScan } = await w.update("running", { sdkThreadId });
      assert.equal(deepScan.workers[0].startedAt, first.startedAt);
      assert.equal(deepScan.dispatchedCount, 1);
      assert.equal(deepScan.workers[0].sdkThreadId, sdkThreadId ?? null);
    }
    await writeFile(w.resultPath, "{}");
    await w.update("running", { resultManifestPath: w.resultPath });
    await rename(w.resultPath, w.resultPath + ".old");
    await assert.rejects(w.update("succeeded"), /Worker result manifest path/);
    const next = (await w.update("running", { attempt: 2 })).deepScan
      .workers[0];
    assert.equal(next.sdkThreadId, null);
    assert.equal(next.resultManifestPath, null);
    await assert.rejects(w.update("succeeded"), /requires a result manifest/);
    await writeFile(w.resultPath, "{}");
    const result = {
      resultManifestPath: w.resultPath,
      sdkThreadId: "worker-thread",
    };
    const accepted = await w.update("succeeded", result);
    assert.deepEqual(
      (await w.update("succeeded", result)).deepScan.workers,
      accepted.deepScan.workers,
    );
    const replacement = w.resultPath + ".other";
    await writeFile(replacement, "{}");
    for (const changed of [{ attempt: 3 }, { resultManifestPath: replacement }])
      await assert.rejects(
        w.update("succeeded", { ...result, ...changed }),
        /terminal state is immutable/,
      );
    assert.deepEqual((await read()).workers, accepted.deepScan.workers);

    const second = await worker("second");
    await writeFile(second.resultPath, "{}");
    await second.update("succeeded", { resultManifestPath: second.resultPath });
    const resultManifestPath = join(dir, "iteration.json");
    await writeFile(resultManifestPath, "{}");
    // Input order differs from completion order.
    const input = [second.id, w.id];
    const workerId = randomUUID();
    const record = (inputWorkerId: string[]) =>
      cmd("record-deep-scan-iteration", {
        workerId,
        inputWorkerId,
        resultManifestPath,
        noNewStreak: 1,
        consecutiveErrors: 0,
      });
    await assert.rejects(
      record([second.id, randomUUID()]),
      /not an unmerged completed scan/,
    );
    assert.deepEqual(
      (await read()).workers.map((w: { mergeState: string }) => w.mergeState),
      ["buffered", "buffered"],
    );
    const saved = await record(input);
    assert.deepEqual((await record(input)).deepScan, saved.deepScan);
    await assert.rejects(record(input.toReversed()), /other completed scans/);
    const persisted = await read();
    assert.deepEqual(persisted, saved.deepScan);
    assert.equal(persisted.workers.length, 3);
    assert.deepEqual(
      persisted.dedupInputs.map((row: object) => ({ ...row })),
      input.map((discoveryWorkerId, inputOrder) => ({
        dedupWorkerId: workerId,
        discoveryWorkerId,
        inputOrder,
      })),
    );
  },
);

test(
  "another writer cannot leave a failed scan running during draft recovery",
  linux,
  async (t) => {
    const { db, dir, cmd, read } = await fixture(t);
    await writeFile(join(dir, "findings.json"), "{}");
    db.exec("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)");
    const write = db.prepare("INSERT INTO unrelated DEFAULT VALUES");
    const exec = DatabaseSync.prototype.exec;
    t.mock.method(
      DatabaseSync.prototype,
      "exec",
      function (this: DatabaseSync, sql: string) {
        exec.call(this, sql);
        if (sql === "COMMIT") write.run();
      },
    );
    await cmd("fail-deep-scan", { message: "Failure" });
    assert.ok(db.prepare("SELECT 1 FROM unrelated").get());
    assert.equal((await read()).status, "failed");
  },
);

test(
  "a missing stage rolls back a stop with a saved worker draft",
  linux,
  async (t) => {
    const { db, cmd, dir, read, worker } = await fixture(t);
    const { resultPath } = await worker("pending");
    await writeFile(resultPath, "{}");
    const before = await read();
    await assert.rejects(
      cmd("fail-deep-scan", {
        message: "Failure",
        manifestPath: join(dir, "coordinator-manifest.json"),
        stagedManifestPath: join(dir, "missing.json"),
      }),
      /Staged Deep Scan manifest path/,
    );
    assert.deepEqual(await read(), before);
    assert.equal(
      db.prepare("SELECT status FROM scans").get()?.status,
      "running",
    );
    assert.equal(await readFile(resultPath, "utf8"), "{}");
  },
);

for (const failure of [false, true]) {
  test(
    `Staged ${failure ? "failure" : "deadline"} manifests are confined, transactional and replayable`,
    linux,
    async (t) => {
      const { db, cmd, read, dir } = await fixture(t);
      const manifestPath = join(dir, "coordinator-manifest.json");
      const stagedManifestPath = join(dir, "staged.json");
      const inventory = join(dir, "artifacts/02_discovery/in_scope_files.txt");
      const ledger = join(dir, "artifacts/02_discovery/candidate_ledger.jsonl");
      const action = (options = {}) =>
        cmd(failure ? "fail-deep-scan" : "finish-deep-scan", {
          manifestPath,
          stagedManifestPath,
          ...(failure ? { message: "Failure" } : { terminalReason: "capped" }),
          ...options,
        });
      await writeFile(manifestPath, "original");
      await writeFile(stagedManifestPath, "replacement");
      const outside = join(dir, "..", "outside.json");
      await writeFile(outside, "outside");
      await assert.rejects(
        action({ manifestPath: outside }),
        /inside the scan directory/,
      );
      if (!failure) {
        await assert.rejects(action(), /configured maximum/);
        db.exec("UPDATE deep_scan_runs SET created_at='2000-01-01T00:00:00Z'");
        await assert.rejects(action(), /canonical discovery artifacts/);
        await writePrivateFile(inventory, "fixture.py\n");
        await writeFile(ledger, "{}\n");
        await assert.rejects(action(), /saved iteration/);
        await writeFile(ledger, "");
      }
      db.exec(
        "CREATE TRIGGER fail_commit BEFORE UPDATE ON deep_scan_runs BEGIN SELECT RAISE(ABORT, 'do not commit'); END",
      );
      await assert.rejects(action(), /do not commit/);
      assert.equal((await read()).status, "running");
      assert.equal(await readFile(manifestPath, "utf8"), "original");
      assert.equal(await readFile(stagedManifestPath, "utf8"), "replacement");
      db.exec("DROP TRIGGER fail_commit");
      const { deepScan } = await action();
      assert.equal(deepScan.status, failure ? "failed" : "succeeded");
      assert.equal(deepScan.manifestPath, manifestPath);
      assert.equal(await readFile(manifestPath, "utf8"), "replacement");
      assert.equal(
        (await readdir(dir)).some((name) => name.endsWith(".backup")),
        false,
      );
      assert.deepEqual((await action()).deepScan, deepScan);
      await assert.rejects(
        action(
          failure ? { message: "Other" } : { terminalReason: "saturated" },
        ),
        /immutable/,
      );
      if (!failure) {
        assert.deepEqual(deepScan.canonicalArtifacts, {
          inScopeFilesPath: inventory,
          candidateLedgerPath: ledger,
        });
        await writeFile(ledger, "{}\n");
        await assert.rejects(read(), /empty candidate ledger/);
        db.prepare(
          "UPDATE deep_scan_runs SET canonical_inventory_path=?, canonical_finding_report_path='report',canonical_candidates_path='candidates',dedupe_report_path='dedup',seed_research_path='seed',work_ledger_path='work',raw_candidates_path='raw',coverage_ledger_path='coverage',findings_dir='findings'",
        ).run(inventory);
        assert.equal((await read()).canonicalArtifacts, null);
      }
    },
  );
}

test(
  "A legacy archive resolves its own manifest and worker paths even after checkout replacement",
  linux,
  async (t) => {
    const { dir, worker, db, read } = await fixture(t);
    const w = await worker("archived");
    const manifestPath = join(dir, "coordinator.json");
    db.prepare("UPDATE deep_scan_runs SET manifest_path=?").run(manifestPath);
    const archive = dir + ".previous-test";
    await rename(dir, archive);
    db.prepare("UPDATE scans SET scan_dir=?").run(archive);
    await writePrivateFile(manifestPath, "replacement");
    const state = await read();
    assert.equal(state.manifestPath, join(archive, "coordinator.json"));
    for (const field of ["artifactDir", "promptPath"] as const)
      assert.equal(state.workers[0][field], w[field].replace(dir, archive));
  },
);
