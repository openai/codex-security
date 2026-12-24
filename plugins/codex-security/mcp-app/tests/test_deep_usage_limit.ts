import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { cp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { importPluginSource } from "./import-module.ts";
import {
  createWorkbenchFixture,
  createWorkerFixture,
  writePrivateFile,
} from "./workbench-command-fixture.ts";
import {
  createRepositoryHistory,
  gitPath,
} from "./workbench-repository-fixture.ts";

const { deepScanCommand } = await importPluginSource(
  "src/workbench/deep-state.ts",
);
function gitTest(
  name: string,
  body: (
    fixture: Awaited<ReturnType<typeof createRepositoryHistory>>,
  ) => Promise<void>,
) {
  test(name, { skip: !existsSync(gitPath) }, async (t) =>
    body(await createRepositoryHistory(t)),
  );
}
const quota = "You’ve hit your usage limit. Try again later.";
const policy = "The input was rejected by the content policy.";

async function launch(
  fixture: Awaited<ReturnType<typeof createWorkbenchFixture>>,
) {
  const { state, request } = fixture;
  const workflowVersion = "deep-scan-mcp/v1";
  const { deepScan: run } = await deepScanCommand("begin-deep-scan", state, {
    ...request,
    model: "original",
    reasoningEffort: "high",
    workflowVersion,
  });
  const { scanId } = run;
  const owner = { scanId, threadId: request.threadId };
  const start = (coordinatorGeneration?: number, fields = {}) =>
    deepScanCommand("begin-deep-scan", state, {
      ...owner,
      workflowVersion,
      model: "later",
      reasoningEffort: "max",
      coordinatorGeneration,
      ...fields,
    });
  const claim = () =>
    deepScanCommand("claim-deep-scan-coordinator", state, owner);
  const pause = async (coordinatorGeneration = 2, message = quota) =>
    (
      await deepScanCommand("fail-deep-scan", state, {
        scanId,
        coordinatorGeneration,
        message,
        deepStatus: "usage_limit",
      })
    ).deepScan;
  const dispatch = async (label: string, coordinatorGeneration = 2) => {
    const {
      id: workerId,
      resultPath,
      ...worker
    } = await createWorkerFixture(run, label, "discovery");
    const update = (status: string, fields = {}) =>
      deepScanCommand("upsert-deep-scan-worker", state, {
        ...worker,
        workerId,
        status,
        coordinatorGeneration,
        ...fields,
      });
    await update("running");
    return { update, resultPath };
  };
  await claim();
  const db = fixture.openDatabase();
  const expire = () =>
    db.exec("UPDATE deep_scan_runs SET updated_at='2000-01-01T00:00:00Z'");
  return { start, claim, pause, dispatch, owner, db, expire };
}

test("quota interruption requires the owning thread, claim, generation and concurrent launch consent", async (t) => {
  const f = await createWorkbenchFixture(t);
  const { start, pause, claim, owner, db, dispatch } = await launch(f);
  const { scanId } = owner;
  const accepted = await dispatch("accepted");
  await writePrivateFile(accepted.resultPath, "{}");
  await accepted.update("succeeded", {
    resultManifestPath: accepted.resultPath,
  });
  const claimToken = randomUUID();
  db.prepare("UPDATE scans SET handoff_claim_token=? WHERE id=?").run(
    claimToken,
    scanId,
  );
  await dispatch("pending");
  const paused = await pause();
  assert.equal(paused.status, "interrupted");
  assert.equal(paused.resumeAvailable, true);
  await assert.rejects(claim(), /another continuation/);
  await assert.rejects(start(2), /another continuation/);
  await assert.rejects(
    start(2, { threadId: "other", claimToken }),
    /owning Codex thread/,
  );
  assert.deepEqual((await start(undefined, { claimToken })).deepScan, paused);
  const second = (
    await f.command("begin-deep-scan", { ...f.request, threadId: "other" })
  ).deepScan.scanId;
  const admission = await start(2, { claimToken });
  assert.equal(admission.confirmationRequired, true);
  assert.deepEqual(
    admission.otherRunningDeepScans.map(
      (scan: { scanId: string }) => scan.scanId,
    ),
    [second],
  );
  const resumed = await start(2, {
    claimToken,
    confirmedConcurrentScanId: [second],
  });
  await f.command("cancel-scan", { scanId: second, threadId: "other" });
  assert.equal(resumed.coordinatorDisposition, "adopted");
  assert.equal(resumed.deepScan.coordinatorGeneration, 3);
  assert.equal(resumed.deepScan.dispatchedCount, 1);
  assert.equal(resumed.deepScan.completionSequence, 1);
  assert.equal(resumed.deepScan.quotaResumed, true);
  assert.equal(resumed.deepScan.model, "original");
  assert.equal(resumed.deepScan.reasoningEffort, "high");

  // Replaying the previous receipt must not consume a later pause.
  await dispatch("replacement", 3);
  const next = await pause(3);
  assert.deepEqual((await start(2, { claimToken })).deepScan, next);
  assert.equal((await start(3, { claimToken })).deepScan.dispatchedCount, 1);
});

test("progress and history show a quota pause until explicit resume", async (t) => {
  const f = await createWorkbenchFixture(t);
  const { pause, start, owner, db } = await launch(f);
  const { scanId } = owner;
  const check = async (paused: boolean, deadline?: string) => {
    const { scan } = await f.command("get-scan", { scanId });
    const {
      scans: [summary],
    } = await f.command("list-scans", {});
    const progress = (
      await f.command("get-scan", { scanId, progressOnly: true })
    ).scan.progress;
    assert.deepEqual(progress, scan.progress);
    assert.ok(scan.quotaPausedAt);
    assert.ok(!scan.threadIds.includes(owner.threadId));
    for (const p of [progress, summary.progress]) {
      assert.equal(p.status, "running");
      assert.equal(p.pauseReason, paused ? "usage_limit" : undefined);
      assert.equal(p.resumeGeneration, paused ? 2 : undefined);
      assert.equal(p.resumeAvailable, paused ? true : undefined);
      assert.equal(p.discoveryDeadlineAt, deadline);
    }
  };
  await pause();
  // History must remain readable if the lease cannot advance safely.
  db.exec(
    "UPDATE deep_scan_runs SET coordinator_generation=9223372036854775807",
  );
  await check(false);
  db.exec("UPDATE deep_scan_runs SET coordinator_generation=2");
  db.exec("UPDATE deep_scan_runs SET created_at=x'00'");
  await check(true);
  db.exec("UPDATE deep_scan_runs SET created_at='unknown'");
  await check(true);
  db.exec(
    "UPDATE deep_scan_runs SET created_at='2000-01-02T01:00:00Z', max_time_hours=97",
  );
  await check(true);
  // An offset start and a fractional millisecond cutoff exercise UTC
  // conversion and the first millisecond when discovery can no longer start.
  db.exec(
    "UPDATE deep_scan_runs SET created_at='2000-01-02T01:00:00.123+01:00', max_time_hours=0.5000001",
  );
  await check(true, "2000-01-02T00:30:00.124Z");
  const replies = await Promise.all([start(2), start(2)]);
  assert.equal(
    replies.filter((r) => r.coordinatorDisposition === "adopted").length,
    1,
  );
  for (const { deepScan } of replies)
    assert.equal(deepScan.coordinatorGeneration, 3);
  await check(false);
  // A later terminal interruption retains the historical pause marker.
  db.exec("UPDATE deep_scan_runs SET status='interrupted',phase='terminal'");
  assert.equal((await start()).deepScan.resumeAvailable, undefined);
});

for (const failures of [
  [quota, policy],
  [policy, quota],
  [
    "Error running remote compact task: You’ve hit your usage limit for this model.",
    quota,
  ],
]) {
  test(
    "after takeover only renewable limits release attempts: " +
      failures.join(", "),
    async (t) => {
      const f = await createWorkbenchFixture(t);
      const { expire, dispatch, claim, pause, start, db } = await launch(f);
      const workers = [await dispatch("first"), await dispatch("second")];
      for (const [i, errorMessage] of failures.entries())
        await workers[i].update("failed", {
          terminalFailure: true,
          errorMessage,
        });
      expire();
      const adopted = await claim();
      const final = await pause(adopted.deepScan.coordinatorGeneration);
      if (failures.includes(policy)) {
        assert.equal(final.error, policy);
        assert.equal(final.status, "failed");
        assert.equal(final.resumeAvailable, undefined);
      } else {
        assert.equal(final.resumeAvailable, true);
        assert.deepEqual(await pause(final.coordinatorGeneration), final);
        const resumed = await start(final.coordinatorGeneration);
        assert.equal(resumed.deepScan.dispatchedCount, 0);
        const recovered = db
          .prepare(
            `SELECT error_message FROM deep_scan_workers WHERE scan_id=?
           AND stop_reason='coordinator_shutdown' AND recovered_at IS NOT NULL`,
          )
          .all(final.scanId);
        assert.deepEqual(
          recovered.map((worker) => worker.error_message).sort(),
          [...failures].sort(),
        );
        expire();
        assert.equal((await claim()).deepScan.dispatchedCount, 0);
      }
    },
  );
}

test("a plugin quota pause cannot be converted into a successful seal, and cancellation remains available after edits", async (t) => {
  const f = await createWorkbenchFixture(t);
  const { pause, start, owner, claim } = await launch(f);
  await pause();
  await assert.rejects(claim(), /Only a running Deep Scan/);
  await assert.rejects(f.command("complete-scan", owner));
  await writeFile(join(f.targetPath, "new"), "different");
  await assert.rejects(start(2), /contents changed/);
  await f.command("cancel-scan", owner);
  assert.ok(
    (await f.command("get-scan", { scanId: owner.scanId })).scan.quotaPausedAt,
  );
  assert.equal((await start(2)).deepScan.status, "canceled");
});

test("legacy interruptions cannot resume or bypass launch consent", async (t) => {
  const f = await createWorkbenchFixture(t);
  const { start, db, pause } = await launch(f);
  db.prepare(
    "UPDATE deep_scan_runs SET status='interrupted',error_message=?",
  ).run(quota);
  await assert.rejects(pause(), /immutable/);
  assert.equal((await start()).deepScan.resumeAvailable, undefined);
  await assert.rejects(start(2), /Cannot verify/);
  const other = await f.command("begin-deep-scan", {
    ...f.request,
    threadId: "other",
  });
  assert.equal(other.confirmationRequired, true);
});

for (const sdk of [true, false]) {
  test(`${sdk ? "SDK quota" : "plugin billing"} errors remain terminal even when a pause is requested`, async (t) => {
    const { db, pause } = await launch(await createWorkbenchFixture(t));
    if (sdk)
      db.exec(
        `UPDATE scans SET recipe_json='{"target":{"kind":"paths","paths":["fixture.py"]}}'`,
      );
    const message = sdk
      ? quota + "\0additional detail"
      : "Quota exceeded. Check your plan and billing details.";
    const final = await pause(2, message);
    assert.equal(final.status, "failed");
    assert.equal(final.error, message);
    assert.equal(final.resumeAvailable, undefined);
    assert.deepEqual(await pause(2, message), final);
    if (sdk) {
      db.prepare("UPDATE scans SET failure_message=?").run(quota);
      await assert.rejects(pause(2, message), /immutable/);
    }
  });
}

gitTest(
  "terminal recovery finds the matching inventory behind a newer result",
  async (f) => {
    const path = join(f.targetPath, "fixture.py");
    f.git("update-index", "--assume-unchanged", "fixture.py");
    const start = () =>
      deepScanCommand("begin-deep-scan", f.state, {
        ...f.request,
        workflowVersion: "deep-scan-mcp/v1",
      });
    // Both results are still awaiting acknowledgement and share a Git digest.
    const finish = async (content: string, completedAt: string) => {
      await writeFile(path, content);
      const { deepScan, startDisposition } = await start();
      assert.equal(startDisposition, "created");
      const db = f.openDatabase();
      db.prepare(
        "UPDATE scans SET status='complete',completed_at=? WHERE id=?",
      ).run(completedAt, deepScan.scanId);
      db.prepare(
        `UPDATE deep_scan_runs SET status='succeeded',phase='terminal',terminal_reason='capped',
       manifest_path=?,completed_at=? WHERE scan_id=?`,
      ).run(
        join(deepScan.scanDir, "scan-manifest.json"),
        completedAt,
        deepScan.scanId,
      );
      return deepScan.scanId;
    };
    const first = await finish("first", "2026-01-01T00:00:00Z");
    await finish("second", "2026-01-02T00:00:00Z");
    await writeFile(path, "first");
    const recovered = await start();
    assert.equal(recovered.startDisposition, "joined");
    assert.equal(recovered.deepScan.scanId, first);
  },
);

for (const hidden of ["assume-unchanged", "skip-worktree", "submodule"]) {
  gitTest(
    "resume and takeover verify raw bytes hidden by " + hidden,
    async (f) => {
      const submodule = hidden === "submodule";
      const dir = submodule ? join(f.targetPath, "child") : f.targetPath;
      if (submodule) {
        f.git(
          "-c",
          "protocol.file.allow=always",
          "submodule",
          "add",
          "-q",
          f.targetPath,
          "child",
        );
        f.commit("-qm", "pin child");
      }
      const path = join(dir, "fixture.py");
      const original = await readFile(path);
      const flag = submodule ? "assume-unchanged" : hidden;
      f.git("-C", dir, "update-index", "--" + flag, "fixture.py");
      await writeFile(path, "scanned");
      const { pause, start, claim, expire } = await launch(f);
      await pause();
      await writeFile(path, original);
      await assert.rejects(start(2), /contents changed/);
      await writeFile(path, "scanned");
      assert.equal((await start(2)).coordinatorDisposition, "adopted");
      await writeFile(path, original);
      assert.equal((await claim()).coordinatorDisposition, "observing");
      expire();
      await assert.rejects(claim(), /contents changed/);
      await writeFile(path, "scanned");
      assert.equal((await claim()).coordinatorDisposition, "adopted");
    },
  );
}

gitTest("resume and takeover verify the saved checkout volume", async (f) => {
  const { db, pause, start, claim, expire } = await launch(f);
  const { target_volume_uuid: volume } = db
    .prepare("SELECT target_volume_uuid FROM scans")
    .get()!;
  const setVolume = db.prepare("UPDATE scans SET target_volume_uuid=?");
  const other = "0".repeat(32);
  const replaced = /no longer matches|original checkout .* replaced/;
  await pause();
  setVolume.run(other);
  await assert.rejects(start(2), replaced);
  setVolume.run(volume);
  // APFS remounts can change the device number without changing the volume.
  if (volume) db.exec("UPDATE scans SET target_device=target_device+1");
  const resumed = await start(2);
  assert.equal(resumed.coordinatorDisposition, "adopted");
  expire();
  setVolume.run(other);
  await assert.rejects(claim(), replaced);
  setVolume.run(volume);
  const adopted = await claim();
  assert.equal(adopted.coordinatorDisposition, "adopted");
  assert.equal(adopted.workbenchDatabasePath, db.location());
});

test(
  "a busy writer forces resume to recheck the checkout",
  { skip: !existsSync(gitPath) },
  async (t) => {
    const f = await createRepositoryHistory(t);
    const { db, start, pause } = await launch(f);
    await pause();
    const { exec } = DatabaseSync.prototype;
    const hook = t.mock.method(
      DatabaseSync.prototype,
      "exec",
      function (this: DatabaseSync, sql: string) {
        if (
          sql !== "BEGIN IMMEDIATE" ||
          this.prepare("PRAGMA busy_timeout").get()!.timeout !== 0
        )
          return exec.call(this, sql);
        hook.mock.restore();
        // Another writer acquired the lock during snapshot verification.
        db.exec("BEGIN IMMEDIATE");
        try {
          exec.call(this, sql);
        } finally {
          f.commit("--allow-empty", "-qm", "new revision");
          db.exec("COMMIT");
        }
      },
    );
    await assert.rejects(start(2), /revision or contents changed/);
    assert.equal((await start()).deepScan.resumeAvailable, true);
  },
);

gitTest(
  "an observer cannot take over a resumed scan after its Git directory is replaced",
  async (f) => {
    const { pause, start, claim, expire } = await launch(f);
    await pause();
    await start(2);
    assert.equal((await claim()).coordinatorDisposition, "observing");
    expire();
    const git = join(f.targetPath, ".git");
    const original = f.targetPath + "-metadata";
    await rename(git, original);
    await cp(original, git, { recursive: true });
    await assert.rejects(start(), /no longer matches/);
    await assert.rejects(claim(), /no longer matches/);
  },
);

gitTest(
  "a Git launch without a readable inventory cannot offer a quota resume",
  async (f) => {
    const { db, pause, dispatch } = await launch(f);
    db.exec("UPDATE scans SET source_scopes_json='{}'");
    const worker = await dispatch("limited");
    await worker.update("failed", {
      terminalFailure: true,
      errorMessage: quota,
    });
    const stopped = await pause();
    assert.equal(stopped.status, "failed");
    assert.equal(stopped.resumeAvailable, undefined);
    assert.match(stopped.error, /usage limit.*inventory is unavailable/);
    assert.deepEqual(await pause(), stopped);
  },
);

gitTest("a clean filter cannot hide changes from quota resume", async (f) => {
  const path = join(f.targetPath, "fixture.py");
  const { pause, start, db } = await launch(f);
  await pause();
  const original = await readFile(path);
  await writePrivateFile(
    join(f.targetPath, ".git/info/attributes"),
    "fixture.py filter=fixture\n",
  );
  f.git("config", "filter.fixture.clean", "git show HEAD:fixture.py");
  await writeFile(path, "hidden");
  f.git("diff", "--exit-code");
  await assert.rejects(start(2), /contents changed/);
  f.git("config", "--unset", "filter.fixture.clean");
  await rm(join(f.targetPath, ".git/info/attributes"));
  await writeFile(path, original);
  db.exec("UPDATE scans SET source_scopes_json='{}'");
  await assert.rejects(start(2), /Cancel the paused scan/);
});

for (const args of [["--cone"], ["--no-cone", "/fixture.py"]]) {
  gitTest(
    "quota resume preserves sparse checkout and index with " + args[0],
    async (f) => {
      const path = join(f.targetPath, "nested", "omitted.txt");
      await writePrivateFile(path, "omitted");
      f.git("add", ".");
      f.commit("-qm", "nested");
      f.git("sparse-checkout", "set", ...args);
      assert.equal(existsSync(path), false);
      const before = f.git("ls-files", "-v", "-z");
      const { pause, start } = await launch(f);
      await pause();
      assert.equal((await start(2)).coordinatorDisposition, "adopted");
      assert.equal(existsSync(path), false);
      assert.equal(f.git("ls-files", "-v", "-z"), before);
    },
  );
}
