import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { cp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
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
type Repository = Awaited<ReturnType<typeof createRepositoryHistory>>;
type Fixture = Awaited<ReturnType<typeof createWorkbenchFixture>>;
function gitTest(
  name: string,
  body: (f: Repository, t: TestContext) => Promise<void>,
) {
  test(name, { skip: !existsSync(gitPath) }, async (t) =>
    body(await createRepositoryHistory(t), t),
  );
}
const quota = "You’ve hit your usage limit. Try again later.";
const policy = "The input was rejected by the content policy.";

const begin = (f: Fixture, fields: object = f.request) =>
  deepScanCommand("begin-deep-scan", f.state, {
    workflowVersion: "deep-scan-mcp/v1",
    ...fields,
  });

const otherThread = (f: Fixture) =>
  f.command("begin-deep-scan", { ...f.request, threadId: "other" });

async function launch(fixture: Fixture) {
  const { state, request } = fixture;
  const { deepScan: run } = await begin(fixture, {
    ...request,
    model: "original",
    reasoningEffort: "high",
  });
  const { scanId } = run;
  const owner = { scanId, threadId: request.threadId };
  const start = (coordinatorGeneration?: number, fields = {}) =>
    begin(fixture, {
      ...owner,
      model: "later",
      reasoningEffort: "max",
      coordinatorGeneration,
      ...fields,
    });
  const claim = () =>
    deepScanCommand("claim-deep-scan-coordinator", state, owner);
  const pause = async (coordinatorGeneration = 2, message = quota) => {
    const { deepScan } = await deepScanCommand("fail-deep-scan", state, {
      scanId,
      coordinatorGeneration,
      message,
      deepStatus: "usage_limit",
    });
    return deepScan;
  };
  const dispatch = async (label: string, coordinatorGeneration = 2) => {
    const work = await createWorkerFixture(run, label, "discovery");
    const { id: workerId, resultPath, ...worker } = work;
    const update = (status: string, fields = {}) =>
      deepScanCommand("upsert-deep-scan-worker", state, {
        ...worker,
        workerId,
        status,
        coordinatorGeneration,
        ...fields,
      });
    await update("running");
    const fail = (errorMessage: string) =>
      update("failed", { terminalFailure: true, errorMessage });
    return { update, resultPath, fail };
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
  assert.equal(paused.usagePause?.resumeAvailable, true);
  await assert.rejects(claim(), /another continuation/);
  await assert.rejects(start(2), /another continuation/);
  await assert.rejects(
    start(2, { threadId: "other", claimToken }),
    /owning Codex thread/,
  );
  assert.deepEqual((await start(undefined, { claimToken })).deepScan, paused);
  const second = (await otherThread(f)).deepScan.scanId;
  const admission = await start(2, { claimToken });
  assert.equal(admission.confirmationRequired, true);
  assert.equal(admission.otherRunningDeepScans.length, 1);
  assert.equal(admission.otherRunningDeepScans[0].scanId, second);
  const resumed = await start(2, {
    claimToken,
    confirmedConcurrentScanId: [second],
  });
  await f.command("cancel-scan", { scanId: second, threadId: "other" });
  assert.equal(resumed.coordinatorDisposition, "adopted");
  assert.partialDeepStrictEqual(resumed.deepScan, {
    coordinatorGeneration: 3,
    dispatchedCount: 1,
    completionSequence: 1,
    quotaResumed: true,
    model: "original",
    reasoningEffort: "high",
  });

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
    const { scans } = await f.command("list-scans", {});
    const poll = await f.command("get-scan", { scanId, progressOnly: true });
    assert.deepEqual(poll.scan.progress, scan.progress);
    assert.ok(scan.quotaPausedAt);
    assert.ok(!scan.threadIds.includes(owner.threadId));
    for (const p of [scan.progress, scans[0].progress]) {
      assert.equal(p.status, "running");
      assert.equal(p.pauseReason, paused ? "usage_limit" : undefined);
      assert.equal(p.resumeGeneration, deadline ? 2 : undefined);
      assert.equal(p.resumeAvailable, paused ? Boolean(deadline) : undefined);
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
  const setDeadline = db.prepare(
    "UPDATE deep_scan_runs SET created_at=?,max_time_hours=?",
  );
  for (const [startTime, hours] of [
    [Buffer.alloc(1), 1],
    ["unknown", 1],
    ["2000-01-02T01:00:00Z", 97],
    ["2000-01-02T01:00:00Z", Buffer.from([1])],
  ] as const) {
    setDeadline.run(startTime, hours);
    if (typeof startTime === "string") {
      assert.equal((await start()).deepScan.usagePause?.resumeAvailable, false);
      await assert.rejects(start(2), /original discovery deadline/);
    }
    await check(true);
  }
  // An offset start and a fractional millisecond cutoff exercise UTC
  // conversion and the first millisecond when discovery can no longer start.
  setDeadline.run("2000-01-02T01:00:00.123800+01:00", 0.5000001);
  await check(true, "2000-01-02T00:30:00.125Z");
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
  assert.equal((await start()).deepScan.usagePause, undefined);
});

for (const failures of [
  [quota, policy],
  [policy, quota],
  [
    "Error running remote compact task: You’ve hit your usage limit for this model.",
    quota,
  ],
]) {
  test("recover after takeover: " + failures.join(", "), async (t) => {
    const f = await createWorkbenchFixture(t);
    const { expire, dispatch, claim, pause, start } = await launch(f);
    const workers = [await dispatch("first"), await dispatch("second")];
    for (const [i, errorMessage] of failures.entries())
      await workers[i].fail(errorMessage);
    expire();
    const adopted = await claim();
    const final = await pause(adopted.deepScan.coordinatorGeneration);
    if (failures.includes(policy)) {
      assert.equal(final.error, policy);
      assert.equal(final.status, "failed");
      assert.equal(final.usagePause, undefined);
    } else {
      assert.equal(final.usagePause?.resumeAvailable, true);
      assert.deepEqual(await pause(final.coordinatorGeneration), final);
      const resumed = await start(final.coordinatorGeneration);
      assert.equal(resumed.deepScan.dispatchedCount, 0);
      assert.deepEqual(
        resumed.deepScan.workers.map((w: { error: string }) => w.error).sort(),
        [...failures].sort(),
      );
      expire();
      assert.equal((await claim()).deepScan.dispatchedCount, 0);
    }
  });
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
  assert.equal((await start()).deepScan.usagePause, undefined);
  await assert.rejects(start(2), /Cannot verify/);
  assert.equal((await otherThread(f)).confirmationRequired, true);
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
    assert.equal(final.usagePause, undefined);
    assert.deepEqual(await pause(2, message), final);
    if (sdk) {
      db.prepare("UPDATE scans SET failure_message=?").run(quota);
      await assert.rejects(pause(2, message), /immutable/);
    }
  });
}

gitTest("rejoin an older matching inventory", async (f) => {
  const path = join(f.targetPath, "fixture.py");
  f.git("update-index", "--assume-unchanged", "fixture.py");
  // Both results are still awaiting acknowledgement and share a Git digest.
  const finish = async (content: string, completedAt: string) => {
    await writeFile(path, content);
    const { deepScan, startDisposition } = await begin(f);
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
  const recovered = await begin(f);
  assert.equal(recovered.startDisposition, "joined");
  assert.equal(recovered.deepScan.scanId, first);
});

async function checkRecovery(
  scan: Awaited<ReturnType<typeof launch>>,
  setCheckout: (state: "changed" | "scanned") => unknown,
  error: RegExp,
) {
  const { pause, start, claim, expire, db } = scan;
  await pause();
  await setCheckout("changed");
  await assert.rejects(start(2), error);
  await setCheckout("scanned");
  assert.equal((await start(2)).coordinatorDisposition, "adopted");
  await setCheckout("changed");
  assert.equal((await claim()).coordinatorDisposition, "observing");
  expire();
  await assert.rejects(claim(), error);
  await setCheckout("scanned");
  assert.partialDeepStrictEqual(await claim(), {
    coordinatorDisposition: "adopted",
    workbenchDatabasePath: db.location(),
  });
}

for (const hidden of ["assume-unchanged", "skip-worktree", "submodule"]) {
  gitTest("recovery checks bytes hidden by " + hidden, async (f) => {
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
    await checkRecovery(
      await launch(f),
      (state) => writeFile(path, state === "changed" ? original : "scanned"),
      /contents changed/,
    );
  });
}

gitTest("recovery checks the original checkout volume", async (f) => {
  const scan = await launch(f);
  const { db } = scan;
  const { volume } = db
    .prepare("SELECT target_volume_uuid AS volume FROM scans")
    .get()!;
  // APFS remounts can change the device number without changing the volume.
  if (volume) db.exec("UPDATE scans SET target_device=target_device+1");
  const set = db.prepare("UPDATE scans SET target_volume_uuid=?");
  await checkRecovery(
    scan,
    (state) => set.run(state === "changed" ? "0".repeat(32) : volume),
    /no longer matches|original checkout .* replaced/,
  );
});

gitTest("a busy writer forces resume to recheck the checkout", async (f, t) => {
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
  assert.equal((await start()).deepScan.usagePause?.resumeAvailable, true);
});

gitTest("replacing .git prevents takeover", async (f) => {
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
});

gitTest("a missing inventory prevents a pause", async (f) => {
  const { db, pause, dispatch } = await launch(f);
  db.exec("UPDATE scans SET source_scopes_json='{}'");
  const worker = await dispatch("limited");
  await worker.fail(quota);
  const stopped = await pause();
  assert.equal(stopped.status, "failed");
  assert.equal(stopped.usagePause, undefined);
  assert.match(stopped.error, /usage limit.*inventory is unavailable/);
  assert.deepEqual(await pause(), stopped);
});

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
  gitTest("resume preserves sparse index with " + args[0], async (f) => {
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
  });
}
