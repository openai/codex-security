import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { cp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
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
const gitTest = { skip: !existsSync(gitPath) };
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
  const pause = async (coordinatorGeneration = 2) =>
    (
      await deepScanCommand("fail-deep-scan", state, {
        scanId,
        coordinatorGeneration,
        message: quota,
        deepStatus: "usage_limit",
      })
    ).deepScan;
  const dispatch = async (label: string, coordinatorGeneration = 2) => {
    const { id, promptPath, artifactDir, resultPath } =
      await createWorkerFixture(run, label, "discovery");
    const update = (status: string, fields = {}) =>
      deepScanCommand("upsert-deep-scan-worker", state, {
        scanId,
        workerId: id,
        promptPath,
        artifactDir,
        kind: "discovery",
        status,
        attempt: 1,
        coordinatorGeneration,
        ...fields,
      });
    await update("running");
    return { update, resultPath };
  };
  await claim();
  return {
    run,
    start,
    claim,
    pause,
    dispatch,
    owner,
    db: fixture.openDatabase(),
  };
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
  for (const generation of [2, 3]) {
    await dispatch("attempt-" + generation, generation);
    const paused = await pause(generation);
    assert.deepEqual(await pause(generation), paused);
    assert.equal(paused.status, "interrupted");
    assert.equal(paused.resumeAvailable, true);
    await assert.rejects(claim(), /another continuation/);
    await assert.rejects(start(generation), /another continuation/);
    await assert.rejects(
      start(generation, { threadId: "other", claimToken }),
      /owning Codex thread/,
    );
    for (const receipt of [undefined, generation - 1]) {
      assert.deepEqual((await start(receipt, { claimToken })).deepScan, paused);
    }
    const second = (
      await f.command("begin-deep-scan", { ...f.request, threadId: "other" })
    ).deepScan.scanId;
    const admission = await start(generation, { claimToken });
    assert.equal(admission.confirmationRequired, true);
    assert.deepEqual(
      admission.otherRunningDeepScans.map(
        (scan: { scanId: string }) => scan.scanId,
      ),
      [second],
    );
    const resumed = await start(generation, {
      claimToken,
      confirmedConcurrentScanId: [second],
    });
    await f.command("cancel-scan", { scanId: second, threadId: "other" });
    assert.equal(resumed.coordinatorDisposition, "adopted");
    assert.equal(resumed.deepScan.coordinatorGeneration, generation + 1);
    assert.equal(resumed.deepScan.dispatchedCount, 1);
    assert.equal(resumed.deepScan.completionSequence, 1);
    assert.equal(resumed.deepScan.quotaResumed, true);
    assert.equal(resumed.deepScan.model, "original");
    assert.equal(resumed.deepScan.reasoningEffort, "high");
  }
});

test("progress and history show a quota pause until explicit resume", async (t) => {
  const f = await createWorkbenchFixture(t);
  const { pause, start, owner } = await launch(f);
  const { scanId } = owner;
  const check = async (paused: boolean) => {
    const { scan } = await f.command("get-scan", { scanId });
    const {
      scans: [summary],
    } = await f.command("list-scans", {});
    const progress = (
      await f.command("get-scan", { scanId, progressOnly: true })
    ).scan.progress;
    assert.deepEqual(progress, scan.progress);
    for (const p of [progress, summary.progress]) {
      assert.equal(p.status, "running");
      assert.equal(p.pauseReason, paused ? "usage_limit" : undefined);
      assert.equal(p.resumeGeneration, paused ? 2 : undefined);
      assert.equal(p.resumeAvailable, paused ? true : undefined);
    }
  };
  await pause();
  await check(true);
  await start(2);
  await check(false);
});

for (const failures of [
  [quota, policy],
  [policy, quota],
  [
    quota,
    "Error running remote compact task: You’ve hit your usage limit for this model.",
  ],
]) {
  test(
    "after takeover only renewable limits release attempts: " +
      failures.join(", "),
    async (t) => {
      const f = await createWorkbenchFixture(t);
      const { db, dispatch, claim, pause, start } = await launch(f);
      const workers = [await dispatch("first"), await dispatch("second")];
      for (const [i, errorMessage] of failures.entries())
        await workers[i].update("failed", {
          terminalFailure: true,
          errorMessage,
        });
      db.exec("UPDATE deep_scan_runs SET updated_at='2000-01-01T00:00:00Z'");
      const adopted = await claim();
      const final = await pause(adopted.deepScan.coordinatorGeneration);
      if (failures.includes(policy)) {
        assert.equal(final.error, policy);
        assert.equal(final.status, "failed");
        assert.equal(final.resumeAvailable, undefined);
      } else {
        assert.equal(final.resumeAvailable, true);
        const resumed = await start(final.coordinatorGeneration);
        assert.equal(resumed.deepScan.dispatchedCount, 0);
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
  assert.equal((await start(2)).deepScan.status, "canceled");
});

test("SDK-owned scans remain terminal on quota exhaustion", async (t) => {
  const f = await createWorkbenchFixture(t);
  const { db, pause } = await launch(f);
  db.exec(
    `UPDATE scans SET recipe_json='{"target":{"kind":"paths","paths":["fixture.py"]}}'`,
  );
  const final = await pause();
  assert.equal(final.status, "failed");
  assert.equal(final.resumeAvailable, undefined);
});

for (const flag of ["assume-unchanged", "skip-worktree"]) {
  test(
    "quota resume verifies raw bytes hidden by git " + flag,
    gitTest,
    async (t) => {
      const f = await createRepositoryHistory(t);
      const path = join(f.targetPath, "fixture.py");
      const original = await readFile(path);
      f.git("update-index", "--" + flag, "fixture.py");
      await writeFile(path, "scanned");
      const { pause, start, claim, db } = await launch(f);
      await pause();
      await writeFile(path, original);
      await assert.rejects(start(2), /contents changed/);
      await writeFile(path, "scanned");
      assert.equal((await start(2)).coordinatorDisposition, "adopted");
      await writeFile(path, original);
      assert.equal((await claim()).coordinatorDisposition, "observing");
      db.exec("UPDATE deep_scan_runs SET updated_at='2000-01-01T00:00:00Z'");
      await assert.rejects(claim(), /contents changed/);
      await writeFile(path, "scanned");
      assert.equal((await claim()).coordinatorDisposition, "adopted");
    },
  );
}

test(
  "resume and takeover verify the saved checkout volume",
  gitTest,
  async (t) => {
    const { db, pause, start, claim } = await launch(
      await createRepositoryHistory(t),
    );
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
    db.exec("UPDATE deep_scan_runs SET updated_at='2000-01-01T00:00:00Z'");
    setVolume.run(other);
    await assert.rejects(claim(), replaced);
    setVolume.run(volume);
    const adopted = await claim();
    assert.equal(adopted.coordinatorDisposition, "adopted");
    assert.equal(adopted.workbenchDatabasePath, db.location());
  },
);

test(
  "an observer cannot take over a resumed scan after its Git directory is replaced",
  gitTest,
  async (t) => {
    const f = await createRepositoryHistory(t);
    const { pause, start, claim, db } = await launch(f);
    await pause();
    await start(2);
    assert.equal((await claim()).coordinatorDisposition, "observing");
    db.exec("UPDATE deep_scan_runs SET updated_at='2000-01-01T00:00:00Z'");
    const git = join(f.targetPath, ".git");
    const original = f.targetPath + "-metadata";
    await rename(git, original);
    await cp(original, git, { recursive: true });
    await assert.rejects(start(), /no longer matches/);
    await assert.rejects(claim(), /no longer matches/);
  },
);

test(
  "a Git launch without a readable inventory cannot offer a quota resume",
  gitTest,
  async (t) => {
    const f = await createRepositoryHistory(t);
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

test(
  "a clean filter cannot hide changes from quota resume",
  gitTest,
  async (t) => {
    const f = await createRepositoryHistory(t);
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
  },
);

for (const args of [["--cone"], ["--no-cone", "/fixture.py"]]) {
  test(
    "quota resume preserves sparse checkout and index with " + args[0],
    gitTest,
    async (t) => {
      const f = await createRepositoryHistory(t);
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

test(
  "quota resume verifies raw bytes inside a tracked submodule",
  gitTest,
  async (t) => {
    const f = await createRepositoryHistory(t);
    const child = join(f.targetPath, "child");
    const file = join(child, "file.txt");
    await writePrivateFile(file, "original");
    const git = (...args: string[]) => f.git("-C", child, ...args);
    git("init", "-q");
    git("add", "file.txt");
    git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.invalid",
      "commit",
      "--no-gpg-sign",
      "-qm",
      "nested",
    );
    const revision = git("rev-parse", "HEAD").trim();
    f.git(
      "update-index",
      "--add",
      "--cacheinfo",
      "160000," + revision + ",child",
    );
    f.commit("-qm", "pin child");
    git("update-index", "--assume-unchanged", "file.txt");
    const { pause, start } = await launch(f);
    await pause();
    await writeFile(file, "different");
    await assert.rejects(start(2), /contents changed/);
    await writeFile(file, "original");
    assert.equal((await start(2)).coordinatorDisposition, "adopted");
  },
);

test("concurrent calls with one pause generation adopt just one lease", async (t) => {
  const f = await createWorkbenchFixture(t);
  const { pause, start } = await launch(f);
  await pause();
  const results = await Promise.all([start(2), start(2)]);
  assert.equal(
    results.filter((result) => result.coordinatorDisposition === "adopted")
      .length,
    1,
  );
  for (const result of results) {
    assert.equal(result.deepScan.status, "running");
    assert.equal(result.deepScan.coordinatorGeneration, 3);
  }
});
