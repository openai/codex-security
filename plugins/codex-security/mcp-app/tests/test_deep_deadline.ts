import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import fs, { existsSync } from "node:fs";
import { readFile, readdir, writeFile, utimes } from "node:fs/promises";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { readJson } from "./support/json.ts";
import { importPluginSource, syncBuiltinMocks } from "./import-module.ts";
import { finding, apiSurface } from "./scan-draft-fixture.ts";
import {
  createRunningWorker,
  createDeepScan,
  createWorkerFixture,
  insertWorker,
} from "./workbench-command-fixture.ts";

const { deepScanCommand } = await importPluginSource(
  "src/workbench/deep-state.ts",
);
for (const stage of [
  "before reduction",
  "with only setup completed",
  "after reduction",
  "without worker drafts",
  "with a newer manifest",
  "with a newer checkpoint",
  "with newer findings",
  "with findings edited in place",
  "with a reinstalled deadline manifest",
]) {
  const setupOnly = stage === "with only setup completed";
  const checkpoint = stage === "with a newer checkpoint";
  const reduced = stage !== "before reduction" && !setupOnly && !checkpoint;
  const reinstalled = stage === "with a reinstalled deadline manifest";
  const replace = stage.startsWith("with ") && !setupOnly;
  test(
    replace
      ? `a deadline ${stage} preserves the replacement and cannot record success`
      : `deadline ${stage} keeps unfinished reviews in a recoverable parent draft`,
    { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
    async (t) => {
      const deepScan = await createDeepScan(t);
      const { state, command, scanId, scanDir, db } = deepScan;
      const {
        scan: { contract },
      } = await command("get-scan", { scanId });
      const manifestPath = join(scanDir, "scan-manifest.json");
      const findingsPath = join(scanDir, "findings.json");
      const parent = JSON.stringify({
        scan: {
          target: { kind: contract.target.allowedKinds[0] },
          mode: "deep_repository",
          scope: { includePaths: ["."], excludePaths: [] },
          reviewState: { surfaces: [], deferred: [], explicitExclusions: [] },
          complete: setupOnly ? undefined : reduced,
        },
      });
      await writeFile(manifestPath, parent);
      await writeFile(
        findingsPath,
        JSON.stringify({
          findings: reduced ? [finding("reduced", "fixture.py")] : [],
        }),
      );
      for (const path of [manifestPath, findingsPath])
        await utimes(path, 1234567890, 1234567890);
      const worker = await createWorkerFixture(
        deepScan,
        "pending",
        "discovery",
      );
      if (stage !== "without worker drafts")
        await writeFile(
          worker.resultPath,
          JSON.stringify({
            scanId,
            complete: false,
            findings: [finding("pending", "fixture.py")],
            reviewState: {
              surfaces: [apiSurface("needs_follow_up", [])],
              deferred: [
                { id: "todo", reason: "more work", surfaceIds: ["api"] },
              ],
              explicitExclusions: [],
            },
          }),
        );
      insertWorker(db, worker, "canceled");
      if (reduced) {
        const dedup = await createWorkerFixture(deepScan, "reduced", "dedup");
        insertWorker(db, dedup, "succeeded");
      }
      if (setupOnly) {
        const setup = await createWorkerFixture(deepScan, "setup", "setup");
        await writeFile(
          setup.resultPath,
          JSON.stringify({
            scanId,
            findings: [finding("ignored", "fixture.py")],
            reviewState: {},
          }),
        );
        insertWorker(db, setup, "succeeded");
      }
      db.prepare(
        "UPDATE deep_scan_runs SET created_at='2000-01-01T00:00:00Z',completion_sequence=?",
      ).run(Number(reduced));
      const args = { scanId, manifestPath, terminalReason: "capped" };
      const finish = () => deepScanCommand("finish-deep-scan", state, args);
      const status = () =>
        db.prepare("SELECT status FROM deep_scan_runs").get()!.status;
      if (stage === "with findings edited in place") {
        const rename = fs.renameSync;
        const newer = '{"findings":[]}';
        t.mock.method(fs, "renameSync", (from: string, to: string) => {
          rename(from, to);
          if (to.endsWith("/findings.json")) fs.writeFileSync(to, newer);
        });
        syncBuiltinMocks(t);
        await assert.rejects(finish(), /changed/);
        assert.equal(status(), "running");
        assert.equal(await readFile(findingsPath, "utf8"), newer);
        assert.equal(await readFile(manifestPath, "utf8"), parent);
        return;
      }
      if (reinstalled || stage === "with newer findings") {
        // Replace a published file during the last SQL update, before commit.
        const newer = JSON.stringify({
          findings: [finding("newer", "fixture.py")],
        });
        const output = reinstalled ? manifestPath : findingsPath;
        if (!reinstalled) await writeFile(output + ".next", newer);
        const exec = DatabaseSync.prototype.exec;
        t.mock.method(
          DatabaseSync.prototype,
          "exec",
          function (this: DatabaseSync, sql: string) {
            if (sql === "BEGIN IMMEDIATE")
              this.function("replace_output", () => {
                if (reinstalled) fs.copyFileSync(output, output + ".next");
                fs.renameSync(output + ".next", output);
                return null;
              });
            exec.call(this, sql);
          },
        );
        db.exec(`CREATE TRIGGER replace_during_commit AFTER UPDATE OF status ON deep_scan_runs
          WHEN NEW.status='succeeded' BEGIN SELECT replace_output(); END`);
        await assert.rejects(finish(), /changed/);
        assert.equal(status(), "running");
        if (reinstalled) {
          const { scan } = await readJson(manifestPath);
          for (const name of Object.keys(scan.preservedSources)) {
            assert.ok(existsSync(join(scanDir, name)), name);
          }
          assert.ok(existsSync(join(scanDir, "checkpoint-head.json")));
        } else {
          assert.equal(await readFile(findingsPath, "utf8"), newer);
          assert.equal(await readFile(manifestPath, "utf8"), parent);
        }
        return;
      }
      if (replace) {
        const newer = parent + "\n";
        if (!checkpoint) await writeFile(manifestPath + ".next", newer);
        const head = join(scanDir, "checkpoint-head.json");
        const directory = join(scanDir, "checkpoints");
        let selected: string | undefined;
        // Saving the worker selection follows parent verification.
        const order = join(scanDir, "source-order");
        const sync = fs.fsyncSync;
        t.mock.method(fs, "fsyncSync", (fd: number) => {
          sync(fd);
          if (dirname(fs.readlinkSync("/proc/self/fd/" + fd)) !== order) return;
          if (checkpoint) {
            [selected] = fs.readdirSync(directory);
            fs.writeFileSync(head, JSON.stringify({ checkpoint: selected }));
          } else fs.renameSync(manifestPath + ".next", manifestPath);
        });
        syncBuiltinMocks(t);
        await assert.rejects(finish(), /changed/);
        if (checkpoint) {
          assert.ok(selected);
          assert.deepEqual(await readJson(head), { checkpoint: selected });
          assert.deepEqual(await readdir(directory), [selected]);
        } else assert.equal(await readFile(manifestPath, "utf8"), newer);
        assert.equal(status(), "running");
        return;
      }
      db.exec(
        `CREATE TRIGGER reject_deadline BEFORE UPDATE ON deep_scan_runs BEGIN SELECT RAISE(ABORT,'stop publication'); END`,
      );
      await assert.rejects(finish(), /stop publication/);
      assert.equal(await readFile(manifestPath, "utf8"), parent);
      assert.deepEqual(await readdir(join(scanDir, "checkpoints")), []);
      assert.equal(existsSync(join(scanDir, "checkpoint-head.json")), false);
      assert.equal(status(), "running");
      db.exec("DROP TRIGGER reject_deadline");
      const finished = await finish();
      assert.equal(finished.deepScan.status, "succeeded");
      const actual = JSON.parse(await readFile(manifestPath, "utf8"));
      const pending = stage !== "without worker drafts";
      assert.equal(actual.scan.id, scanId);
      assert.equal(actual.scan.status, "completed");
      assert.ok(Number.isFinite(Date.parse(actual.scan.completedAt)));
      assert.equal(actual.scan.review.deferredCount, pending ? 2 : 1);
      const review = actual.scan.reviewState;
      assert.deepEqual(
        review.surfaces.map((s: { id: string }) => s.id),
        pending ? [worker.id + "/api"] : [],
      );
      assert.deepEqual(
        review.deferred.map((d: { id: string }) => d.id),
        [
          ...(pending ? [worker.id + "/todo"] : []),
          reduced ? "scan-deadline" : "scan-stopped",
        ],
      );
      const findings = JSON.parse(await readFile(findingsPath, "utf8"));
      const labels = [
        ...(reduced ? ["reduced"] : []),
        ...(pending ? ["pending"] : []),
      ];
      assert.deepEqual(
        findings.findings.map((f: { title: string }) => f.title),
        labels.map((label) => "Unsafe request output " + label),
      );
      const head = JSON.parse(
        await readFile(join(scanDir, "checkpoint-head.json"), "utf8"),
      );
      assert.equal(
        Object.keys(actual.scan.preservedSources).length > 0,
        pending,
      );
      assert.equal(
        hash(
          "sha256",
          await readFile(join(scanDir, "checkpoints", head.checkpoint)),
        ) + ".json",
        head.checkpoint,
      );
      assert.deepEqual(await command("finish-deep-scan", args), finished);
    },
  );
}

test(
  "deadline publication rejects a changed lease but allows another scan to report progress",
  { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
  async (t) => {
    const { state, scanId, scanDir, db, registerStandard } =
      await createDeepScan(t);
    const other = await registerStandard("other");
    db.exec("UPDATE deep_scan_runs SET created_at='2000-01-01T00:00:00Z'");
    const manifestPath = join(scanDir, "scan-manifest.json");
    const draft = JSON.stringify({
      scan: {
        mode: "deep_repository",
        scope: { includePaths: ["."], excludePaths: [] },
        reviewState: { surfaces: [], deferred: [], explicitExclusions: [] },
        complete: false,
      },
    });
    await writeFile(manifestPath, draft);
    await writeFile(join(scanDir, "findings.json"), '{"findings":[]}');
    // Commit on a second connection during draft preparation, outside the writer lock.
    let update: (() => void) | undefined;
    const open = fs.openSync;
    t.mock.method(fs, "openSync", (...args: Parameters<typeof open>) => {
      if (update && String(args[0]).endsWith("/scan-manifest.json")) {
        update();
        update = undefined;
      }
      return open(...args);
    });
    syncBuiltinMocks(t);
    const finish = (coordinatorGeneration?: number) =>
      deepScanCommand("finish-deep-scan", state, {
        scanId,
        manifestPath,
        terminalReason: "capped",
        coordinatorGeneration,
      });
    update = () =>
      db.exec("UPDATE deep_scan_runs SET coordinator_generation=2");
    await assert.rejects(finish(), /saved Deep Scan state/);
    assert.equal(update, undefined);
    assert.equal(await readFile(manifestPath, "utf8"), draft);
    update = () => {
      db.prepare(
        "UPDATE scan_progress SET scope_file_count=7 WHERE scan_id=?",
      ).run(other.scanId);
    };
    assert.equal((await finish(2)).deepScan.status, "succeeded");
    assert.equal(update, undefined);
    assert.equal(
      db
        .prepare("SELECT scope_file_count FROM scan_progress WHERE scan_id=?")
        .get(other.scanId)!.scope_file_count,
      7,
    );
  },
);

test(
  "interruption cancels active workers and seals their unfinished evidence",
  { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
  async (t) => {
    const { state, command, openDatabase, deepScan, worker } =
      await createRunningWorker(t, "pending");
    const { scanId, scanDir } = deepScan;
    await writeFile(
      worker.resultPath,
      JSON.stringify({
        scanId,
        complete: false,
        findings: [finding("one", "fixture.py")],
        reviewState: { surfaces: [], deferred: [], explicitExclusions: [] },
      }),
    );
    const args = {
      scanId,
      deepStatus: "interrupted",
      message: "provider stopped",
    };
    const stopped = await deepScanCommand("fail-deep-scan", state, args);
    assert.equal(stopped.deepScan.status, "interrupted");
    assert.equal(stopped.deepScan.workers[0].status, "canceled");
    assert.deepEqual(stopped, await command("fail-deep-scan", args));
    const manifest = await readFile(join(scanDir, "scan-manifest.json"));
    assert.equal(JSON.parse(manifest.toString()).scan.status, "interrupted");
    assert.equal(
      openDatabase().prepare("SELECT seal_manifest_digest FROM scans").get()!
        .seal_manifest_digest,
      "sha256:" + hash("sha256", manifest),
    );
    assert.equal(
      (await command("get-scan", { scanId })).scan.findings.length,
      1,
    );
  },
);
