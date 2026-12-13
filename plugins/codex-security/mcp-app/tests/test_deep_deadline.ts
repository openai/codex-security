import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile, readdir, writeFile, utimes } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { finding, apiSurface } from "./scan-draft-fixture.ts";
import { fixturePython } from "./support/python.ts";
import {
  createWorkbenchFixture,
  createWorkerFixture,
  pluginRoot,
} from "./workbench-command-fixture.ts";

const { deepScanCommand } = await importSource("src/workbench/deep-state.ts");
const reference = `
import json,sys,sqlite3,tempfile,shutil
from pathlib import Path
import workbench_db as wb
from workbench_saved_results import preserve_deep_deadline_draft
path,id,reduced=sys.argv[1:]
db=sqlite3.connect(":memory:")
db.row_factory=sqlite3.Row
sqlite3.connect(path).backup(db)
with tempfile.TemporaryDirectory() as temp:
    root=Path(temp)/"scan"
    scan=dict(wb.require_scan(db,id))
    shutil.copytree(scan["scan_dir"],root)
    db.execute("update deep_scan_workers set artifact_dir=replace(artifact_dir,?,?)",
        (scan["scan_dir"],str(root)))
    scan["scan_dir"]=str(root)
    preserve_deep_deadline_draft(wb,db,scan,preserve_reduction=reduced=="true")
    print(json.dumps([json.loads((root/name).read_bytes()) for name in
        ("scan-manifest.json","findings.json","checkpoint-head.json")]))
`;

for (const stage of [
  "before reduction",
  "with only setup completed",
  "after reduction",
  "without worker drafts",
]) {
  const setupOnly = stage === "with only setup completed";
  const reduced = stage !== "before reduction" && !setupOnly;
  test(
    `deadline ${stage} keeps unfinished reviews in a recoverable parent draft`,
    { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
    async (t) => {
      const { state, request, command, openDatabase } =
        await createWorkbenchFixture(t);
      const { deepScan } = await command("begin-deep-scan", request);
      const { scanId, scanDir } = deepScan;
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
      const db = openDatabase();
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
      const add =
        db.prepare(`INSERT INTO deep_scan_workers(id,scan_id,kind,status,artifact_dir,prompt_path,attempt,created_at,updated_at)
    SELECT ?,scan_id,?,?,?,?,1,updated_at,updated_at FROM deep_scan_runs WHERE scan_id=?`);
      add.run(
        worker.id,
        "discovery",
        "canceled",
        worker.artifactDir,
        worker.promptPath,
        scanId,
      );
      if (reduced) {
        const dedup = await createWorkerFixture(deepScan, "reduced", "dedup");
        add.run(
          dedup.id,
          "dedup",
          "succeeded",
          dedup.artifactDir,
          dedup.promptPath,
          scanId,
        );
      }
      if (setupOnly) {
        const setup = await createWorkerFixture(deepScan, "setup", "discovery");
        await writeFile(
          setup.resultPath,
          JSON.stringify({
            scanId,
            findings: [finding("ignored", "fixture.py")],
            reviewState: {},
          }),
        );
        add.run(
          setup.id,
          "setup",
          "succeeded",
          setup.artifactDir,
          setup.promptPath,
          scanId,
        );
      }
      db.prepare(
        "UPDATE deep_scan_runs SET created_at='2000-01-01T00:00:00Z',completion_sequence=?",
      ).run(Number(reduced));
      const [expected, findings, head] = JSON.parse(
        execFileSync(
          fixturePython,
          [
            "-c",
            reference,
            join(state, "workbench.sqlite3"),
            scanId,
            String(reduced),
          ],
          { cwd: join(pluginRoot, "scripts"), encoding: "utf8" },
        ),
      );
      const args = { scanId, manifestPath, terminalReason: "capped" };
      const finish = () =>
        deepScanCommand("finish-deep-scan", state, args, pluginRoot);
      db.exec(
        `CREATE TRIGGER reject_deadline BEFORE UPDATE ON deep_scan_runs BEGIN SELECT RAISE(ABORT,'stop publication'); END`,
      );
      await assert.rejects(finish(), /stop publication/);
      assert.equal(await readFile(manifestPath, "utf8"), parent);
      assert.deepEqual(await readdir(join(scanDir, "checkpoints")), []);
      assert.equal(existsSync(join(scanDir, "checkpoint-head.json")), false);
      assert.equal(
        db.prepare("SELECT status FROM deep_scan_runs").get()!.status,
        "running",
      );
      db.exec("DROP TRIGGER reject_deadline");
      const finished = await finish();
      assert.equal(finished.deepScan.status, "succeeded");
      const actual = JSON.parse(await readFile(manifestPath, "utf8"));
      actual.scan.completedAt = expected.scan.completedAt;
      assert.deepEqual(actual, expected);
      assert.deepEqual(
        JSON.parse(await readFile(findingsPath, "utf8")),
        findings,
      );
      assert.deepEqual(
        JSON.parse(
          await readFile(join(scanDir, "checkpoint-head.json"), "utf8"),
        ),
        head,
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
  "interruption cancels active workers and seals their unfinished evidence",
  { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
  async (t) => {
    const { state, request, command, openDatabase } =
      await createWorkbenchFixture(t);
    const { deepScan } = await command("begin-deep-scan", request);
    const { scanId, scanDir } = deepScan;
    const worker = await createWorkerFixture(deepScan, "pending", "discovery");
    await command("upsert-deep-scan-worker", {
      scanId,
      kind: "discovery",
      workerId: worker.id,
      status: "running",
      promptPath: worker.promptPath,
      artifactDir: worker.artifactDir,
    });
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
    const stopped = await deepScanCommand(
      "fail-deep-scan",
      state,
      args,
      pluginRoot,
    );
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
