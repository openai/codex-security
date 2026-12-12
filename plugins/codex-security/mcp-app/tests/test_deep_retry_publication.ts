import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  mkdir,
  readFile,
  writeFile,
  unlink,
  symlink,
  utimes,
} from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { reference } from "./retention-reference.ts";
import { apiSurface, finding, workerDraft } from "./scan-draft-fixture.ts";
import { fixturePython } from "./support/python.ts";
import {
  createWorkbenchFixture,
  createWorkerFixture,
  pluginRoot,
} from "./workbench-command-fixture.ts";

const { archiveDirectory } = await importSource("src/deep-scan/artifacts.ts");
const { scanWriteCommand } = await importSource("src/workbench/scan-draft.ts");
const { captureWorkers, unchangedWorkers } = await importSource(
  "src/workbench/retained-workers.ts",
);
const { unchangedParent } = await importSource(
  "src/workbench/frozen-parent.ts",
);
const { deepScanCommand } = await importSource("src/workbench/deep-state.ts");
const { completionScan, workbenchCompletionBinding } = await importSource(
  "src/workbench/completion-binding.ts",
);

for (const retry of [true, false]) {
  test(
    retry
      ? "interruption retains an archived worker without accepting a changed retry"
      : "interruption preserves a linked terminal parent publication",
    { skip: process.platform !== "linux" || !existsSync("/usr/bin/flock") },
    async (t) => {
      const f = await createWorkbenchFixture(t);
      const { deepScan } = await f.command("begin-deep-scan", f.request);
      const { scanId, scanDir } = deepScan;
      const db = f.openDatabase();
      db.prepare(
        "UPDATE scans SET handoff_status='delivered', handoff_claim_token=NULL, continuation_thread_id='owner' WHERE id=?",
      ).run(scanId);
      const scan = () => completionScan(db, scanId);
      const binding = {
        ...workbenchCompletionBinding(
          scan(),
          new Date().toISOString(),
          undefined,
          pluginRoot,
        ),
        status: "interrupted",
      };
      const stage = join(scanDir, "drafts");
      await mkdir(stage, { recursive: true });
      const request = {
        scanId,
        modelThreadId: "owner",
        draftPath: join(stage, "abc.json"),
        checkpointPath: join(stage, "abc.checkpoint.json"),
      };
      for (const first of [true, false]) {
        const complete = !(retry || first);
        const input = {
          ...workerDraft(first ? [] : [finding("parent", "fixture.py")]),
          scanId,
          complete,
        };
        const draft = {
          manifest: {
            scan: {
              target: { kind: binding.allowedTargetKinds[0] },
              ...(complete ? {} : { complete }),
            },
          },
          findings: { findings: input.findings },
          reviewState: input.reviewState,
        };
        await writeFile(request.checkpointPath, JSON.stringify(input));
        await writeFile(request.draftPath, JSON.stringify(draft));
        assert.equal(
          (
            await scanWriteCommand(
              f.state,
              "write-scan-draft",
              request,
              pluginRoot,
            )
          ).status,
          "draft_written",
        );
      }
      const read = async (path: string) =>
        JSON.parse(await readFile(join(scanDir, path), "utf8"));
      const manifest = await read("scan-manifest.json");
      const head = await read("checkpoint-head.json");
      const input = await read("checkpoints/" + head.inputCheckpoint);
      assert.ok(input.publication.previousInputCheckpoint);
      let archive: string | undefined;
      if (retry) {
        const worker = await createWorkerFixture(
          deepScan,
          "retry",
          "discovery",
        );
        const result = JSON.stringify({
          scanId,
          findings: [finding("archived", "fixture.py")],
          complete: false,
          reviewState: {
            surfaces: [
              apiSurface("needs_follow_up", [
                "artifacts/review.txt",
                relative(
                  scanDir,
                  join(worker.artifactDir, "artifacts/qualified.txt"),
                ),
              ]),
            ],
            deferred: [{ id: "todo", reason: "later", surfaceIds: ["api"] }],
          },
        });
        const checkpoint = hash("sha256", result) + ".json";
        await mkdir(join(worker.artifactDir, "artifacts"));
        await writeFile(
          join(worker.artifactDir, "artifacts/review.txt"),
          "review",
        );
        await writeFile(
          join(worker.artifactDir, "artifacts/qualified.txt"),
          "first attempt",
        );
        await mkdir(join(worker.artifactDir, "checkpoints"));
        await writeFile(
          join(worker.artifactDir, "checkpoints", checkpoint),
          result,
        );
        await writeFile(
          join(worker.artifactDir, "checkpoint-head.json"),
          JSON.stringify({ checkpoint }),
        );
        archive = join(dirname(worker.artifactDir), "attempts", "attempt-01");
        await archiveDirectory(worker.artifactDir, archive);
        await mkdir(join(worker.artifactDir, "artifacts"), { recursive: true });
        await writeFile(
          join(worker.artifactDir, "artifacts/qualified.txt"),
          "retry",
        );
        await writeFile(
          worker.resultPath,
          JSON.stringify({
            ...workerDraft([finding("retry", "fixture.py")]),
            scanId,
            complete: false,
          }),
        );
        db.prepare(
          `INSERT INTO deep_scan_workers(id,scan_id,kind,status,prompt_path,artifact_dir,attempt,created_at,updated_at)
        SELECT ?,scan_id,'discovery','running',?,?,2,updated_at,updated_at FROM deep_scan_runs WHERE scan_id=?`,
        ).run(worker.id, worker.promptPath, worker.artifactDir, scanId);
      }
      const capture = () => captureWorkers(db, scan(), binding, manifest);
      const plan = capture();
      assert.ok(plan);
      const workers = db
        .prepare("SELECT * FROM deep_scan_workers WHERE scan_id=?")
        .all(scanId);
      const expected = JSON.parse(
        execFileSync(fixturePython, ["-B", "-c", reference], {
          cwd: join(pluginRoot, "scripts"),
          encoding: "utf8",
          input: JSON.stringify({ scanId, scanDir, binding, workers }),
        }),
      );
      assert.deepEqual(plan.documents, expected);
      if (archive) {
        const alias = join(dirname(archive), "attempt-03");
        await symlink(archive, alias);
        assert.equal(capture(), undefined);
        await assert.rejects(plan.publishCheckpoint(), /changed/);
        await unlink(alias);
      }
      const orphan = JSON.stringify({
        ...input,
        complete: false,
        publication: {
          previousCheckpoint: head.checkpoint,
          previousInputCheckpoint: head.inputCheckpoint,
        },
      });
      const orphanPath = join(
        scanDir,
        "checkpoints",
        hash("sha256", orphan) + ".json",
      );
      await writeFile(orphanPath, orphan);
      await utimes(orphanPath, 123, 123);
      const args = {
        scanId,
        deepStatus: "interrupted",
        message: "interrupted",
      };
      const fail = () =>
        deepScanCommand("fail-deep-scan", f.state, args, pluginRoot);
      assert.deepEqual(await fail(), { requiresPython: true });
      assert.equal(scan().status, "running");
      await unlink(orphanPath);
      const stopped = await fail();
      assert.equal(stopped.deepScan.status, "interrupted");
      assert.deepEqual(await f.command("fail-deep-scan", args), stopped);
      assert.equal(
        (await read("findings.json")).findings.length,
        retry ? 3 : 1,
      );
      assert.ok(retry ? unchangedWorkers(db, scan()) : unchangedParent(scan()));
    },
  );
}
