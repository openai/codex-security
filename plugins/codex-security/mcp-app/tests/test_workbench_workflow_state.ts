import assert from "node:assert/strict";
import { test } from "node:test";
import { join } from "node:path";
import { rm, symlink, writeFile } from "node:fs/promises";
import { importSource } from "./import-module.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const { findingWorkflow } = (await importSource(
  "src/workbench/finding-workflow.ts",
)) as typeof import("../src/workbench/finding-workflow.ts");

test(
  "workflow stages, pending writes and source snapshots agree with Python",
  { skip: process.platform !== "linux" },
  async (t) => {
    const {
      command,
      targetPath: repository,
      openDatabase,
      start,
    } = await createRepositoryHistory(t);
    const id = "mixed-runtime";
    const scanId = await start(repository);
    const db = openDatabase();
    const py = (args: object) =>
      command("finding-workflow", {}, JSON.stringify({ id, ...args }));
    const js = (args: object) => findingWorkflow(db, { id, ...args });
    const scanDir = db
      .prepare("SELECT scan_dir FROM scans WHERE id=?")
      .get(scanId)!.scan_dir;
    db.prepare("UPDATE scans SET status='complete',cost_json=? WHERE id=?").run(
      JSON.stringify({ usage: { coverage: "partial" } }),
      scanId,
    );
    await py({
      action: "bind",
      binding: { repositoryPath: repository, scanDir, scanId },
    });
    const replay = { action: "get", replay: true, binding: { scanId } };
    assert.deepEqual(await js(replay), await py(replay));
    const extra = join(repository, "extra");
    await writeFile(extra, "edit");
    await assert.rejects(js(replay), /contents changed.*Use a new workflow ID/);
    await assert.rejects(py(replay), /contents changed.*Use a new workflow ID/);
    await rm(extra);
    const stage = "dedupe";
    for (const action of [
      { action: "get" },
      { action: "bind", binding: { scope: { allRepositories: true } } },
      { action: "begin", stage },
      {
        action: "prepare-dedupe",
        stage,
        pendingWrite: ["pending"],
        result: { count: 2 },
      },
      { action: "fail", stage, error: "retry\0here" },
      { action: "begin", stage },
      { action: "complete", stage, result: [] },
      { action: "fail", stage, error: "ignored" },
    ]) {
      assert.deepEqual(await js(action), await py({ action: "get" }));
    }
    const before = await py({ action: "get" });
    await assert.rejects(
      js({ action: "bind", binding: { scanId: "other" } }),
      /different scanId/,
    );
    assert.deepEqual(await js({ action: "get" }), before);
    const optionalEvidence = {
      action: "source",
      repository: extra,
      evidence: true,
      optional: true,
    };
    assert.deepEqual(await js(optionalEvidence), await py(optionalEvidence));
    await symlink(repository, extra);
    assert.deepEqual(await js(optionalEvidence), await py(optionalEvidence));
    await rm(extra);
    const ignored = join(repository, "private");
    await writeFile(ignored, "private");
    for (const evidence of [true, false]) {
      const query = {
        action: "source",
        repository,
        privateStatePaths: [ignored],
        evidence,
      };
      assert.deepEqual(await js(query), await py(query));
    }
  },
);
