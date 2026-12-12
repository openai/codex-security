import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { readJson } from "./support/json.ts";
import { pluginRoot } from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

const { scanFiles } = (await importSource(
  "src/workbench/scan-files.ts",
)) as typeof import("../src/workbench/scan-files.ts");

test(
  "scan file fields respect the checkout, manifest seal and saved review independently",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { start, targetPath, command, openDatabase, git } =
      await createRepositoryHistory(t);
    const scanId = await start(targetPath, "2026-06-01T00:00:00Z");
    const db = openDatabase();
    const statement = db.prepare("SELECT * FROM scans WHERE id=?");
    statement.setReadBigInts(true);
    const saved = () => statement.get(scanId)!;
    const row = saved();
    const dir = String(row.scan_dir);
    const native = () => scanFiles(db, saved(), true, pluginRoot)?.();
    async function compare() {
      const result = await native();
      const { scan } = await command("get-scan", {
        scanId,
        includeCoverageDetails: true,
      });
      assert.ok(result);
      for (const field of [
        "artifacts",
        "reportAvailable",
        "threatModelAvailable",
        "threatModelProvenance",
        "threatModelPath",
        "coverage",
        "remediationAvailable",
        "remediationUnavailableReason",
        "resultsRecoveryNeeded",
      ] as const) {
        assert.deepEqual(result[field], scan[field], field);
      }
      return result;
    }

    const example = join(pluginRoot, "examples/completed-scan");
    const manifest = await readJson(example, "scan-manifest.json");
    const findings = JSON.stringify({
      ...(await readJson(example, "findings.json")),
      scanId,
      findings: [],
    });
    const name = join(dir, "scan-manifest.json");
    const model = { summary: "A synthetic model." };
    Object.assign(manifest.scan, {
      id: scanId,
      threatModel: model,
      target: {
        kind: "git_revision",
        displayName: basename(targetPath),
        targetId: row.target_id,
        revision: row.target_revision,
      },
    });
    manifest.scan.artifacts[0].sha256 = hash("sha256", findings);
    async function pin() {
      const bytes = JSON.stringify(manifest);
      await writeFile(name, bytes);
      const digest = "sha256:" + hash("sha256", bytes);
      db.prepare("UPDATE scans SET seal_manifest_digest=? WHERE id=?").run(
        digest,
        scanId,
      );
      return digest;
    }
    await mkdir(join(dir, "exports"), { recursive: true });
    await writeFile(join(dir, "exports/results.sarif"), "{}");
    const findingsPath = join(dir, "findings.json");
    await writeFile(findingsPath, findings);
    const digest = await pin();
    db.prepare("UPDATE scans SET finalized_review_json=? WHERE id=?").run(
      JSON.stringify({
        manifestDigest: digest,
        deferred: [{ reason: "Needs another review" }],
      }),
      scanId,
    );
    const full = await compare();
    assert.ok(full.threatModelAvailable);
    assert.ok(full.remediationAvailable);
    assert.deepEqual(full.coverage?.deferredReview, [
      { reason: "Needs another review", paths: [] },
    ]);

    await writeFile(name, JSON.stringify(manifest) + "\n");
    const altered = await compare();
    assert.equal(altered.coverage, undefined);
    assert.equal(altered.threatModelAvailable, false);

    manifest.scan.target.displayName = "foreign";
    await pin();
    assert.equal((await compare()).threatModelAvailable, false);
    manifest.scan.target.displayName = basename(targetPath);
    delete manifest.scan.threatModel;
    manifest.scan.review.deferredCount = 2;
    await pin();
    await rm(findingsPath);
    git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.invalid",
      "commit",
      "--allow-empty",
      "--no-gpg-sign",
      "-qm",
      "changed",
    );
    const history = await compare();
    assert.equal(history.remediationAvailable, false);
    assert.equal(history.coverage?.deferredCount, 2);
    assert.equal(history.coverage?.deferredReview, undefined);

    // A new directory at the same path must report replacement even if
    // the checkout still resolves to a valid worktree.
    const owner = db.prepare("UPDATE scans SET target_inode=? WHERE id=?");
    owner.run(0, scanId);
    assert.match(
      (await compare()).remediationUnavailableReason!,
      /path was replaced/,
    );
    owner.run(row.target_inode, scanId);

    db.prepare("UPDATE scans SET status='failed' WHERE id=?").run(scanId);
    assert.equal((await compare()).remediationAvailable, false);
    db.prepare(
      "UPDATE deep_scan_runs SET publication_error_message='failed' WHERE scan_id=?",
    ).run(scanId);
    assert.equal((await compare()).resultsRecoveryNeeded, true);
  },
);
