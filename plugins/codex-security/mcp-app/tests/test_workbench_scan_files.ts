import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";
import { test } from "node:test";
import { readJson } from "./support/json.ts";
import { pluginRoot } from "./workbench-command-fixture.ts";
import { createRepositoryHistory } from "./workbench-repository-fixture.ts";

test(
  "scan file fields respect the checkout, manifest seal and saved review independently",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { start, targetPath, command, openDatabase, commit } =
      await createRepositoryHistory(t);
    const scanId = await start(targetPath, "2026-06-01T00:00:00Z");
    const db = openDatabase();
    const row = db.prepare("SELECT * FROM scans WHERE id=?").get(scanId)!;
    const dir = String(row.scan_dir);
    async function read() {
      const { scan } = await command("get-scan", {
        scanId,
        includeCoverageDetails: true,
      });
      return scan;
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
    const full = await read();
    assert.equal(
      full.artifacts.sarifReport,
      join(dir, "exports/results.sarif"),
    );
    assert.equal(full.reportAvailable, false);
    assert.ok(full.threatModelAvailable);
    assert.equal(full.threatModelProvenance?.scanId, scanId);
    assert.equal(full.threatModelProvenance?.revision, row.target_revision);
    assert.equal(full.threatModelPath, undefined);
    assert.ok(full.remediationAvailable);
    assert.deepEqual(full.coverage?.deferredReview, [
      { reason: "Needs another review", paths: [] },
    ]);

    await writeFile(name, JSON.stringify(manifest) + "\n");
    const altered = await read();
    assert.equal(altered.coverage, undefined);
    assert.equal(altered.threatModelAvailable, false);
    assert.equal(altered.threatModelProvenance, undefined);

    manifest.scan.target.displayName = "foreign";
    await pin();
    const foreign = await read();
    assert.equal(foreign.threatModelAvailable, false);
    assert.equal(foreign.coverage?.deferredCount, undefined);
    manifest.scan.target.displayName = basename(targetPath);
    delete manifest.scan.threatModel;
    manifest.scan.review.deferredCount = 2;
    await pin();
    await rm(findingsPath);
    commit("--allow-empty", "-qm", "changed");
    const history = await read();
    assert.equal(history.remediationAvailable, false);
    assert.equal(history.coverage?.deferredCount, 2);
    assert.equal(history.coverage?.deferredReview, undefined);

    // A new directory at the same path must report replacement even if
    // the checkout still resolves to a valid worktree.
    const owner = db.prepare("UPDATE scans SET target_inode=? WHERE id=?");
    owner.run(0, scanId);
    assert.match(
      (await read()).remediationUnavailableReason!,
      /path was replaced/,
    );
    owner.run(row.target_inode, scanId);

    db.prepare("UPDATE scans SET status='failed' WHERE id=?").run(scanId);
    const failed = await read();
    assert.equal(failed.remediationAvailable, false);
    assert.equal(failed.resultsRecoveryNeeded, false);
    assert.equal(failed.coverage?.deferredCount, undefined);
    db.prepare(
      "UPDATE deep_scan_runs SET publication_error_message='failed' WHERE scan_id=?",
    ).run(scanId);
    assert.equal((await read()).resultsRecoveryNeeded, true);
  },
);
