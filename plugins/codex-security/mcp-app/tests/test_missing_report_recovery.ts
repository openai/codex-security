import assert from "node:assert/strict";
import {
  mkdir,
  readFile,
  rename,
  rmdir,
  unlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { bundledMcpDefine, importSource } from "./import-module.ts";
import { finding } from "./scan-draft-fixture.ts";
import {
  createWorkbenchFixture,
  writePrivateFile,
} from "./workbench-command-fixture.ts";

const { scanFiles } = await importSource("src/workbench/scan-files.ts", {
  define: bundledMcpDefine("helpers"),
});

for (const mode of ["standard", "deep"] as const)
  test(`a stopped ${mode} scan can restore a lost report only from intact evidence`, async (t) => {
    const { command, request, openDatabase } = await createWorkbenchFixture(t);
    const { scanId, scanDir } =
      mode === "deep"
        ? (await command("begin-deep-scan", request)).deepScan
        : (await command("start-prompt-only-scan", { ...request, mode })).scan;
    const reportPath = "findings/example/example.md";
    const portfolioPath = "hardening/hardening.md";
    for (const path of [reportPath, portfolioPath])
      await writePrivateFile(join(scanDir, path), "Details");
    const manifest = join(scanDir, "scan-manifest.json");
    await writeFile(
      manifest,
      JSON.stringify({
        scan: {
          target: { kind: "directory_snapshot" },
          mode: mode === "deep" ? "deep_repository" : "repository",
          scope: { includePaths: ["."], excludePaths: [] },
          reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
          hardening: { portfolioPath },
        },
      }),
    );
    const findings = join(scanDir, "findings.json");
    await writeFile(
      findings,
      JSON.stringify({
        findings: [
          { ...finding("example", "fixture.py"), writeup: { reportPath } },
        ],
      }),
    );
    const { scan } = await command("fail-scan", { scanId, message: "stopped" });
    assert.ok(scan.sealManifestDigest, JSON.stringify(scan.warnings));
    const report = join(scanDir, "report.md");
    const expected = await readFile(report);
    const db = openDatabase();
    const saved = db.prepare("SELECT * FROM scans WHERE id=?");
    saved.setReadBigInts(true);
    const row = saved.get(scanId)!;
    const needsRecovery = async () =>
      (await scanFiles(db, row)()).resultsRecoveryNeeded;
    await unlink(report);
    await mkdir(report);
    assert.equal(await needsRecovery(), false);
    await rmdir(report);
    assert.equal(await needsRecovery(), true);
    await assert.rejects(readFile(report), { code: "ENOENT" });

    const { preservedSources } = JSON.parse(
      await readFile(manifest, "utf8"),
    ).scan;
    for (const name of [
      reportPath,
      portfolioPath,
      "findings.json",
      ...Object.keys(preservedSources),
    ]) {
      const path = join(scanDir, name);
      await rename(path, path + ".hidden");
      assert.equal(await needsRecovery(), false, name);
      await rename(path + ".hidden", path);
    }
    const checkpoint = join(
      scanDir,
      Object.keys(preservedSources).find((path) =>
        path.startsWith("checkpoints/"),
      )!,
    );
    const original = await readFile(checkpoint);
    await writeFile(checkpoint, "{}");
    assert.equal(await needsRecovery(), false);
    await writeFile(checkpoint, original);

    const { scan: recovered } = await command("recover-scan-results", {
      scanId,
    });
    assert.deepEqual(await readFile(report), expected);
    assert.equal(recovered.sealManifestDigest, scan.sealManifestDigest);
    assert.equal(recovered.progress.status, "failed");
    assert.equal(recovered.resultsRecoveryNeeded, false);

    await unlink(report);
    await writeFile(
      findings,
      '{"findings":' + "[".repeat(10000) + "]".repeat(10000) + "}",
    );
    const { scan: reviewed } = await command("set-finding-triage", {
      occurrenceId: scan.findings[0].occurrenceId,
      status: "closed",
      closeReason: "false_positive",
      note: "Reviewed",
    });
    assert.equal(reviewed.findings[0].triage.status, "closed");
    assert.equal(reviewed.resultsRecoveryNeeded, false);
  });
