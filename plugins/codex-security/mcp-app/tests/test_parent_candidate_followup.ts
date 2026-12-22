import { finding } from "./scan-draft-fixture.ts";
import assert from "node:assert/strict";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { importSource } from "./import-module.ts";
import { readFixtureCoverage } from "./deep_scan_coverage_fixture.ts";
import { createWorkbenchRunner } from "./workbench-command-fixture.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const { recordCodexSecurityScanDraftViaWorkbench } = await importSource(
  "src/artifact-scan-draft.ts",
);
const { createScanArtifactContext } = await importSource(
  "src/artifact-context.ts",
);

function candidate(id: string) {
  return {
    finding: {
      ...finding(id, "src/example.py"),
      provenance: { source: "local_plugin", candidateId: id },
    },
    task: {
      id: "gap-" + id,
      candidateId: id,
      reason: "Check " + id,
      paths: ["src/example.py"],
    },
  };
}
for (const outcome of ["completion", "interrupted recovery"]) {
  test(`parent candidate tasks reflect their latest observation through ${outcome}`, async (t) => {
    const root = await temporaryDirectory("parent-candidate-followup-", true);
    t.after(() => rm(root, { recursive: true, force: true }));
    const target = path.join(root, "target");
    const scanDir = path.join(root, "scan");
    await mkdir(path.join(target, "src"), { recursive: true });
    await mkdir(scanDir, { mode: 0o700 });
    await writeFile(
      path.join(target, "src/example.py"),
      "# Synthetic source\n",
    );
    const stoppedRetry = outcome === "interrupted recovery";
    const runWorkbench = createWorkbenchRunner(root, stoppedRetry);
    const registered = await runWorkbench([
      "register-cli-scan",
      "--repository",
      target,
      "--scan-dir",
      scanDir,
      "--recipe-json",
      JSON.stringify({
        config: {},
        mode: "standard",
        repository: target,
        target: { kind: "repository", paths: [] },
      }),
    ]);
    const scanId = registered.scanId;
    const context = await createScanArtifactContext(scanId, runWorkbench, {
      requireRunning: true,
    });
    const closed = candidate("closed");
    const reopened = candidate("reopened");
    const write = (
      complete: boolean,
      reported: ReturnType<typeof candidate>,
      pending: ReturnType<typeof candidate>,
    ) =>
      recordCodexSecurityScanDraftViaWorkbench(
        context,
        {
          scanId,
          complete,
          findings: [reported.finding],
          reviewState: {
            surfaces: [],
            explicitExclusions: [],
            deferred: [pending.task],
          },
        },
        runWorkbench,
      );
    await write(false, reopened, closed);
    const written = await write(true, closed, reopened);
    assert.equal(written.findingCount, 2);
    assert.deepEqual(written.reviewState.deferred, [reopened.task]);
    if (stoppedRetry) {
      const stopped = await runWorkbench([
        "fail-scan",
        "--scan-id",
        scanId,
        "--message",
        "Synthetic stop.",
      ]);
      assert.equal(stopped.scan.resultsRecoveryNeeded, true);
      await runWorkbench(["recover-scan-results", "--scan-id", scanId]);
    } else {
      await runWorkbench(["complete-scan", "--scan-id", scanId]);
    }
    const saved = (await runWorkbench(["get-scan", "--scan-id", scanId])).scan;
    assert.equal(saved.resultsRecoveryNeeded, false);
    assert.equal(saved.findingCount, 2);
    const published = await readFixtureCoverage(
      scanDir,
      path.join(root, "state"),
    );
    assert.deepEqual(
      published.deferred.filter(
        (row: { id: string }) => row.id !== "scan-stopped",
      ),
      [reopened.task],
    );
    const bytes = await readFile(
      path.join(scanDir, "scan-manifest.json"),
      "utf8",
    );
    await runWorkbench([
      stoppedRetry ? "recover-scan-results" : "get-scan",
      "--scan-id",
      scanId,
    ]);
    assert.equal(
      await readFile(path.join(scanDir, "scan-manifest.json"), "utf8"),
      bytes,
    );
  });
}
