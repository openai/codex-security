import assert from "node:assert/strict";
import type { DatabaseSync } from "node:sqlite";
import { isRecord } from "../src/record.ts";
import type { CompletionScan } from "../src/workbench/completion-binding.ts";
import type { ScanDocuments } from "../src/workbench/completion-parent.ts";
import { importPluginSource, importSource } from "./import-module.ts";
import type { createWorkerFixture } from "./workbench-command-fixture.ts";

const { completionScan, workbenchCompletionBinding } = await importPluginSource(
  "src/workbench/completion-binding.ts",
);
const { captureWorkers, unchangedSelection } = await importSource(
  "src/workbench/retained-workers.ts",
);
export { completionScan, captureWorkers, unchangedSelection };

export function stoppedBinding(
  scan: CompletionScan,
  status: "failed" | "interrupted",
) {
  return {
    ...workbenchCompletionBinding(scan, new Date().toISOString()),
    status,
  };
}

export function insertRetainedWorker(
  db: DatabaseSync,
  worker: Awaited<ReturnType<typeof createWorkerFixture>>,
  status: "succeeded" | "running" | "canceled",
  created = Date.now(),
) {
  db.prepare(
    `INSERT INTO deep_scan_workers(id,scan_id,kind,status,prompt_path,artifact_dir,result_manifest_path,attempt,created_at,updated_at)
      VALUES(?,?,?,?,?,?,?,?,?,?)`,
  ).run(
    worker.id,
    worker.scanId,
    worker.kind,
    status,
    worker.promptPath,
    worker.artifactDir,
    status === "succeeded" ? worker.resultPath : null,
    worker.attempt,
    new Date(created).toISOString(),
    new Date().toISOString(),
  );
}

// Check worker output and provenance without rerunning the merge being tested.
export function assertRetained(
  [manifest, findings, coverage]: ScanDocuments,
  labels: string[],
) {
  const rows = findings.findings;
  assert.ok(Array.isArray(rows) && rows.every(isRecord));
  assert.deepEqual(
    rows.map((row) => row.title),
    labels.map((label) => "Unsafe request output " + label),
  );
  assert.equal(coverage.mode, "deep_repository");
  assert.deepEqual(coverage.includePaths, ["."]);
  assert.deepEqual(coverage.excludePaths, []);
  assert.ok(isRecord(manifest.scan.preservedSources));
  const sources = Object.entries(manifest.scan.preservedSources);
  assert.ok(sources.length);
  for (const [name, digest] of sources) {
    assert.ok(typeof digest === "string", name);
    assert.match(digest, /^[0-9a-f]{64}$/u, name);
    if (/^(?:source-order|checkpoint-heads)\//u.test(name))
      assert.ok(name.endsWith(digest + ".json"));
  }
}
