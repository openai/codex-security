import assert from "node:assert/strict";
import type { DatabaseSync } from "node:sqlite";
import type { CompletionScan } from "../src/workbench/completion-binding.ts";
import { importSource } from "./import-module.ts";
import {
  pluginRoot,
  type createWorkerFixture,
} from "./workbench-command-fixture.ts";

const { completionScan, workbenchCompletionBinding } = await importSource(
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
    ...workbenchCompletionBinding(
      scan,
      new Date().toISOString(),
      undefined,
      pluginRoot,
    ),
    status,
  };
}

export function insertRetainedWorker(
  db: DatabaseSync,
  worker: Awaited<ReturnType<typeof createWorkerFixture>>,
  status: "succeeded" | "running" | "canceled",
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
    new Date().toISOString(),
    new Date().toISOString(),
  );
}

// Check worker output and provenance without rerunning the merge being tested.
export function assertRetained(
  [manifest, findings, coverage]: Record<string, any>[],
  labels: string[],
) {
  assert.deepEqual(
    findings.findings.map((row: { title: string }) => row.title),
    labels.map((label) => "Unsafe request output " + label),
  );
  assert.equal(coverage.mode, "deep_repository");
  assert.deepEqual(coverage.includePaths, ["."]);
  assert.deepEqual(coverage.excludePaths, []);
  const sources = Object.entries(manifest.scan.preservedSources);
  assert.ok(sources.length);
  for (const [name, digest] of sources) {
    assert.match(String(digest), /^[0-9a-f]{64}$/u, name);
    if (/^(?:source-order|checkpoint-heads)\//u.test(name))
      assert.ok(name.endsWith(digest + ".json"));
  }
}
