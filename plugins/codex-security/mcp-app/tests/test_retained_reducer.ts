import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { readFile, utimes } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { apiSurface } from "./scan-draft-fixture.ts";
import {
  finding,
  recoveryPair,
  savedWorker,
} from "./scan-identity-recovery-fixture.ts";
import { writePrivateFile } from "./workbench-command-fixture.ts";

const { mergeSavedResults } = await importSource(
  "src/workbench/retained-coverage.ts",
);

function mergeFor(
  root: string,
  scanId: string | undefined,
  workers: Record<string, unknown>[],
  projectWorkerCoverage = false,
) {
  assert.ok(scanId);
  const binding = {
    coverageMode: "deep_repository",
    scope: { includePaths: ["."], excludePaths: [] },
  };
  return (selection = {}) =>
    mergeSavedResults(root, scanId, binding, workers, [], {
      reason: "Stopped",
      stopped: true,
      scanMode: "deep",
      projectWorkerCoverage,
      ...selection,
    });
}

for (const state of ["canceled", "checkpoint only", "incomplete", "complete"])
  test(`projected findings keep their registered worker and review authority (${state})`, async (t) => {
    const {
      recovered: { root, context },
    } = await recoveryPair(t, "deep");
    const dir = join(
      root,
      "artifacts/deep_discovery/workers/discovery-1/output",
    );
    const row = finding("Recovered");
    row.provenance.workerId = "unrelated";
    const reportPath = "findings/example/example.md";
    row.writeup = { reportPath };
    await writePrivateFile(join(dir, reportPath), "Worker report");
    await writePrivateFile(join(root, reportPath), "Different parent report");
    const payload = JSON.stringify({
      scanId: context.scanId,
      complete: state !== "incomplete",
      findings: [row],
      reviewState: {
        surfaces: [apiSurface("needs_follow_up", [])],
        deferred: [],
        explicitExclusions: [],
      },
    });
    if (state === "checkpoint only") {
      const checkpoint = hash("sha256", payload) + ".json";
      await writePrivateFile(join(dir, "checkpoints", checkpoint), payload);
      await writePrivateFile(
        join(dir, "checkpoint-head.json"),
        JSON.stringify({ checkpoint }),
      );
    } else await writePrivateFile(join(dir, "result.json"), payload);
    const status = state === "canceled" ? "canceled" : "succeeded";
    const worker = savedWorker(dir, "registered", status);
    const merge = mergeFor(root, context.scanId, [worker], true);
    const live = await merge();
    const { scan } = live[0];
    const replay = await merge({
      frozenSourceDigests: scan.preservedSources,
      checkpointHeads: scan.preservedCheckpointHeads,
    });
    for (const [, { findings }, review] of [live, replay]) {
      assert.equal(findings.length, 1);
      assert.equal(findings[0].provenance.workerId, "registered");
      assert.ok(!("writeup" in findings[0]));
      assert.equal(
        review.surfaces[0].id,
        state === "complete"
          ? "registered-attempt-1-surface-1"
          : "registered/api",
      );
    }
  });

for (const archived of [false, true]) {
  test(`a frozen reduction retains the latest numbered ${archived ? "archived" : "committed"} iteration`, async (t) => {
    const { recovered } = await recoveryPair(t, "deep");
    const { root, context } = recovered;
    const workers: Record<string, unknown>[] = [];
    const add = async (name: string, title: string, canceled = false) => {
      const dir = join(root, "artifacts/deep_discovery", name);
      const output = canceled ? join(dir, "attempts/attempt-01") : dir;
      workers.push({
        ...savedWorker(dir, name, canceled ? "canceled" : "succeeded"),
        attempt: canceled ? 2 : 1,
        kind: "dedup",
        completed_at: "2026-10-27T00:00:00Z",
      });
      const row = finding(title);
      row.provenance.deepScanRepairGroups = [
        { order: 0, sources: ["worker:1"] },
      ];
      const bytes = JSON.stringify({
        scanId: context.scanId,
        findings: [row],
        threatModel: { summary: title },
      });
      const destination = join(output, "result.json");
      await writePrivateFile(destination, bytes);
      if (canceled) {
        await writePrivateFile(join(dir, "result.json"), "{interrupted");
        await writePrivateFile(
          join(output, "checkpoints", hash("sha256", bytes) + ".json"),
          bytes,
        );
      }
      return destination;
    };
    await add("dedup-10001/dedup-9999", "Obsolete");
    const selected = await add(
      archived ? "dedup-10000" : "dedup-10000/output",
      "Selected",
      archived,
    );
    const merge = mergeFor(root, context.scanId, workers);
    const documents = await merge();
    const { preservedSources, preservedCheckpointHeads, threatModel } =
      documents[0].scan;
    assert.deepEqual(threatModel, { summary: "Selected" });
    assert.deepEqual(
      documents[1].findings.map((row: { title: string }) => row.title),
      ["Selected"],
    );
    assert.ok(
      !Object.hasOwn(
        documents[1].findings[0].provenance,
        "deepScanRepairGroups",
      ),
    );
    assert.match(await readFile(selected, "utf8"), /deepScanRepairGroups/);

    await add("dedup-10002/output", "Late");
    const replay = {
      frozenSourceDigests: preservedSources,
      checkpointHeads: preservedCheckpointHeads,
    };
    assert.deepEqual(await merge(replay), documents);
    assert.equal((await merge())[1].findings[0].title, "Late");
    await writePrivateFile(selected, "{}");
    await assert.rejects(merge(replay), /changed after the scan stopped/);
  });
}

test("a legacy reducer may strengthen an identified report without duplicating it", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const discovery = join(
    recovered.root,
    "artifacts/deep_discovery/workers/discovery-1/output",
  );
  const reduction = join(
    recovered.root,
    "artifacts/deep_discovery/dedup-1/output",
  );
  const row = finding("Legacy report", {
    identity: { anchor: "legacy-report" },
  });
  const revised = {
    ...row,
    summary: "The reduction retained additional evidence.",
  };
  const source = {
    scanId: recovered.context.scanId,
    complete: true,
    reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
  };
  await writePrivateFile(
    join(discovery, "result.json"),
    JSON.stringify({ ...source, findings: [row] }),
  );
  await writePrivateFile(
    join(reduction, "result.json"),
    JSON.stringify({ scanId: source.scanId, findings: [revised] }),
  );
  // Equal clocks must stay equal across live reads and frozen nanosecond
  // observations, even where converting the epoch to Number loses precision.
  const tied = 1700000000.000007;
  for (const dir of [discovery, reduction])
    await utimes(join(dir, "result.json"), tied, tied);
  await normal.writeFindings([revised], { complete: true });
  const result = await recover({
    workers: [
      savedWorker(discovery, "one", "succeeded"),
      { ...savedWorker(reduction, "two", "succeeded"), kind: "dedup" },
    ],
  });
  assert.deepEqual(result.recovered, result.normal);
});
