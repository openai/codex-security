import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import {
  finding,
  recoveryPair,
  savedWorker,
} from "./scan-identity-recovery-fixture.ts";
import { writePrivateFile } from "./workbench-command-fixture.ts";

const { mergeSavedResults } = await importSource(
  "src/workbench/retained-coverage.ts",
);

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
    const merge = (frozen = {}) =>
      mergeSavedResults(
        root,
        context.scanId,
        {
          coverageMode: "deep_repository",
          scope: { includePaths: ["."], excludePaths: [] },
        },
        workers,
        [],
        { reason: "Stopped", stopped: true, scanMode: "deep", ...frozen },
      );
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
  await normal.writeFindings([revised], { complete: true });
  const result = await recover({
    workers: [
      savedWorker(discovery, "one", "succeeded"),
      { ...savedWorker(reduction, "two", "succeeded"), kind: "dedup" },
    ],
  });
  assert.deepEqual(result.recovered, result.normal);
});
