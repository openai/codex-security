import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { readFile, unlink, utimes, writeFile } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { test } from "node:test";
import { mergeSavedResults } from "./support/saved-results.ts";
import { fixture } from "./scan-draft-recovery-fixture.ts";
import { apiSurface } from "./scan-draft-fixture.ts";
import {
  finding,
  recoveryPair,
  savedWorker,
} from "./scan-identity-recovery-fixture.ts";
import {
  writePrivateFile,
  writeWorkerCheckpoint,
} from "./workbench-command-fixture.ts";

function mergeFor(
  root: string,
  scanId: string | undefined,
  workers: Record<string, unknown>[],
) {
  assert.ok(scanId);
  const binding = {
    coverageMode: "deep_repository",
    scope: { includePaths: ["."], excludePaths: [] },
  };
  return (selection = {}) =>
    mergeSavedResults(root, scanId, binding, workers, [], {
      scanMode: "deep",
      ...selection,
    });
}

for (const state of ["canceled", "checkpoint only", "incomplete", "complete"])
  test(`projected findings keep their registered worker and review authority (${state})`, async (t) => {
    const { root, context } = await fixture(t, "deep");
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
    if (state === "checkpoint only") await writeWorkerCheckpoint(dir, payload);
    else await writePrivateFile(join(dir, "result.json"), payload);
    const status = state === "canceled" ? "canceled" : "succeeded";
    const worker = savedWorker(dir, "registered", status);
    const merge = mergeFor(root, context.scanId, [worker]);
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

test("registered files exclude descendant reports before merging reductions and assigning review dispositions", async (t) => {
  const { root, context } = await fixture(t, "deep");
  const dir = join(root, "artifacts/deep_discovery/workers/discovery-1/output");
  const retained = finding("Registered file", {
    locations: [{ path: "src", startLine: 1 }],
  });
  const row = finding("Outside registered file");
  row.provenance.candidateId = "outside";
  await writePrivateFile(
    join(dir, "result.json"),
    JSON.stringify({
      scanId: context.scanId,
      findings: [row, retained],
      reviewState: {
        surfaces: [{ ...apiSurface("reported", []), candidateId: "outside" }],
        deferred: [],
        explicitExclusions: [],
      },
    }),
  );
  // An excluded reducer must not absorb an in-scope discovery via sourceFindings.
  const reduction = join(root, "artifacts/deep_discovery/dedup-1/output");
  const aggregate = finding("Outside aggregate");
  aggregate.provenance.sourceFindings = [
    { id: "registered:1", finding: retained },
  ];
  await writePrivateFile(
    join(reduction, "result.json"),
    JSON.stringify({
      scanId: context.scanId,
      findings: [aggregate],
    }),
  );
  const workers = [
    savedWorker(dir, "registered", "succeeded"),
    { ...savedWorker(reduction, "reducer", "succeeded"), kind: "dedup" },
  ];
  const merge = (selection = {}) =>
    mergeSavedResults(
      root,
      context.scanId,
      {
        coverageMode: "deep_repository",
        scope: { includePaths: ["src"], excludePaths: [] },
      },
      workers,
      [],
      {
        scanMode: "deep",
        findingScope: { includePaths: ["src"], filePaths: ["src"] },
        ...selection,
      },
    );
  const live = await merge();
  const [{ scan }, { findings }, review] = live;
  assert.deepEqual(
    findings.map((row: { title: string }) => row.title),
    [retained.title],
  );
  assert.equal(findings[0].provenance.workerId, "registered");
  assert.equal(review.surfaces[0].disposition, "needs_follow_up");
  assert.deepEqual(
    await merge({
      frozenSourceDigests: scan.preservedSources,
      checkpointHeads: scan.preservedCheckpointHeads,
    }),
    live,
  );
});

for (const archived of [false, true]) {
  test(`a frozen reduction retains the latest numbered ${archived ? "archived" : "committed"} iteration`, async (t) => {
    const { root, context } = await fixture(t, "deep");
    const workers: Record<string, unknown>[] = [];
    const checkpoint = (dir: string, data: string | Buffer) =>
      join(dir, "checkpoints", hash("sha256", data) + ".json");
    const broken = "{interrupted";
    const add = async (name: string, title: string, canceled = false) => {
      const dir = join(root, "artifacts/deep_discovery", name);
      const output = canceled ? join(dir, "attempts/attempt-01") : dir;
      workers.push({
        ...savedWorker(dir, name, canceled ? "canceled" : "succeeded"),
        attempt: canceled ? 2 : 1,
        kind: "dedup",
        completedAt: "2026-10-27T00:00:00Z",
      });
      const row = finding(title);
      row.provenance.deepScanRepairGroups = [
        { order: 0, sources: ["worker:1"] },
      ];
      // Live and frozen inputs must decode UTF-8 the same way.
      const bytes =
        (canceled ? "" : "\uFEFF") +
        JSON.stringify({
          scanId: context.scanId,
          findings: [row],
          threatModel: { summary: title },
        });
      const destination = join(output, "result.json");
      await writePrivateFile(destination, bytes);
      if (canceled) {
        await writePrivateFile(join(dir, "result.json"), broken);
        for (const attempt of [dir, output])
          await writePrivateFile(checkpoint(attempt, broken), broken);
        const bad = Buffer.from([0xff]);
        await writeFile(checkpoint(output, bad), bad, { mode: 0o600 });
        await writePrivateFile(checkpoint(output, bytes), bytes);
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
    if (!archived) {
      const output = dirname(selected);
      const prior = join(dirname(output), "attempts/attempt-01");
      workers.at(-1)!.attempt = 2;
      for (const path of [output, prior])
        await writePrivateFile(checkpoint(path, broken), broken);
      const head = join(prior, "checkpoint-head.json");
      const bad = basename(checkpoint(prior, broken));
      const good = checkpoint(prior, "{}");
      await writePrivateFile(join(prior, "result.json"), broken);
      await writePrivateFile(checkpoint(output, "{}"), broken);
      await writePrivateFile(good, "{}");
      for (const record of [
        { checkpoint: bad },
        { checkpoint: basename(good), inputCheckpoint: bad },
        { checkpoint: basename(good), inputCheckpoint: [basename(good)] },
      ]) {
        await writePrivateFile(head, JSON.stringify(record));
        await assert.rejects(merge(), /checkpoint head is invalid/);
      }
      await unlink(head);
    }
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

test("stopping keeps reports that the reducer separated at one location", async (t) => {
  const { root, context } = await fixture(t, "deep");
  const discovery = join(
    root,
    "artifacts/deep_discovery/workers/discovery-1/output",
  );
  const reduction = join(root, "artifacts/deep_discovery/dedup-1/output");
  const reports = ["name", "sort"].map((parameter) =>
    finding("SQL injection in search handler", {
      identity: { anchor: `search-${parameter}` },
      summary: "User input reaches the query.",
      rootCause: { summary: `The ${parameter} parameter is concatenated.` },
    }),
  );
  await writePrivateFile(
    join(discovery, "result.json"),
    JSON.stringify({
      scanId: context.scanId,
      complete: true,
      findings: reports,
      reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
    }),
  );
  const reduced = reports.map((row, index) => {
    const id = `one:${index}`;
    const sourceFindings = [{ id, finding: row }];
    const provenance = {
      ...row.provenance,
      sourceFindingIds: [id],
      sourceFindings,
    };
    return { ...row, provenance };
  });
  await writePrivateFile(
    join(reduction, "result.json"),
    JSON.stringify({ scanId: context.scanId, findings: reduced }),
  );
  const merge = mergeFor(root, context.scanId, [
    savedWorker(discovery, "one", "succeeded"),
    { ...savedWorker(reduction, "two", "succeeded"), kind: "dedup" },
  ]);
  const live = await merge();
  const { scan } = live[0];
  const replay = await merge({
    frozenSourceDigests: scan.preservedSources,
    checkpointHeads: scan.preservedCheckpointHeads,
  });
  for (const [, { findings }] of [live, replay])
    assert.deepEqual(
      findings.map((row: { identity: unknown }) => row.identity),
      reports.map((row) => row.identity),
    );
});

test("stopping keeps a similar report from a worker that was never reduced", async (t) => {
  const { root, context } = await fixture(t, "deep");
  const [first, second, reduction] = [
    "workers/discovery-1",
    "workers/discovery-2",
    "dedup-1",
  ].map((label) => join(root, "artifacts/deep_discovery", label, "output"));
  const [reduced, pending] = ["name", "sort"].map((parameter) =>
    finding("SQL injection in search handler", {
      identity: { anchor: `search-${parameter}` },
      summary: "User input reaches the query.",
      severity: { level: "critical" },
      rootCause: { summary: `The ${parameter} parameter is concatenated.` },
    }),
  );
  const reviewState = { surfaces: [], explicitExclusions: [], deferred: [] };
  for (const [dir, row] of [
    [first, reduced],
    [second, pending],
  ] as const)
    await writePrivateFile(
      join(dir, "result.json"),
      JSON.stringify({
        scanId: context.scanId,
        complete: true,
        findings: [row],
        reviewState,
      }),
    );
  const provenance = {
    ...reduced.provenance,
    sourceFindingIds: ["one:0"],
    sourceFindings: [{ id: "one:0", finding: reduced }],
  };
  await writePrivateFile(
    join(reduction, "result.json"),
    JSON.stringify({
      scanId: context.scanId,
      findings: [{ ...reduced, provenance }],
    }),
  );
  const merge = mergeFor(root, context.scanId, [
    savedWorker(first, "one", "succeeded"),
    savedWorker(second, "two", "succeeded"),
    { ...savedWorker(reduction, "three", "succeeded"), kind: "dedup" },
  ]);
  const [, { findings }] = await merge();
  assert.deepEqual(
    findings.map((row: { identity: unknown }) => row.identity),
    [reduced.identity, pending.identity],
  );
});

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

test("only newer parent rejections for the same worker attempt close pending work", async (t) => {
  for (const head of [false, true]) {
    for (const [time, attempt] of [
      [200, 1],
      [300, 1],
      [400, 1],
      [400, true],
    ] as const) {
      const { root, context } = await fixture(t, "deep");
      const scanId = context.scanId;
      const dir = join(root, "workers/one");
      const worker = savedWorker(dir, "one", "succeeded");
      const candidateId = "candidate";
      const surface = { ...apiSurface("needs_follow_up", []), candidateId };
      const task = {
        id: "todo",
        reason: "Review",
        candidateId,
        surfaceIds: ["api"],
      };
      const coverage = {
        mode: "deep_repository",
        includePaths: ["."],
        explicitExclusions: [],
        surfaces: [surface],
        deferred: [task],
      };
      const findings: unknown[] = [];
      const draft = { scanId, complete: true, findings, coverage };
      const bytes = JSON.stringify(draft);
      const write = async (path: string, text: string, time = 300) => {
        await writePrivateFile(path, text);
        await utimes(path, time, time);
      };
      await write(join(dir, "result.json"), bytes);
      await write(
        join(root, "scan-manifest.json"),
        JSON.stringify({ scan: { id: scanId } }),
      );
      await write(join(root, "findings.json"), '{"findings":[]}');
      const merge = mergeFor(root, scanId, [worker]);
      if (head) {
        const checkpoint = hash("sha256", bytes) + ".json";
        await write(join(dir, "checkpoints", checkpoint), bytes);
        await write(
          join(dir, "checkpoint-head.json"),
          JSON.stringify({ checkpoint }),
        );
      }
      const rejection = {
        ...surface,
        id: "one-attempt-1-surface-1",
        candidateId: "one-attempt-1-candidate-" + hash("sha256", candidateId),
        provenance: { workerId: "one", attempt, sourceId: "api", candidateId },
        disposition: "rejected",
      };
      await write(
        join(root, "coverage.json"),
        JSON.stringify({
          ...coverage,
          surfaces: [rejection],
          deferred: [],
          reviews: [{ workerId: "one", attempt: 1, completeness: "partial" }],
        }),
        time,
      );
      const [{ scan }, , live] = await merge();
      const [, , replay] = await merge({
        frozenSourceDigests: scan.preservedSources,
        checkpointHeads: scan.preservedCheckpointHeads,
      });
      assert.deepEqual(replay, live);
      assert.equal(live.reviews.length, 1);
      const pending = time <= 300 || attempt !== 1;
      assert.equal(live.deferred.length, Number(pending));
      if (pending) {
        const linked = live.surfaces.filter((row: { id: string }) =>
          live.deferred[0].surfaceIds.includes(row.id),
        );
        assert.equal(linked.length, 1);
        assert.equal(linked[0].disposition, "needs_follow_up");
      }
    }
  }
});
