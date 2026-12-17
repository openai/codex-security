import { writeJson } from "./support/json.ts";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFile, mkdir, writeFile, readdir, utimes } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { reviewSurface } from "./scan-draft-fixture.ts";
import {
  draftFixture,
  interruptDraftWrite,
  interruptDraftAfterRaw,
} from "./scan-draft-recovery-fixture.ts";
import {
  type FixtureFinding,
  type RecoveredFinding,
  finding,
  recoveryPair,
  savedWorker,
  dateDraftFiles,
} from "./scan-identity-recovery-fixture.ts";

const replayWithProvenance = {
  provenanceDetails: true,
};

// Publish independently so a location-dependent identity remains observable.
async function publishedPair(
  t: Parameters<typeof recoveryPair>[0],
  layout: "standard" | "deep",
  findings: FixtureFinding[],
  { complete = false, scoped = false, time = 100 } = {},
) {
  const pair = await recoveryPair(t, layout);
  const { normal, recovered } = pair;
  for (const target of [normal, recovered]) {
    if (scoped) {
      target.context.scope = "src";
      (
        target.context.targetContract!.scope as Record<string, unknown>
      ).requiredIncludePaths = ["src"];
    }
    await target.writeFindings(findings, { complete });
    await dateDraftFiles(target.root, time);
  }
  return pair;
}

async function terminalAt(
  { normal, recovered, recover }: Awaited<ReturnType<typeof recoveryPair>>,
  findings: FixtureFinding[],
  time: number,
  cut: "raw input" | "committed head",
) {
  const checkpoints = path.join(recovered.root, "checkpoints");
  const original = new Set(await readdir(checkpoints));
  await normal.writeFindings(findings, { complete: true });
  const input = recovered.findingsDraft(findings, { complete: true });
  if (cut === "raw input") await recovered.checkpoint(input);
  else
    await interruptDraftWrite(recovered.findingsPath, () =>
      recovered.write(input),
    );
  for (const name of await readdir(checkpoints))
    if (!original.has(name))
      await utimes(path.join(checkpoints, name), time, time);
  if (cut === "committed head")
    await utimes(path.join(recovered.root, "checkpoint-head.json"), time, time);
  return recover(replayWithProvenance);
}

for (const authored of [false, true]) {
  test(`a moved worker report preserves both ${authored ? "authored" : "generated"} identities on frozen retry`, async (t) => {
    const first = finding("Review", {
      ...(authored ? { identity: { anchor: "review" } } : {}),
      provenance: {
        source: "local_plugin",
        ...(authored
          ? { workerId: "reviewer", candidateId: "candidate-a" }
          : {}),
      },
    });
    const revised = {
      ...first,
      summary: "Second synthetic location.",
      locations: [{ path: "src/example.py", startLine: 2 }],
      provenance: { source: "local_plugin", candidateId: "candidate-b" },
    };
    const { normal, recovered, recover } = await publishedPair(t, "deep", [
      first,
    ]);
    const workerRoot = path.join(recovered.root, "reviewer");
    await mkdir(workerRoot);
    const worker = draftFixture(workerRoot, "worker");
    await worker.checkpoint(worker.findingsDraft([first]));
    await dateDraftFiles(workerRoot, 50);
    await writeFile(
      path.join(workerRoot, "result.json"),
      JSON.stringify(worker.findingsDraft([revised])),
    );
    await normal.writeFindings(
      [
        first,
        {
          ...revised,
          provenance: { ...revised.provenance, workerId: "reviewer" },
        },
      ],
      { complete: true },
    );
    const result = await recover({
      workers: [savedWorker(workerRoot, "reviewer", "succeeded")],
    });
    const byEvidence = (rows: RecoveredFinding[]) =>
      new Map(rows.map((row) => [row.summary, row]));
    assert.equal(result.normal.length, 2);
    assert.equal(result.recovered.length, 2);
    assert.deepEqual(byEvidence(result.recovered), byEvidence(result.normal));
    assert.deepEqual(result.warnings, []);
  });
}

for (const layout of ["standard", "deep"] as const) {
  test(`${layout} reconciles terminal revisions and distinct candidates consistently through frozen recovery`, async (t) => {
    const identified = (candidateId: string) => ({
      source: "local_plugin",
      candidateId,
      workerId: "reviewer",
    });
    const initial = [
      finding("Title-derived"),
      finding("Authored", {
        ruleId: "authored",
        identity: { anchor: "authored" },
      }),
      finding("Candidate", {
        ruleId: "candidate",
        provenance: identified("old"),
      }),
    ];
    const revised = [
      { ...initial[0], title: "New title" },
      { ...initial[1], title: "New authored title" },
      { ...initial[2], title: "New candidate", provenance: identified("new") },
    ];
    const { normal, recovered, recover } = await publishedPair(
      t,
      layout,
      initial,
      { complete: true, scoped: true },
    );
    await normal.writeFindings(revised, { complete: true });
    await recovered.checkpoint(
      recovered.findingsDraft(revised, { complete: true }),
    );
    const result = await recover(replayWithProvenance);
    const byTitle = (rows: RecoveredFinding[]) =>
      new Map(rows.map(({ evidenceProvenance, ...row }) => [row.title, row]));
    assert.deepEqual(byTitle(result.recovered), byTitle(result.normal));
    const expected = ["New authored title", "New candidate", "New title"];
    if (layout === "standard") expected.unshift("Candidate");
    assert.deepEqual(result.recovered.map((row) => row.title).sort(), expected);
    if (layout === "deep")
      for (const row of result.recovered)
        assert.deepEqual(
          (row.evidenceProvenance as { previousFindings: unknown[] })
            .previousFindings,
          [],
        );
    assert.deepEqual(result.warnings, []);
  });
}

for (const [cut, time] of [
  ["raw input", 99],
  ["raw input", 100],
  ["committed head", 99],
  ["committed head", 100],
] as const) {
  test(`a terminal Deep replacement with ${cut} at ${time} supersedes the earlier cohort at 100`, async (t) => {
    const unchanged = finding("Unchanged");
    const removed = finding("Removed", { identity: { anchor: "removed" } });
    const added = finding("Added", { identity: { anchor: "added" } });
    const initial = finding("Initial", { ruleId: "separate" });
    const pair = await publishedPair(t, "deep", [unchanged, removed, initial], {
      complete: true,
      scoped: true,
    });
    const result = await terminalAt(
      pair,
      [unchanged, added, { ...initial, title: "Revised" }],
      time,
      cut,
    );
    assert.deepEqual(result.recovered.map((row) => row.title).sort(), [
      "Added",
      "Revised",
      "Unchanged",
    ]);
    assert.deepEqual(result.recovered, result.normal);
    for (const row of result.recovered)
      assert.deepEqual(
        (row.evidenceProvenance as { previousFindings: unknown[] })
          .previousFindings,
        [],
      );
    assert.deepEqual(result.warnings, []);
  });
}

for (const cut of ["raw input", "committed head"] as const) {
  test(`later partial Deep evidence survives the terminal clock tie (${cut})`, async (t) => {
    const { normal, recovered, recover } = await recoveryPair(t, "deep");
    const terminal = finding("Terminal review");
    const later = finding("Later independent review", {
      locations: [{ path: "src/later.py", startLine: 2 }],
    });
    for (const f of [normal, recovered])
      await f.writeFindings([terminal], { complete: true });
    const pending = {
      deferred: [{ id: "later-work", reason: "More review remains." }],
    };
    await normal.write({ ...normal.draft(pending), findings: [later] });
    if (cut === "raw input")
      await recovered.checkpoint({
        ...recovered.draft(pending),
        findings: [later],
      });
    else
      await recovered.write({ ...recovered.draft(pending), findings: [later] });
    for (const f of [normal, recovered]) await dateDraftFiles(f.root, 100);
    const result = await recover(replayWithProvenance);
    const byId = (rows: RecoveredFinding[]) =>
      new Map(rows.map((row) => [row.findingId, row]));
    assert.equal(result.normal.length, 2);
    assert.deepEqual(byId(result.recovered), byId(result.normal));
    assert.deepEqual(result.warnings, []);
  });
}

for (const archiveTime of [99, 100])
  test(`a later worker attempt survives the terminal parent's clock tie (archive time ${archiveTime})`, async (t) => {
    const { normal, recovered, recover } = await recoveryPair(t, "deep");
    const workerRoot = path.join(recovered.root, "reviewer");
    const archiveRoot = path.join(workerRoot, "attempts", "attempt-1");
    await mkdir(archiveRoot, { recursive: true });
    const archived = draftFixture(archiveRoot, "worker");
    await archived.writeFindings([finding("Archived worker review")], {
      complete: true,
    });
    const terminal = finding("Terminal review");
    for (const f of [normal, recovered])
      await f.writeFindings([terminal], { complete: true });
    const worker = draftFixture(workerRoot, "worker");
    const later = finding("Later worker review", {
      locations: [{ path: "src/later.py", startLine: 2 }],
    });
    await worker.writeFindings([later]);
    await dateDraftFiles(recovered.root, 100);
    await dateDraftFiles(archiveRoot, archiveTime);
    await normal.writeFindings(
      [
        terminal,
        { ...later, provenance: { ...later.provenance, workerId: "reviewer" } },
      ],
      { complete: true },
    );
    const result = await recover({
      workers: [
        { ...savedWorker(workerRoot, "reviewer", "succeeded"), attempt: 2 },
      ],
    });
    assert.equal(result.normal.length, 2);
    const byId = (rows: RecoveredFinding[]) =>
      new Map(rows.map((row) => [row.findingId, row]));
    assert.deepEqual(byId(result.recovered), byId(result.normal));
    assert.deepEqual(result.warnings, []);
  });

test("tied legacy surface observations retain distinct rows and frozen IDs", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const surfaces = ["First legacy surface", "Second legacy surface"].map(
    (label) => reviewSurface("legacy-shared", label, "needs_follow_up"),
  );

  const deferred = [
    {
      id: "review",
      reason: "Review remains.",
      surfaceIds: ["legacy-shared"],
    },
  ];
  await normal.writeReviewState({
    surfaces: surfaces.map((row, index) => ({
      ...row,
      id: index === 0 ? row.id : "legacy-second",
    })),
    deferred,
  });
  await recovered.writeReviewState();
  await recovered.checkpoint(recovered.draft({ surfaces, deferred }));
  await recovered.checkpoint(recovered.draft({}, true));
  await dateDraftFiles(recovered.root, 100);
  const result = await recover();
  const rows = result.recoveredCoverage.surfaces as Array<{
    id: string;
    label: string;
  }>;
  assert.deepEqual(
    rows.map((row) => row.label).sort(),
    surfaces.map((row) => row.label).sort(),
  );
  assert.equal(new Set(rows.map((row) => row.id)).size, 2);
  assert.deepEqual(result.warnings, []);
  await recovered.checkpoint(recovered.draft());
  await dateDraftFiles(recovered.root, 100);
  const replay = await recover();
  assert.deepEqual(replay.recoveredCoverage.surfaces, rows);
});
test("a reducer and unconsumed worker survive absent and partial parents until a terminal replacement", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const parent = finding("Parent review", {
    locations: [{ path: "src/parent.py", startLine: 1 }],
  });
  const rows = ["Assigned", "Unconsumed"].map((title) =>
    finding(title, {
      locations: [{ path: `src/${title.toLowerCase()}.py`, startLine: 1 }],
    }),
  );
  const workers: Record<string, unknown>[] = [];
  for (const [index, row] of rows.entries()) {
    const id = `worker-${index + 1}`;
    const root = path.join(
      recovered.root,
      "artifacts/deep_discovery/workers",
      id,
      "output",
    );
    await mkdir(root, { recursive: true });
    const worker = draftFixture(root, "worker");
    await worker.writeFindings([row], { complete: true });
    await dateDraftFiles(root, 101 + index);
    workers.push({
      ...savedWorker(root, id, "succeeded"),
      completedAt: `2026-10-11T20:00:0${index}Z`,
    });
  }
  const root = path.join(
    recovered.root,
    "artifacts/deep_discovery/dedup/iteration-1",
  );
  await mkdir(root, { recursive: true });
  const source = rows[0];
  const reduced = {
    ...source,
    provenance: {
      ...source.provenance,
      sourceFindingIds: ["worker-1:0"],
      sourceFindings: [{ id: "worker-1:0", finding: source }],
    },
  };
  await writeJson(path.join(root, "result.json"), {
    scanId: recovered.context.scanId,
    findings: [reduced],
  });
  await dateDraftFiles(root, 103);
  workers.push({
    ...savedWorker(root, "reducer-1", "succeeded"),
    kind: "dedup",
    completedAt: "2026-10-11T20:00:02Z",
  });
  const unconsumed = {
    ...rows[1],
    provenance: { ...rows[1].provenance, workerId: "worker-2" },
  };
  async function assertRetained(findings: FixtureFinding[]) {
    await normal.writeFindings(findings, { complete: true });
    const result = await recover({ workers, ...replayWithProvenance });
    assert.deepEqual(
      result.recovered.map((row) => row.title).sort(),
      findings.map((row) => row.title).sort(),
    );
    assert.deepEqual(new Set(result.recovered), new Set(result.normal));
    assert.deepEqual(result.warnings, []);
  }
  await assertRetained([reduced, unconsumed]);
  await recovered.writeFindings([parent]);
  await assertRetained([parent, reduced, unconsumed]);
  await recovered.writeFindings([parent], { complete: true });
  await assertRetained([parent]);
});

test("an accepted Deep publication supersedes a future-dated abandoned terminal", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  await interruptDraftAfterRaw(() =>
    recovered.writeFindings([finding("Abandoned terminal draft")], {
      complete: true,
    }),
  );
  const abandoned = await readdir(path.join(recovered.root, "checkpoints"));
  for (const f of [normal, recovered])
    await f.writeFindings([finding("Accepted replacement")], {
      complete: true,
    });
  await dateDraftFiles(recovered.root, 200);
  for (const name of abandoned)
    await utimes(path.join(recovered.root, "checkpoints", name), 300, 300);
  const result = await recover(replayWithProvenance);
  assert.deepEqual(result.recovered, result.normal);
  assert.equal(result.recovered[0]!.title, "Accepted replacement");
  assert.deepEqual(result.warnings, []);
});

test("a newer file-authored canonical Deep result supersedes the accepted head", async (t) => {
  const { normal, recovered, recover } = await publishedPair(
    t,
    "deep",
    [finding("Earlier accepted result")],
    { complete: true },
  );
  await normal.writeFindings(
    [
      finding("File authored update", {
        identity: { anchor: "file-authored" },
        locations: [{ path: "src/updated.py", startLine: 8 }],
      }),
    ],
    { complete: true },
  );
  for (const name of ["scan-manifest.json", "findings.json", "coverage.json"]) {
    await copyFile(
      path.join(normal.root, name),
      path.join(recovered.root, name),
    );
    await utimes(path.join(recovered.root, name), 300, 300);
  }
  const result = await recover(replayWithProvenance);
  assert.deepEqual(result.recovered, result.normal);
  assert.equal(result.recovered[0]!.title, "File authored update");
  assert.deepEqual(result.warnings, []);
});

test("a raw terminal rewrite preserves authored identity collisions", async (t) => {
  const findings = [
    "First independent report",
    "Second independent report",
  ].map((title) => finding(title, { identity: { anchor: "same" } }));

  const { normal, recovered, recover } = await publishedPair(
    t,
    "deep",
    findings,
    { complete: true },
  );
  const revised = findings.map((row) => ({
    ...row,
    summary: `Updated ${row.title}`,
  }));
  await normal.writeFindings(revised, { complete: true });
  await interruptDraftAfterRaw(() =>
    recovered.writeFindings(revised, { complete: true }),
  );
  const result = await recover(replayWithProvenance);
  assert.equal(result.recovered.length, 2);
  assert.deepEqual(result.recovered, result.normal);
  assert.deepEqual(result.warnings, []);
});
for (const [preservedIdentity, workerUpdate] of [
  [undefined, "revised"],
  ["Synthetic preserved annotation", "unchanged"],
  [{ anchor: "same", description: "Earlier authored identity" }, "none"],
] as const) {
  test(`interrupted terminal collisions retain authored identity through worker update ${workerUpdate}`, async (t) => {
    const { normal, recovered, recover } = await recoveryPair(t, "deep");
    const identity = { anchor: "same", description: "Authored identity" };
    const findings = ["First report", "Second report"].map((title, index) =>
      finding(title, {
        identity,
        locations: [{ path: "src/example.py", startLine: index + 1 }],
        provenance: {
          source: "local_plugin",
          workerId: "reviewer",
          candidateId: `candidate-${index}`,
          ...(preservedIdentity ? { preservedIdentity } : {}),
        },
      }),
    );
    await normal.writeFindings(findings, { complete: true });
    await interruptDraftAfterRaw(() =>
      recovered.writeFindings(findings, { complete: true }),
    );
    await dateDraftFiles(recovered.root, 100);
    const workers = [];
    if (workerUpdate !== "none") {
      const workerRoot = path.join(recovered.root, "reviewer");
      await mkdir(workerRoot);
      const worker = draftFixture(workerRoot, "worker");
      const revised = {
        ...findings[1]!,
        ...(workerUpdate === "revised"
          ? {
              summary: "Revised synthetic evidence.",
              severity: { level: "high" },
            }
          : {}),
      };
      await worker.writeFindings([revised], { complete: true });
      await dateDraftFiles(workerRoot, 200);
      workers.push(savedWorker(workerRoot, "reviewer", "succeeded"));
      await normal.writeFindings([findings[0]!, revised], { complete: true });
    }
    const result = await recover({ workers });
    assert.equal(result.normal.length, 2);
    assert.equal(result.recovered.length, 2);
    assert.deepEqual(result.recovered, result.normal);
    const expected = [preservedIdentity ?? null, preservedIdentity ?? identity];
    assert.deepEqual(
      result.recovered.map((row) => row.preservedIdentity),
      expected,
    );
    assert.deepEqual(result.warnings, []);
  });
}

test("reselecting an earlier Deep result retains its ancestry through a pending successor", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const first = finding("First publication"),
    second = finding("Second publication");
  for (const row of [first, second, first])
    for (const f of [normal, recovered])
      await f.writeFindings([row], { complete: true });
  await dateDraftFiles(recovered.root, 100);
  const selected = await recover(replayWithProvenance);
  assert.deepEqual(selected.recovered, selected.normal);
  assert.deepEqual(
    selected.recovered.map((row) => row.title),
    ["First publication"],
  );
  assert.deepEqual(selected.warnings, []);
  const revised = { ...second, summary: "Revised second publication" };
  await normal.writeFindings([revised], { complete: true });
  await interruptDraftAfterRaw(() =>
    recovered.writeFindings([revised], { complete: true }),
  );
  const result = await recover(replayWithProvenance);
  assert.deepEqual(result.recovered, result.normal);
  assert.equal(result.recovered.length, 1);
  assert.deepEqual(result.warnings, []);
});

test("a backdated legacy terminal retains both possible publication histories", async (t) => {
  const accepted = finding("Accepted review"),
    unordered = finding("Unordered legacy review");
  const { normal, recovered, recover } = await publishedPair(
    t,
    "deep",
    [accepted],
    { complete: true, time: 200 },
  );
  await normal.writeFindings([accepted, unordered], { complete: true });
  // Older writers did not record whether this input preceded or followed the head.
  const contents = JSON.stringify(
    recovered.findingsDraft([unordered], { complete: true }),
  );
  const raw = path.join(
    recovered.root,
    "checkpoints",
    createHash("sha256").update(contents).digest("hex") + ".json",
  );
  await writeFile(raw, contents);
  await utimes(raw, 100, 100);
  const result = await recover(replayWithProvenance);
  const byTitle = (rows: RecoveredFinding[]) =>
    new Map(rows.map((row) => [row.title, row]));
  assert.equal(result.recovered.length, 2);
  assert.deepEqual(byTitle(result.recovered), byTitle(result.normal));
  assert.deepEqual(result.warnings, []);
});

for (const cut of ["input", "head", "findings", "published"] as const) {
  test(`stopped Standard recovery respects scope after writing the ${cut} draft`, async (t) => {
    const first = finding("Original", {
      identity: { anchor: "first" },
      provenance: { source: "local_plugin", candidateId: "first" },
    });
    const { recovered, recover } = await publishedPair(t, "standard", [first], {
      scoped: true,
    });
    const later = [
      { ...first, locations: [{ path: "outside.py", startLine: 2 }] },
      finding("Independent", { identity: { anchor: "late" } }),
    ];
    const write = () => recovered.writeFindings(later);
    if (cut === "input") await interruptDraftAfterRaw(write);
    else if (cut === "head")
      await interruptDraftWrite(recovered.findingsPath, write);
    else if (cut === "findings")
      await interruptDraftWrite(
        path.join(recovered.root, "coverage.json"),
        write,
      );
    else await write();
    // A tied timestamp alone cannot distinguish a published head from a
    // checkpoint whose write stopped before replacing the findings.
    if (cut === "head" || cut === "published")
      await dateDraftFiles(recovered.root, 100);
    const result = await recover();
    assert.deepEqual(
      result.recovered.map((row) => row.identity.anchor).sort(),
      cut === "published" ? ["late"] : ["first", "late"],
    );
    if (cut !== "published") {
      assert.deepEqual(
        result.recovered.find((row) => row.identity.anchor === "first")
          ?.locations,
        first.locations,
      );
      assert.match(result.warnings.join("\n"), /out-of-scope/);
    }
  });
}
