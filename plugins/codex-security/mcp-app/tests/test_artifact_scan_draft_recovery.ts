import { mergeSavedResults } from "./support/saved-results.ts";
import { importSource, syncBuiltinMocks } from "./import-module.ts";
import {
  finding,
  type FixtureFinding,
  recoverAndFinalize,
  savedWorker,
  dateDraftFiles,
} from "./scan-identity-recovery-fixture.ts";
import { apiSurface, reviewSurface } from "./scan-draft-fixture.ts";
import { runHelper } from "./support/commands.ts";
import { readJson, writeJson } from "./support/json.ts";
import assert from "node:assert/strict";
import { hash } from "node:crypto";
import nativeFs, { promises as fsPromises } from "node:fs";
import {
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  utimes,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { isDeepStrictEqual } from "node:util";
import {
  draftApi,
  scanId,
  fixture,
  interruptDraftWrite,
  snapshotFiles,
  surfaceDisposition,
} from "./scan-draft-recovery-fixture.ts";

const { recordCodexSecurityScanDraftViaWorkbench, saveScanDraftCheckpoint } =
  draftApi;
const generic = { reason: "Review remains.", paths: ["src/example.py"] };
const hasId = (id: unknown) => (row: Record<string, unknown>) => row.id === id;
const close = (id: string, reason = "Review completed.") => ({ id, reason });

const findingFor = (candidateId: string) =>
  finding("Synthetic review finding", {
    provenance: { source: "local_plugin", candidateId },
  });

test("recover severity change conditions from a frozen legacy worker checkpoint", async (t) => {
  const f = await fixture(t, "worker");
  const row = findingFor("legacy");
  const replay = async (changeConditions: unknown, legacy = true) => {
    const value = {
      scanId,
      complete: false,
      findings: [{ ...row, severity: { ...row.severity, changeConditions } }],
      [legacy ? "coverage" : "reviewState"]: {
        surfaces: [],
        deferred: [],
        explicitExclusions: [],
      },
    };
    const contents = JSON.stringify(value);
    const name = hash("sha256", contents) + ".json";
    const warnings: string[] = [];
    const { input } = await draftApi.recoverSavedDraft(f.context, warnings, {
      checkpoints: [{ modifiedMs: 100, name, contents, value }],
    });
    assert.ok(
      warnings.includes(
        "Recovered finding 1: normalized severity change conditions.",
      ),
    );
    assert.equal(JSON.stringify(value), contents);
    return input.findings[0].severity.changeConditions;
  };
  const conditions = ["  Raise if exposed.", "Lower if isolated. "];
  assert.equal(
    await replay(conditions),
    "Raise if exposed. Lower if isolated.",
  );
  await assert.rejects(replay(["Raise if exposed.", null]), /changeConditions/);
  await assert.rejects(replay(conditions, false), /changeConditions/);
});

test("standard rejects candidate substitutions before saving and replays old task IDs once", async (t) => {
  const f = await fixture(t, "standard");
  const old = await fixture(t, "standard");
  const rows = Array.from({ length: 12 }, (_, index) => ({
    ...findingFor("c" + index),
    locations: [{ path: "src/example.py", startLine: index + 1 }],
  }));
  const pending = {
    ...f.draft({
      deferred: rows.map((row, index) => ({
        id: "task-" + index,
        ...generic,
        candidate: {
          candidateId: "c" + index,
          locations: row.locations,
          title: row.title,
        },
      })),
    }),
    findings: rows,
  };
  await f.write(pending);
  await old.write(pending);
  await dateDraftFiles(old.root, 100);
  const aliases = rows.map((row, index) => ({
    ...row,
    provenance: { ...row.provenance, candidateId: "task-" + index },
  }));
  const before = await snapshotFiles(f.root);
  for (const invalid of [
    aliases,
    rows.map((row, index) => ({
      ...row,
      extensions: { candidateId: "task-" + index },
    })),
    rows.map((row, index) => ({
      ...row,
      extensions: { candidateId: "task-" + index, reportId: "report-" + index },
    })),
    rows.map((row, index) => ({
      ...row,
      provenance: rows[(index + 1) % rows.length]!.provenance,
    })),
  ])
    await assert.rejects(
      f.writeFindings(invalid, { complete: true }),
      /deferral\.candidate\.candidateId \(c0\)/,
    );
  assert.deepEqual(await snapshotFiles(f.root), before);
  await old.checkpoint(old.findingsDraft(aliases, { complete: true }));
  await f.writeFindings(rows, { complete: true });
  const result = await recoverAndFinalize(f, old);
  const bySite = (items: typeof result.normal) =>
    items
      .map((row) => [
        row.locations[0]!.startLine,
        row.candidateId,
        row.findingId,
      ])
      .sort();
  assert.deepEqual(bySite(result.recovered), bySite(result.normal));
  for (let retry = 0; retry < 2; retry++) {
    const saved = await old.writeFindings(rows, { complete: true });
    assert.equal(saved.findingCount, rows.length);
    assert.equal((await old.read()).deferred.length, 0);
  }
});

test("standard preserves independent report IDs through draft recovery", async (t) => {
  const f = await fixture(t, "standard");
  const rows = [{ reportId: "first" }, { ledgerRowId: "second" }].map(
    (ids) => ({
      ...findingFor("discovery"),
      extensions: { candidateId: "shared", ...ids },
    }),
  );
  await f.writeFindings(rows, { complete: true });
  const { normal, recovered, warnings } = await recoverAndFinalize(f, f);
  assert.deepEqual(warnings, []);
  assert.equal(recovered.length, 2);
  assert.deepEqual(
    recovered.map((row) => [row.candidateId, row.identity]),
    [
      ["discovery", { anchor: "shared", instance: "first" }],
      ["discovery", { anchor: "shared", instance: "second" }],
    ],
  );
  assert.deepEqual(
    recovered.map((row) => row.findingId),
    normal.map((row) => row.findingId),
  );
});

test("opaque nested candidate IDs round-trip through Standard drafts", async (t) => {
  const f = await fixture(t, "standard");
  const deferred = ["api/file.py:42", ".", "x".repeat(513)].map(
    (candidateId, i) => ({
      ...generic,
      id: "task-" + i,
      candidate: { candidateId },
    }),
  );
  await f.writeReviewState({ deferred });
  const saved = (await f.read()).deferred;
  assert.deepEqual(saved, deferred);
  await f.writeReviewState({ deferred: saved });
});

test("a later checkpoint cannot exchange two anchored pending candidates", async (t) => {
  const f = await fixture(t, "standard");
  const rows = ["read", "write"].map((id) => ({
    ...findingFor(id),
    identity: { anchor: "access", instance: id },
  }));
  await f.write({
    ...f.draft({
      deferred: rows.map(({ provenance: { candidateId } }) => ({
        ...generic,
        id: "task-" + candidateId,
        candidate: { candidateId },
      })),
    }),
    findings: rows,
  });
  await dateDraftFiles(f.root, 100);
  const swapped = rows.map((row, i) => ({
    ...row,
    provenance: rows[1 - i]!.provenance,
  }));
  await assert.rejects(
    f.writeFindings(swapped),
    /deferral\.candidate\.candidateId/,
  );
  const annotated = swapped.map((row) => ({
    ...row,
    identity: { ...row.identity, description: "Updated description" },
  }));
  await assert.rejects(
    f.writeFindings(annotated),
    /deferral\.candidate\.candidateId/,
  );
  await f.checkpoint(f.findingsDraft(annotated, { complete: true }));
  await assert.rejects(
    draftApi.recoverSavedDraft(f.context, []),
    /Ambiguous saved candidate identity/,
  );
  const result = await recoverAndFinalize(f, f);
  assert.deepEqual(
    result.recovered
      .map((row) => [row.candidateId, row.identity.instance])
      .sort(),
    [
      ["read", "read"],
      ["write", "write"],
    ],
  );
  assert.match(
    JSON.stringify(result.warnings),
    /Withheld conflicting evidence/,
  );
});

for (const interrupted of [false, true])
  for (const anchored of [false, true])
    test(`Standard candidates at one site retain separate instances, interrupted=${interrupted}, anchored=${anchored}`, async (t) => {
      const normal = await fixture(t, "standard");
      const f = await fixture(t, "standard");
      const rows = ["read", "write"].map((id) => ({
        ...findingFor(id),
        summary: "Check the " + id + " parameter.",
        ...(anchored && { identity: { anchor: "access", instance: id } }),
      }));
      await normal.writeFindings(rows, { complete: true });
      if (interrupted) rows.reverse();
      await f.write({
        ...f.draft({
          deferred: rows.map((row) => ({
            ...generic,
            id: "task-" + row.provenance.candidateId,
            candidate: {
              candidateId: row.provenance.candidateId,
              locations: row.locations,
              title: row.title,
            },
          })),
        }),
        findings: [rows[0]],
      });
      await dateDraftFiles(f.root, 100);
      if (interrupted) {
        await f.checkpoint(f.findingsDraft(rows, { complete: true }));
      } else {
        await f.writeFindings(rows, { complete: true });
        await dateDraftFiles(f.root, 200, true);
        await f.writeFindings(
          rows.map(({ identity, ...row }) => ({
            ...row,
            summary: row.summary + " Updated.",
          })),
          { complete: true },
        );
      }
      const result = await recoverAndFinalize(normal, f);
      const ids = (items: typeof result.normal) =>
        items.map((row) => [row.candidateId, row.findingId]).sort();
      assert.deepEqual(ids(result.recovered), ids(result.normal));
      assert.deepEqual(result.warnings, []);
    });

test("standard task names do not capture independent anchored findings", async (t) => {
  const f = await fixture(t, "standard");
  const first = { ...findingFor("first"), identity: { anchor: "one" } };
  const second = {
    ...findingFor("second"),
    identity: { anchor: "two" },
    summary: "Independent evidence for another finding.",
  };
  const pending = {
    ...f.draft({
      deferred: [
        { id: "second", ...generic, candidate: { candidateId: "first" } },
      ],
    }),
    findings: [first, second],
  };
  const prior = await fixture(t, "standard");
  await prior.writeFindings([second]);
  await dateDraftFiles(prior.root, 100);
  assert.equal(
    (await prior.write({ ...pending, findings: [first] })).findingCount,
    2,
  );
  await dateDraftFiles(prior.root, 200, true);
  const moved = {
    ...second,
    locations: [{ path: "src/example.py", startLine: 23 }],
  };
  assert.equal(
    (await prior.writeFindings([moved], { complete: true })).findingCount,
    2,
  );
  await f.write({ ...pending, findings: [] });
  await assert.rejects(
    f.writeFindings([{ ...first, provenance: second.provenance }]),
    /deferral\.candidate\.candidateId/,
  );
  await f.write(pending);
  await assert.rejects(
    f.writeFindings([{ ...first, provenance: second.provenance }, second]),
    /deferral\.candidate\.candidateId/,
  );
  await f.writeFindings([first, second], { complete: true });
  assert.deepEqual(
    (await readJson(f.findingsPath)).findings.map(
      (row: FixtureFinding) => row.identity?.anchor,
    ),
    ["one", "two"],
  );
});

async function swappedCandidates(t: TestContext) {
  const old = await fixture(t, "standard");
  const anchored = [0, 1].map((i) => ({
    ...findingFor("c" + i),
    locations: [{ path: "src/example.py", startLine: i + 1 }],
    identity: { anchor: "site-" + i },
  }));
  await old.writeFindings(
    anchored.map((row, i) => ({
      ...row,
      provenance: anchored[1 - i]!.provenance,
    })),
  );
  await dateDraftFiles(old.root, 100);
  return { old, anchored };
}

for (const stage of ["raw", "projected", "reanchored"] as const)
  test(`an interrupted Standard correction restores each site's original anchor (${stage})`, async (t) => {
    const normal = await fixture(t, "standard");
    const { old, anchored } = await swappedCandidates(t);
    await normal.writeFindings(anchored, { complete: true });
    const corrected = anchored.map(({ identity, ...row }, i) =>
      stage === "projected" && i === 1
        ? { ...row, identity }
        : stage === "raw"
          ? { ...row, title: "Updated assessment" }
          : row,
    );
    await old.checkpoint(old.findingsDraft(corrected, { complete: true }));
    if (stage === "projected") {
      // An older host kept the first site under its old candidate as well
      // as projecting a new anchor for the unanchored correction.
      await dateDraftFiles(old.root, 200, true);
      await old.checkpoint({
        ...old.draft(await old.read(), true),
        findings: [
          { ...corrected[0], identity: { anchor: "c0" } },
          corrected[1],
          { ...anchored[0], provenance: anchored[1]!.provenance },
        ],
      });
    }
    if (stage === "reanchored") {
      await dateDraftFiles(old.root, 200, true);
      const update = [
        { ...anchored[0], identity: { anchor: "later" } },
        anchored[1]!,
      ];
      await old.writeFindings(update, { complete: true });
      const result = await recoverAndFinalize(old, old);
      assert.deepEqual(
        result.recovered.map((row) => row.identity.anchor),
        result.normal.map((row) => row.identity.anchor),
      );
      assert.ok(
        result.recovered.some((row) => row.identity.anchor === "later"),
      );
      return;
    }
    const result = await recoverAndFinalize(normal, old);
    const byLine = (rows: typeof result.normal) =>
      rows
        .map((row) => [
          row.locations[0]!.startLine,
          row.candidateId,
          row.identity.anchor,
          row.findingId,
        ])
        .sort();
    assert.deepEqual(byLine(result.recovered), byLine(result.normal));
  });

test("Standard accepts a partial retry after an unanchored correction", async (t) => {
  const { old, anchored } = await swappedCandidates(t);
  const corrected = anchored.map(({ identity, ...row }) => row);
  await old.writeFindings(corrected);
  await dateDraftFiles(old.root, 200, true);
  await old.writeFindings(
    [{ ...corrected[0]!, summary: "Updated assessment." }],
    {
      complete: true,
    },
  );
  const { normal, recovered } = await recoverAndFinalize(old, old);
  for (const results of [normal, recovered]) {
    assert.deepEqual(
      results.map((row) => [row.candidateId, row.identity.anchor]).sort(),
      anchored.map((row) => [row.provenance.candidateId, row.identity.anchor]),
    );
    assert.equal(
      results.find((row) => row.identity.anchor === "site-0")?.summary,
      "Updated assessment.",
    );
  }
});

test("a conflicting checkpoint cannot vouch for its own revised evidence", async (t) => {
  const f = await fixture(t, "standard");
  const original = findingFor("first");
  await f.write({
    ...f.draft({
      deferred: [
        { id: "review", ...generic, candidate: { candidateId: "first" } },
      ],
    }),
    findings: [original],
  });
  await dateDraftFiles(f.root, 100);
  await f.checkpoint(
    f.findingsDraft(
      [
        {
          ...findingFor("review"),
          extensions: { candidateId: "first" },
          summary: "Different evidence without an original checkpoint.",
        },
      ],
      { complete: true },
    ),
  );
  await assert.rejects(
    draftApi.recoverSavedDraft(f.context, []),
    /Ambiguous saved candidate identity/,
  );
  const result = await recoverAndFinalize(f, f);
  assert.deepEqual(
    result.recovered.map((row) => row.summary),
    [original.summary],
  );
  assert.match(
    JSON.stringify(result.warnings),
    /Withheld conflicting evidence/,
  );
});

test("an authored task-like anchor is ambiguous, even if it looks generated", async (t) => {
  const f = await fixture(t, "standard");
  const old = await fixture(t, "standard");
  const first = findingFor("first");
  const pending = {
    ...f.draft({
      deferred: [
        { id: "review", ...generic, candidate: { candidateId: "first" } },
      ],
    }),
    findings: [first],
  };
  await f.write(pending);
  await old.write(pending);
  await dateDraftFiles(old.root, 100);
  await old.checkpoint(
    old.findingsDraft(
      [{ ...findingFor("review"), identity: { anchor: "review" } }],
      { complete: true },
    ),
  );
  await assert.rejects(
    old.writeFindings([first], { complete: true }),
    /ambiguous saved candidate identity/,
  );
  const before = await snapshotFiles(old.root);
  await assert.rejects(
    draftApi.recoverSavedDraft({ ...old.context, status: "completed" }, []),
    /Ambiguous saved candidate identity/,
  );
  assert.deepEqual(await snapshotFiles(old.root), before);
  const result = await recoverAndFinalize(f, old);
  assert.deepEqual(
    result.recovered.map((row) => row.candidateId),
    ["first"],
  );
  assert.match(
    JSON.stringify(result.warnings),
    /Ambiguous saved candidate identity/,
  );
});

async function finalizeParentFindings({
  root,
  context,
}: Awaited<ReturnType<typeof fixture>>) {
  const manifestPath = path.join(root, "scan-manifest.json");
  const manifest = await readJson(manifestPath);
  Object.assign(manifest.scan, {
    id: context.scanId,
    producer: { name: "codex-security-plugin", version: "0.1.0" },
    status: "completed",
    startedAt: "2026-05-31T18:00:00Z",
    completedAt: "2026-05-31T18:09:00Z",
  });
  await writeJson(manifestPath, manifest);
  for (const file of ["findings.json", "coverage.json"]) {
    const filePath = path.join(root, file);
    const document = await readJson(filePath);
    document.scanId = context.scanId;
    await writeJson(filePath, document);
  }
  await runHelper("finalize-scan-contract", "--scan-dir", root);
  return (await readJson(root, "findings.json")).findings;
}

test("stopped recovery retains independent reports and the latest assessment of a missing worker sibling", async (t) => {
  const f = await fixture(t, "standard");
  const report = (candidate: string, extensions: Record<string, string>) => ({
    ...findingFor(candidate),
    extensions,
  });
  const first = report("reports", { reportId: "r1" });
  const second = report("reports", { reportId: "r2" });
  const ledger = report("reports", { ledgerRowId: "l1" });
  const nextLedger = report("reports", { ledgerRowId: "l2" });
  const sibling = (title: string) =>
    finding(title, {
      provenance: {
        source: "local_plugin",
        workerId: "worker-1",
        candidateId: "worker-candidate",
      },
    });
  const removed = sibling("Missing sibling");
  const revised = findingFor("revised");
  await f.writeFindings([first, sibling("Present sibling"), removed, revised]);
  const canonical = await readJson(f.findingsPath);
  canonical.findings = canonical.findings.filter(
    (row: FixtureFinding) => row.title !== removed.title,
  );
  await writeJson(f.findingsPath, canonical);
  await dateDraftFiles(f.root, 100);
  await f.checkpoint(
    f.findingsDraft([
      second,
      ledger,
      nextLedger,
      { ...removed, severity: { level: "high" } },
      {
        ...revised,
        title: "New title",
        locations: [{ path: "src/example.py", startLine: 1, endLine: 1 }],
        extensions: { reportId: "added" },
      },
    ]),
  );
  const { recovered, warnings } = await recoverAndFinalize(f, f);
  assert.deepEqual(warnings, []);
  assert.equal(recovered.length, 7);
  assert.equal(new Set(recovered.map((row) => row.findingId)).size, 7);
  const instances = recovered
    .filter((row) => row.identity.anchor === "reports")
    .map((row) => row.identity.instance);
  assert.deepEqual(instances.sort(), ["l1", "l2", "r1", "r2"]);
  const missing = recovered.find((row) => row.title === "Missing sibling")!;
  assert.equal(missing.workerMetadata, "worker-1");
  assert.equal(missing.severity.level, "high");
  assert.ok(recovered.some((row) => row.title === "Present sibling"));
  const updated = recovered.find((row) => row.title === "New title")!;
  assert.deepEqual(updated.locations, [
    { path: "src/example.py", startLine: 1, endLine: 1 },
  ]);
});

test("deep recovery keeps a preserved identity on a distinct published location", async (t) => {
  const f = await fixture(t, "deep");
  await f.writeFindings([
    findingFor("review-1"),
    {
      ...findingFor("review-2"),
      locations: [{ path: "src/example.py", startLine: 2 }],
    },
  ]);
  const canonical = await readJson(f.findingsPath);
  const row = canonical.findings[1];
  row.provenance.preservedIdentity = structuredClone(row.identity);
  row.identity.instance = "saved-distinct-location";
  await writeJson(f.findingsPath, canonical);
  const result = await recoverAndFinalize(f, f);
  assert.equal(result.recovered.length, 2);
  assert.deepEqual(result.warnings, []);
  assert.deepEqual(result.recovered, result.normal);
});

test("diff: distinct candidates at one location survive merging and sealing", async (t) => {
  const f = await fixture(t, "diff");
  for (const id of ["first", "second", "third"])
    await f.writeFindings([findingFor(id)]);
  await f.finishReview();
  const rows: FixtureFinding[] = await finalizeParentFindings(f);
  assert.deepEqual(rows.map((r) => r.provenance.candidateId).sort(), [
    "first",
    "second",
    "third",
  ]);
  assert.equal(new Set(rows.map((r) => r.findingId)).size, 3);
});

test("standard: malformed deferred identity cannot poison subsequent writes", async (t) => {
  const f = await fixture(t, "standard");
  await f.writeReviewState({
    deferred: [
      {
        id: "review",
        candidateId: "review",
        ...generic,
        finding: {
          ...findingFor("review"),
          identity: { anchor: ".invalid" },
        },
      },
    ],
  });
  const submitted = f.findingsDraft([findingFor("review")], {
    complete: true,
  });
  await f.write(submitted);
  await f.write(submitted);
  const saved = await readJson(f.findingsPath);
  assert.equal(saved.findings.length, 1);
  assert.equal(saved.findings[0].identity.anchor, "review");
});

test("summary-only recovery requires an exclusion list and retains each pattern", async (t) => {
  const f = await fixture(t, "standard");
  await writeJson(f.findingsPath, { scanId, findings: [] });
  const recover = async (excludedPaths: unknown) => {
    await writeJson(path.join(f.root, "scan-manifest.json"), {
      scan: { id: scanId, review: { excludedPaths } },
    });
    return draftApi.recoverSavedDraft(f.context, []);
  };
  for (const paths of [[], ["vendor/", "docs/**"]]) {
    const { canonical } = await recover(paths);
    assert.deepEqual(canonical.reviewState, {
      surfaces: [],
      deferred: [],
      explicitExclusions: paths.map((pattern) => ({
        pattern,
        reason: "Excluded from review",
      })),
    });
  }
  await assert.rejects(recover(undefined), /missing excludedPaths/);
  for (const invalid of [null, "vendor/", [42]])
    await assert.rejects(recover(invalid), /Invalid inline review/);
});

test("standard: parent checkpoint updates retain semantic scope metadata", async (t) => {
  const f = await fixture(t, "standard");
  await f.write({ ...f.draft(), scope: { summary: "Archive handling" } });
  await f.writeReviewState();
  const saved = await readJson(f.root, "scan-manifest.json");
  assert.equal(saved.scan.scope.summary, "Archive handling");
  assert.deepEqual(saved.scan.scope.includePaths, ["."]);
  assert.deepEqual(saved.scan.scope.excludePaths, []);

  await f.write({ ...f.draft(), scope: { summary: "Updated assessment" } });
  const updated = await readJson(f.root, "scan-manifest.json");
  assert.equal(updated.scan.scope.summary, "Updated assessment");
});
test("empty parent retries retain newer file-authored spelling and source evidence", async (t) => {
  const f = await fixture(t, "standard");
  await f.write({
    ...f.draft({
      surfaces: [reviewSurface("http-api", "HTTP API", "no_issue_found")],
    }),
    findings: [findingFor("review")],
  });
  const sourceFindings = [
    { id: "source", finding: findingFor("source"), annotation: "retained" },
  ];
  const saved = await readJson(f.findingsPath);
  saved.findings[0].locations[0].path = "src//example.py";
  saved.findings[0].provenance.sourceFindings = sourceFindings;
  const coverage = await f.read();
  coverage.surfaces[0].id = "HTTP API";
  await writeJson(f.findingsPath, saved);
  await writeJson(path.join(f.root, "coverage.json"), coverage);
  await utimes(f.headPath, 1, 1);
  for (let attempt = 0; attempt < 2; attempt++) {
    await f.writeReviewState();
    const retained = (await readJson(f.findingsPath)).findings[0];
    assert.equal(retained.locations[0].path, "src//example.py");
    assert.deepEqual(retained.provenance.sourceFindings, sourceFindings);
    assert.ok(
      (await f.read()).surfaces.some(
        (surface: { id: string }) => surface.id === "HTTP API",
      ),
    );
  }
});

test("diff: parent writes return receipt repairs and workbench warnings", async (t) => {
  const f = await fixture(t, "diff");
  await mkdir(path.join(f.root, "artifacts"));
  await writeFile(
    path.join(f.root, "artifacts/original.md"),
    "Original review.",
  );
  await writeFile(path.join(f.root, "artifacts/current.md"), "Current review.");
  const surface = reviewSurface("api", "API review", "needs_follow_up", [
    "artifacts/original.md",
  ]);
  await f.writeReviewState({
    surfaces: [surface],
    deferred: [
      { id: "review", reason: "Review remains.", surfaceIds: ["api"] },
    ],
  });
  await rm(path.join(f.root, "artifacts/original.md"));
  const result = await recordCodexSecurityScanDraftViaWorkbench(
    f.context,
    f.draft(
      {
        surfaces: [
          {
            ...surface,
            disposition: "no_issue_found",
            receiptRefs: ["artifacts/current.md"],
          },
        ],
        resolvedDeferred: [close("review")],
      },
      true,
    ),
    async (args: string[]) => {
      const staged = await readJson(args[args.indexOf("--draft-path") + 1]);
      assert.deepEqual(staged.reviewState.surfaces[0].receiptRefs, [
        "artifacts/current.md",
      ]);
      return { warnings: ["Workbench publication warning."] };
    },
  );
  assert.equal(result.warnings?.length, 2);
  assert.match(
    result.warnings[0],
    /Replaced missing saved coverage receipt artifacts\/original.md/,
  );
  assert.equal(result.warnings[1], "Workbench publication warning.");
});

test("title, candidate and sibling metadata generate stable valid semantic identifiers", async (t) => {
  const f = await fixture(t, "standard");
  await assert.rejects(
    f.writeFindings([
      { ...findingFor("first"), extensions: { candidateId: "other" } },
    ]),
    /provenance\.candidateId and extensions\.candidateId/,
  );
  const rows = [
    finding("._/Résumé review-"),
    finding("安全检查"),
    {
      ...findingFor("ignored"),
      extensions: { candidateId: "_Source ID", reportId: "9valid._/instance" },
    },
    { ...findingFor("fallback"), extensions: { ledgerRowId: "./_-" } },
  ];
  for (const input of [rows, rows, []]) {
    await f.writeFindings(input);
    const saved = await readJson(f.findingsPath);
    assert.deepEqual(
      saved.findings.map((row: FixtureFinding) => row.identity),
      [
        { anchor: "resume-review" },
        { anchor: "finding-b16cf917405dd423" },
        { anchor: "source-id", instance: "9valid._/instance" },
        { anchor: "fallback", instance: "finding-4" },
      ],
    );
  }
});

test("worker rejects a malformed surface ID in a selected checkpoint", async (t) => {
  const f = await fixture(t, "worker");
  await f.writeReviewState({
    surfaces: [
      { id: "http-api", label: "HTTP API", disposition: "no_issue_found" },
    ],
  });
  const head = await readJson(f.root, "checkpoint-head.json");
  const checkpointPath = path.join(f.root, "checkpoints", head.checkpoint);
  const checkpoint = await readJson(checkpointPath);
  checkpoint.reviewState.surfaces[0].id = "HTTP API";
  await writeJson(checkpointPath, checkpoint);
  await assert.rejects(
    f.writeReviewState({ deferred: [generic] }),
    /Invalid string/,
  );
});

test("parent: resume provisional deferred paths until the task is closed", async (t) => {
  const f = await fixture(t, "standard");
  const pending = { id: "review", ...generic, paths: ["../outside"] };
  await f.writeReviewState({ deferred: [pending] });
  assert.deepEqual((await f.writeReviewState()).reviewState.deferred, [
    pending,
  ]);
  await f.finishReview({ resolvedDeferred: [close(pending.id)] });
  assert.deepEqual((await f.read()).deferred, []);
});

for (const observation of ["checkpoint head", "worker result"]) {
  test(`worker: reopening survives replacement of the ${observation} during a read`, async (t) => {
    const f = await fixture(t, "worker");
    const task = { id: "review", ...generic };
    const { headPath } = f;
    const resultPath = path.join(f.root, "result.json");
    await f.writeReviewState({ deferred: [task] });
    const reopenedHead = await readJson(headPath);
    await dateDraftFiles(f.checkpoints, 50);
    await f.finishReview({ resolvedDeferred: [close(task.id)] });
    assert.deepEqual((await f.read()).deferred, []);
    await dateDraftFiles(f.checkpoints, 100, true);

    const replacementPath = path.join(f.root, "replacement.json");
    if (observation === "checkpoint head") {
      await utimes(headPath, 100, 100);
      await utimes(resultPath, 200, 200);
      await writeJson(replacementPath, reopenedHead);
    } else {
      await writeJson(headPath, reopenedHead);
      await utimes(headPath, 200, 200);
      await utimes(resultPath, 100, 100);
      await writeJson(replacementPath, f.draft({ deferred: [task] }, true));
    }
    await utimes(replacementPath, 300, 300);

    let replaced = false;
    const replaceOnce = (destination: string) => {
      if (replaced) return;
      // Windows can move the open result aside, but cannot overwrite its name.
      // Keep its original handle open while the pathname acquires the new mtime.
      if (process.platform === "win32" && destination === resultPath) {
        nativeFs.renameSync(
          resultPath,
          path.join(f.root, "previous-result.json"),
        );
      }
      nativeFs.renameSync(replacementPath, destination);
      replaced = true;
    };
    const originalLstat = fsPromises.lstat;
    if (observation === "checkpoint head") {
      t.mock.method(fsPromises, "lstat", (async (
        filename: Parameters<typeof originalLstat>[0],
        ...args: [options?: import("node:fs").StatOptions]
      ) => {
        const metadata = await originalLstat(filename, ...args);
        if (filename === headPath) replaceOnce(headPath);
        return metadata;
      }) as typeof fsPromises.lstat);
    } else {
      // Move the path between reading the contents and sampling the open file's clock.
      const { fstatSync } = nativeFs;
      const original = await stat(resultPath);
      t.mock.method(
        nativeFs,
        "fstatSync",
        (fd: number, options?: import("node:fs").StatOptions) => {
          if (!options?.bigint && fstatSync(fd).ino === original.ino)
            replaceOnce(resultPath);
          return fstatSync(fd, options);
        },
      );
      syncBuiltinMocks(t);
    }
    const result = await f.finishReview();
    assert.equal(replaced, true);
    for (const reviewState of [result.reviewState, await f.read()]) {
      assert.deepEqual(reviewState.deferred, [task]);
      assert.deepEqual(reviewState.resolvedDeferred ?? [], []);
    }
  });
}

test("worker: stopped recovery replays older, tied and newer checkpoint heads", async (t) => {
  const f = await fixture(t, "worker");
  const surface = (id: string) => reviewSurface(id, id, "no_issue_found");
  await f.finishReview({ surfaces: [surface("existing")] });
  const review = {
    surfaces: [surface("existing"), surface("newly-reviewed")],
    explicitExclusions: [
      { pattern: "vendor/**", reason: "External dependency." },
    ],
    openQuestions: [
      { question: "Should a later review include dependencies?" },
    ],
  };
  const { headPath, findingsPath: resultPath } = f;
  await interruptDraftWrite(resultPath, () => f.finishReview(review));
  const { checkpoint } = await readJson(headPath);
  const selectedPath = path.join(f.checkpoints, checkpoint);
  const selected = await readJson(selectedPath);
  assert.deepEqual(selected.reviewState.surfaces, review.surfaces);
  const originals = await snapshotFiles(f.root);
  const worker = { ...savedWorker(f.root, "worker"), status: "failed" };
  const binding = {
    status: "interrupted",
    allowedTargetKinds: ["git_revision"],
    target: {
      kind: "git_revision",
      repository: "synthetic",
      revision: "head",
    },
    scope: { includePaths: ["."], excludePaths: [] },
    coverageMode: "repository",
  };
  const merge = (frozenSourceDigests?: Record<string, string>) =>
    mergeSavedResults(
      path.dirname(f.root),
      f.context.scanId!,
      binding,
      [worker],
      [],
      { frozenSourceDigests },
    );
  for (const headTime of [1, 2, 3]) {
    await utimes(resultPath, 2, 2);
    await utimes(headPath, headTime, headTime);
    await utimes(selectedPath, headTime, headTime);
    const [manifest, , reviewState] = await merge();
    // Make a fresh read choose the opposite observation before frozen replay.
    const changedTime = headTime < 2 ? 1 : 4;
    await utimes(resultPath, changedTime, changedTime);
    const [, , replay] = await merge(manifest.scan.preservedSources);
    assert.deepEqual(replay, reviewState);
    const ids = headTime < 2 ? ["existing"] : ["existing", "newly-reviewed"];
    assert.deepEqual(
      reviewState.surfaces,
      ids.map((id) => ({
        ...surface(id),
        id: "worker/" + id,
        workerId: "worker",
      })),
    );
    for (const field of ["explicitExclusions", "openQuestions"] as const) {
      const expected = headTime < 2 ? [] : review[field];
      assert.equal(reviewState[field].length, expected.length);
      assert.partialDeepStrictEqual(reviewState[field], expected);
    }
    for (const [file, bytes] of originals)
      assert.deepEqual(await readFile(file), bytes);
  }
});

test("worker: progress can reopen one task while another stays closed and new findings survive", async (t) => {
  const f = await fixture(t, "worker");
  const reopened = { id: "reopened", ...generic, surfaceIds: ["api"] };
  const closed = { id: "closed", ...generic };
  const config = {
    ...reviewSurface("config", "Config", "no_issue_found"),
    notes: "Initial",
  };
  await f.writeReviewState({
    deferred: [reopened, closed],
    surfaces: [config],
  });
  await f.finishReview({
    resolvedDeferred: [close(reopened.id), close(closed.id)],
  });
  const independent = { id: "independent", ...generic };
  const updated = {
    ...reopened,
    paths: ["src/example.py", "src/caller.py"],
    reason: "Check caller",
  };
  const surface = (id: string) => ({
    ...reviewSurface(id, id, "reported"),
    candidateId: id,
  });
  const reported = [findingFor("first"), findingFor("second")];
  const first = f.draft({
    surfaces: [
      apiSurface("needs_follow_up", []),
      surface("first"),
      { ...config, notes: "Updated" },
    ],
    deferred: [reopened, independent],
  });
  await f.write({ ...first, findings: [reported[0]] });
  await f.write(f.draft());
  const next = { id: "new", ...generic };
  await f.write({
    ...f.draft({ surfaces: [surface("second")], deferred: [updated, next] }),
    findings: [reported[1]],
  });
  const result = await f.write(f.draft());
  const published = await readJson(f.findingsPath);
  assert.equal(published.complete, false);
  assert.deepEqual(new Set(published.findings), new Set(reported));
  assert.deepEqual(
    new Set(result.reviewState.deferred),
    new Set([updated, independent, next]),
  );
  assert.deepEqual(result.reviewState.resolvedDeferred, [close(closed.id)]);
  assert.deepEqual(
    new Set(result.reviewState.surfaces),
    new Set([...(first.reviewState.surfaces as object[]), surface("second")]),
  );
  const head = await readJson(f.root, "checkpoint-head.json");
  assert.deepEqual(
    await readJson(f.root, "checkpoints", head.checkpoint),
    published,
  );
  assert.deepEqual(published.reviewState, result.reviewState);
});

for (const [outcome, surfaceLink] of [
  ["rejected", "surface"],
  ["reported", "candidate"],
  ["reported", "none"],
]) {
  test(`worker: accepted candidate outcomes survive progress ${outcome}/${surfaceLink}`, async (t) => {
    const f = await fixture(t, "worker");
    const candidateId = "accepted-candidate";
    const surface = {
      id: "accepted-surface",
      candidateId,
      label: "Accepted review",
      disposition: outcome,
    };
    const finding = findingFor(candidateId);
    const genericTask = { id: "generic-review", ...generic };
    await f.write({
      ...f.draft(
        {
          surfaces: surfaceLink === "none" ? [] : [surface],
          deferred: [genericTask],
        },
        true,
      ),
      findings: outcome === "reported" ? [finding] : [],
    });
    const candidate = { title: "Additional candidate evidence" };
    const update = {
      id: surface.id,
      ...(surfaceLink === "surface" ? {} : { candidateId }),
      label: surface.label,
      disposition: outcome === "reported" ? "rejected" : "needs_follow_up",
    };
    const progress = f.draft({
      surfaces: [update],
      deferred: [
        { id: "candidate-review", candidateId, candidate, ...generic },
      ],
    });
    for (const input of [progress, f.draft()]) {
      const result = await f.write(input);
      assert.equal(result.findingCount, outcome === "reported" ? 1 : 0);
      assert.deepEqual(result.reviewState.deferred, [genericTask]);
      assert.deepEqual(
        result.reviewState.surfaces.map(surfaceDisposition),
        surfaceLink === "none"
          ? []
          : [{ id: surface.id, disposition: outcome }],
      );
      if (outcome === "rejected") {
        assert.deepEqual(result.reviewState.surfaces[0].candidate, candidate);
      } else {
        const saved = await readJson(f.root, "result.json");
        assert.deepEqual(saved.findings[0].provenance.originalCandidates, [
          candidate,
        ]);
      }
    }
  });
}

test("moving a task stops blocking its former surface", async (t) => {
  const f = await fixture(t, "worker");
  const first = reviewSurface("first", "First", "needs_follow_up");
  const second = reviewSurface("second", "Second", "needs_follow_up");
  const a = { id: "a", ...generic, surfaceIds: [first.id] };
  const b = { ...a, id: "b" };
  await f.writeReviewState({ surfaces: [first, second], deferred: [a, b] });
  const moved = { ...a, surfaceIds: [second.id] };
  await f.writeReviewState({ deferred: [moved] });
  const done = { ...first, disposition: "no_issue_found" };
  await f.finishReview({ surfaces: [done], resolvedDeferred: [close(b.id)] });
  const { reviewState } = await f.finishReview();
  assert.deepEqual(reviewState.deferred, [moved]);
  assert.deepEqual(new Set(reviewState.surfaces), new Set([done, second]));
});

test("late progress after a terminal draft recovers an unnamed task only once", async (t) => {
  const f = await fixture(t, "standard");
  await f.finishReview();
  await dateDraftFiles(f.root, 100);
  await f.checkpoint(f.draft({ deferred: [generic] }));
  const { input } = await draftApi.recoverSavedDraft(f.context, []);
  assert.deepEqual(input.reviewState.deferred, [
    { ...generic, id: "deferred-e08d2c674d5bfc89" },
  ]);
});

test("recovery assigns the newest candidate task its ID without reopening stale work", async (t) => {
  const f = await fixture(t, "standard");
  const task = { candidateId: "C", reason: "review current change" };
  await f.checkpoint(
    f.draft({ deferred: [{ ...task, id: "C", reason: "previous" }] }),
  );
  await dateDraftFiles(f.root, 100);
  await f.checkpoint(f.draft({ deferred: [task] }));
  const { input } = await draftApi.recoverSavedDraft(f.context, []);
  assert.deepEqual(input.reviewState.deferred, [{ ...task, id: "C" }]);
});

test("standard: a legacy ID-less checkpoint retains one closable task through host snapshots", async (t) => {
  const f = await fixture(t, "standard");
  await f.checkpoint(f.draft({ deferred: [generic] }));
  const initial = (await f.finishReview()).reviewState.deferred;
  const id = initial[0].id;
  assert.match(id, /^deferred-/);
  assert.deepEqual(initial, [{ ...generic, id }]);
  await assert.rejects(
    f.write({ ...f.draft({}, true), canonicalParent: true }),
    /canonicalParent/,
  );
  const head = await readJson(f.headPath);
  const contents = JSON.stringify({
    ...(await readJson(f.checkpoints, head.checkpoint)),
    canonicalParent: true,
    previousParentCheckpoints: [`checkpoints/${head.checkpoint}`],
  });
  const checkpoint = `${hash("sha256", contents)}.json`;
  await writeFile(path.join(f.checkpoints, checkpoint), contents);
  await writeJson(f.headPath, { checkpoint });
  assert.deepEqual((await f.finishReview()).reviewState.deferred, initial);
  await f.finishReview({ resolvedDeferred: [close(id)] });
  const retried = await f.finishReview();
  assert.deepEqual(retried.reviewState.deferred, []);
  assert.deepEqual(retried.reviewState.resolvedDeferred, [close(id)]);
});

for (const hasPublishedId of [false, true]) {
  test(`worker: a legacy ID-less surface stays closed, published ID=${hasPublishedId}`, async (t) => {
    const f = await fixture(t, "worker");
    const surface = { label: "Uploads", disposition: "needs_follow_up" };
    if (hasPublishedId) {
      await f.writeReviewState({
        surfaces: [{ ...surface, id: "surface_uploads" }],
      });
    }
    await f.checkpoint(f.draft({ surfaces: [surface], deferred: [generic] }));
    const restored = await f.finishReview();
    assert.equal(restored.reviewState.surfaces.length, 1);
    const restoredSurface = restored.reviewState.surfaces[0];
    if (hasPublishedId) assert.equal(restoredSurface.id, "surface_uploads");
    const resolved = f.draft(
      {
        surfaces: [{ ...restoredSurface, disposition: "no_issue_found" }],
        resolvedDeferred: [close(restored.reviewState.deferred[0].id)],
      },
      true,
    );
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const result = await f.write(resolved);

      assert.deepEqual(
        result.reviewState.surfaces,
        resolved.reviewState.surfaces,
      );
      assert.deepEqual(result.reviewState.deferred, []);
    }
  });
}

test("standard: inheriting a candidate outcome keeps newer follow-up work", async (t) => {
  const f = await fixture(t, "standard");
  const surface = { id: "api", label: "API", disposition: "needs_follow_up" };
  await f.writeReviewState({
    deferred: [
      {
        id: "candidate-review",
        candidateId: "candidate-review",
        ...generic,
      },
    ],
    surfaces: [surface],
  });
  await f.write({
    ...f.draft({ surfaces: [surface] }),
    findings: [findingFor("candidate-review")],
  });
  const result = await f.finishReview();
  assert.equal(result.findingCount, 1);

  assert.deepEqual(result.reviewState.surfaces.map(surfaceDisposition), [
    { id: surface.id, disposition: surface.disposition },
  ]);
});

test("worker candidate closures require an outcome for each candidate", async (t) => {
  const f = await fixture(t, "worker");
  const pending = ["c1", "c2", "c3"].map((candidateId) => ({
    id: candidateId + "-task",
    candidateId,
    ...generic,
  }));
  const independent = { id: "independent-review", ...generic };
  await f.writeReviewState({ deferred: [...pending, independent] });
  const resolvedDeferred = pending.flatMap((row) => [
    close(row.id),
    close(row.candidateId),
  ]);
  const surfaces = pending.slice(1).map(({ candidateId }) => ({
    id: candidateId + "-surface",
    candidateId,
    label: "Candidate",
    disposition: candidateId === "c2" ? "rejected" : "not_applicable",
  }));
  const terminal = f.draft({ resolvedDeferred, surfaces }, true);
  const before = await snapshotFiles(f.root);
  for (const input of [
    f.draft({ resolvedDeferred }, true),
    { ...terminal, findings: [findingFor("unrelated")] },
  ]) {
    await assert.rejects(f.write(input), /cannot close candidate c1/);
    assert.deepEqual(await snapshotFiles(f.root), before);
  }
  const decisions = await f.finishReview({
    surfaces,
    resolvedDeferred: resolvedDeferred.slice(2),
  });
  for (const result of [decisions, await f.finishReview()]) {
    assert.equal(result.findingCount, 0);
    assert.deepEqual(result.reviewState.resolvedDeferred ?? [], []);
    assert.deepEqual(result.reviewState.deferred, [pending[0], independent]);
    assert.deepEqual(
      result.reviewState.surfaces.map(surfaceDisposition),
      surfaces.map(surfaceDisposition),
    );
  }
  terminal.findings = [findingFor("c1")];
  for (const input of [terminal, f.draft({}, true)]) {
    const result = await f.write(input);
    assert.equal(result.findingCount, 1);
    assert.deepEqual(result.reviewState.deferred, [independent]);
    assert.deepEqual(result.reviewState.resolvedDeferred ?? [], []);
    assert.deepEqual(
      result.reviewState.surfaces.map(surfaceDisposition),
      surfaces.map(surfaceDisposition),
    );
  }
});

test("standard: duplicate task IDs cannot close independent deferred work", async (t) => {
  const f = await fixture(t, "standard");
  const first = { id: "review", ...generic };
  const second = { ...first, paths: ["src/other.py"] };
  await assert.rejects(
    f.writeReviewState({ deferred: [first, second] }),
    /reviewState.deferred repeats review/,
  );
  assert.deepEqual(await readdir(f.root), []);
  second.id = "other-review";
  await f.writeReviewState({ deferred: [first, second] });
  const before = await snapshotFiles(f.root);
  const repeated = [close(first.id), close(first.id, "Checked both callers.")];
  await assert.rejects(
    f.finishReview({ resolvedDeferred: repeated }),
    /reviewState.resolvedDeferred repeats review/,
  );
  assert.deepEqual(await snapshotFiles(f.root), before);
  await f.finishReview({ resolvedDeferred: [close(first.id)] });
  assert.deepEqual((await f.read()).deferred, [second]);
});

for (const layout of ["standard", "worker"] as const) {
  for (const savedIn of ["canonical result", "checkpoint"]) {
    test(`${layout}: a closure cannot erase distinct legacy tasks from a ${savedIn}`, async (t) => {
      const f = await fixture(t, layout);
      const tasks = [
        { id: "review", ...generic },
        { id: "review", reason: "Review storage.", paths: ["src/storage.py"] },
      ];
      if (savedIn === "checkpoint") {
        await f.checkpoint(f.draft({ deferred: tasks }));
      } else {
        await f.writeReviewState({ deferred: [tasks[0]] });
        await rm(f.headPath, { force: true });
        await rm(f.checkpoints, { recursive: true });
        const filename = path.join(
          f.root,
          layout === "worker" ? "result.json" : "coverage.json",
        );
        const saved = await readJson(filename);
        (layout === "worker" ? saved.reviewState : saved).deferred = tasks;
        await writeJson(filename, saved);
      }
      async function rejectClosure() {
        const before = await snapshotFiles(f.root);
        await assert.rejects(
          f.finishReview({ resolvedDeferred: [close("review")] }),
          /cannot close ambiguous saved deferred work: review/,
        );
        assert.deepEqual(await snapshotFiles(f.root), before);
      }
      await rejectClosure();
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const recovered = await f.finishReview();
        assert.deepEqual(recovered.reviewState.deferred, tasks);
        assert.deepEqual(recovered.reviewState.resolvedDeferred ?? [], []);
        await rejectClosure();
      }

      const submitted = f.draft({ deferred: [tasks[0]] }, true);
      const receipt = draftApi.scanDraftToolResponse(
        await f.write(submitted),
        submitted,
      );
      assert.equal(receipt.deferredCount, 2);
      assert.deepEqual(receipt.retainedDeferred, [tasks[1]]);
    });
  }
}

test("generic closure preserves independent candidate and finding evidence until rejection", async (t) => {
  const f = await fixture(t, "worker");
  const pending = {
    id: "caller",
    candidateId: "candidate",
    ...generic,
    candidate: { title: "Unverified caller" },
    finding: { title: "Original finding" },
  };
  await f.writeReviewState({
    deferred: [pending, { id: "other", ...generic }],
  });
  const closure = close("other");
  await f.finishReview({ resolvedDeferred: [closure] });
  assert.deepEqual((await f.finishReview()).reviewState.deferred, [pending]);
  await f.finishReview({
    surfaces: [
      {
        ...reviewSurface("outcome", "Caller", "rejected"),
        candidateId: pending.candidateId,
      },
    ],
  });
  const { reviewState } = await f.finishReview();
  assert.deepEqual(reviewState.deferred, []);
  assert.deepEqual(reviewState.resolvedDeferred, [closure]);
  assert.deepEqual(reviewState.surfaces[0].candidate, pending.candidate);
  assert.deepEqual(reviewState.surfaces[0].finding, pending.finding);
});

for (const payload of ["generic", "finding"] as const) {
  test(`standard: ID-less ${payload} checkpoints cannot borrow a saved identity`, async (t) => {
    const f = await fixture(t, "standard");
    const evidence =
      payload === "generic"
        ? {}
        : { [payload]: { title: "Caller validation." } };
    const named = {
      id: "caller-review",
      ...generic,
      ...evidence,
      paths: [...generic.paths, "src/alternate.py"],
      notes: "Both callers remain pending.",
      ...(payload === "generic" ? {} : { candidateId: "candidate-review" }),
    };
    const raw = { ...generic, ...evidence };
    await f.writeReviewState({ deferred: [named] });
    await interruptDraftWrite(path.join(f.root, "coverage.json"), () =>
      f.writeReviewState({ deferred: [raw] }),
    );
    await f.finishReview();
    const saved = await f.read();

    assert.deepEqual(saved.deferred.find(hasId(named.id)), named);
    const independent = saved.deferred.find(
      (row: Record<string, unknown>) => row.id !== named.id,
    );
    assert.ok(independent);
    assert.deepEqual(independent, { ...raw, id: independent.id });
    const outcome =
      payload === "generic"
        ? { resolvedDeferred: [close(named.id)] }
        : {
            surfaces: [
              {
                candidateId: named.candidateId,
                label: "Caller",
                disposition: "rejected",
              },
            ],
          };
    await f.finishReview(outcome);
    await f.finishReview();
    assert.deepEqual((await f.read()).deferred, [independent]);
  });
}

for (const submittedId of [undefined, "api", "other-api"]) {
  test(`worker: surface closeout requires matching ID ${submittedId ?? "omitted"}`, async (t) => {
    const f = await fixture(t, "worker");
    const surface = apiSurface("needs_follow_up", ["artifacts/api-review.md"]);
    const other = {
      ...surface,
      id: "another-api",
      notes: "Independent entry point.",
    };
    await f.writeReviewState({
      surfaces: [surface, other],
      deferred: [{ id: "api-review", ...generic, surfaceIds: [surface.id] }],
    });
    await f.finishReview({
      resolvedDeferred: [close("api-review")],
      surfaces: [
        {
          ...(submittedId ? { id: submittedId } : {}),
          label: surface.label,
          disposition: "no_issue_found",
        },
      ],
    });
    await f.finishReview();
    const saved = await f.read();
    assert.deepEqual(saved.deferred, []);
    assert.deepEqual(saved.surfaces.find(hasId(other.id)), other);

    assert.deepEqual(
      saved.surfaces.find(hasId(surface.id)),
      submittedId === surface.id
        ? { ...surface, disposition: "no_issue_found" }
        : surface,
    );
  });
}

test("closing one of two tasks on a shared surface retains the other task and both receipts", async (t) => {
  const f = await fixture(t, "standard");
  const first = { id: "first", ...generic, surfaceIds: ["api"] };
  const remaining = {
    ...first,
    id: "second",
    candidateId: "candidate-b",
    candidate: { title: "Pending caller" },
  };
  const pending = {
    ...apiSurface("needs_follow_up", ["artifacts/pending.md"]),
    notes: "Second caller",
  };
  await f.writeReviewState({
    surfaces: [pending],
    deferred: [first, remaining],
  });
  const closure = close(first.id);
  const terminal = {
    resolvedDeferred: [closure],
    surfaces: [
      {
        ...apiSurface("no_issue_found", ["artifacts/reviewed.md"]),
        notes: "First caller",
      },
    ],
  };
  for (const next of [terminal, terminal, {}]) {
    await f.finishReview(next);
    const saved = await f.read();
    assert.deepEqual(saved.deferred, [remaining]);
    assert.deepEqual(saved.resolvedDeferred, [closure]);
    assert.deepEqual(saved.surfaces, [
      {
        ...pending,
        receiptRefs: ["artifacts/reviewed.md", "artifacts/pending.md"],
      },
    ]);
  }
});

for (const [layout, observation] of [
  ["worker", "tied"],
  ["standard", "surface-only"],
  ["worker", "progress"],
  ["standard", "terminal"],
] as const) {
  test(`${layout}: explicit surface follow-up survives ${observation} checkpoint recovery`, async (t) => {
    const f = await fixture(t, layout);
    const pending = { id: "api-review", ...generic, surfaceIds: ["api"] };
    const surface = apiSurface("needs_follow_up", ["artifacts/original.md"]);
    await f.writeReviewState({ deferred: [pending], surfaces: [surface] });
    const closed = f.draft(
      {
        resolvedDeferred: [close(pending.id)],
        surfaces: [{ ...surface, disposition: "no_issue_found" }],
      },
      true,
    );
    await dateDraftFiles(f.root, 1);
    await f.write(closed);
    await dateDraftFiles(f.root, 2, true);
    const followUp = {
      ...surface,
      notes: "A new caller needs review.",
      receiptRefs: ["artifacts/new-caller.md"],
    };
    const deferred =
      observation === "surface-only"
        ? []
        : [{ ...pending, reason: followUp.notes }];
    await f.checkpoint(
      f.draft(
        { deferred, surfaces: [followUp] },
        observation === "terminal" || observation === "tied",
      ),
    );
    await dateDraftFiles(f.checkpoints, observation === "tied" ? 2 : 3, true);
    for (const complete of [true, false, true]) {
      await f.writeReviewState({}, complete);
      const saved = await f.read();

      assert.deepEqual(saved.deferred, deferred);
      assert.equal(saved.surfaces.length, 1);
      assert.equal(saved.surfaces[0].id, surface.id);
      assert.equal(saved.surfaces[0].disposition, "needs_follow_up");
      assert.equal(saved.surfaces[0].notes, followUp.notes);
      assert.ok(
        saved.surfaces[0].receiptRefs.includes("artifacts/new-caller.md"),
      );
    }
    await f.write(closed);
    const saved = await f.read();

    assert.deepEqual(saved.deferred, []);
    assert.equal(saved.surfaces[0].disposition, "no_issue_found");
  });
}

for (const layout of ["standard", "worker"] as const) {
  for (const destination of layout === "worker"
    ? ["result.json", "checkpoint-head.json"]
    : ["coverage.json", "scan-manifest.json"]) {
    test(`${layout}: recover explicit work after ${destination} publication fails`, async (t) => {
      const f = await fixture(t, layout);
      const originalRename = fsPromises.rename;
      let publicationTime = 0;
      // Keep successive publications distinct on coarse filesystem clocks.
      t.mock.method(
        fsPromises,
        "rename",
        async (...args: Parameters<typeof originalRename>) => {
          await originalRename(...args);
          publicationTime += 1;
          await utimes(args[1], publicationTime, publicationTime);
        },
      );
      const pending = { id: "review", ...generic };
      const closing = f.draft({ resolvedDeferred: [close(pending.id)] }, true);
      const fail = (input: unknown) =>
        interruptDraftWrite(path.join(f.root, destination), () =>
          f.write(input),
        );
      await f.writeReviewState({ deferred: [pending] });
      await dateDraftFiles(f.root, 1);

      await fail(closing);
      await f.finishReview();
      assert.deepEqual((await f.read()).deferred, []);
      assert.deepEqual((await f.read()).resolvedDeferred, [close(pending.id)]);
      const checkpointRoot = f.checkpoints;
      const originalClosures: [string, number, Buffer, boolean][] = [];
      for (const name of await readdir(checkpointRoot)) {
        const file = path.join(checkpointRoot, name);
        const saved = await readJson(file);
        if (saved.reviewState.resolvedDeferred?.length)
          originalClosures.push([
            file,
            (await stat(file)).mtimeMs,
            await readFile(file),
            // Raw scopes forbid bound paths; normalized snapshots have them.
            layout === "worker" || Array.isArray(saved.scope?.includePaths),
          ]);
      }
      assert.ok(originalClosures.length);
      const reopened = {
        ...pending,
        reason: "A newly inspected caller needs review.",
      };
      await fail(f.draft({ deferred: [reopened] }, true));
      await f.finishReview();
      const saved = await f.read();

      assert.deepEqual(saved.deferred, [reopened]);
      assert.deepEqual(saved.resolvedDeferred ?? [], []);
      await fail(closing);
      for (const [file, modified, bytes, fixedTime] of originalClosures) {
        assert.deepEqual(await readFile(file), bytes);
        if (fixedTime) assert.equal((await stat(file)).mtimeMs, modified);
      }
      await f.finishReview();
      const accepted = layout !== "worker" || destination === "result.json";
      assert.deepEqual((await f.read()).deferred, accepted ? [] : [reopened]);
      await f.write(closing);
      await f.finishReview();
      assert.deepEqual((await f.read()).deferred, []);
      assert.deepEqual((await f.read()).resolvedDeferred, [close(pending.id)]);
    });
  }
}

test("worker: inherited closures cannot erase ambiguous legacy tasks", async (t) => {
  const f = await fixture(t, "worker");
  const tasks = [
    { id: "review", ...generic },
    { id: "review", reason: "Review storage.", paths: ["src/storage.py"] },
  ];
  await f.checkpoint(f.draft({ deferred: tasks }));
  await dateDraftFiles(f.checkpoints, 100);
  await saveScanDraftCheckpoint(
    f.context,
    f.draft({ resolvedDeferred: [close("review")] }, true),
  );
  await dateDraftFiles(f.checkpoints, 200, true);
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const recovered = await f.finishReview();

    assert.deepEqual(recovered.reviewState.deferred, tasks);
    assert.deepEqual(recovered.reviewState.resolvedDeferred ?? [], []);
  }
});

test("an upgraded checkpoint can close identical tasks by their distinct historical canonical IDs", async (t) => {
  const f = await fixture(t, "diff");
  const first = { id: "deferred-430c93c0c5962ce9", ...generic };
  const second = { ...first, id: first.id + "-2" };
  await f.writeReviewState({ deferred: [generic] });
  await writeJson(path.join(f.root, "coverage.json"), {
    ...(await f.read()),
    deferred: [first, second],
  });
  await rm(f.headPath);
  await rm(f.checkpoints, { recursive: true });
  await f.checkpoint(f.draft({ deferred: [generic, generic] }));
  const restored = await f.finishReview();
  assert.deepEqual(restored.reviewState.deferred, [first, second]);
  const partial = await f.finishReview({ resolvedDeferred: [close(first.id)] });
  assert.deepEqual(partial.reviewState.deferred, [second]);
  await f.finishReview({ resolvedDeferred: [close(second.id)] });
  const { reviewState } = await f.finishReview();
  assert.deepEqual(reviewState.deferred, []);
  assert.deepEqual(
    new Set(reviewState.resolvedDeferred),
    new Set([close(first.id), close(second.id)]),
  );
});

test("standard: a staged explicit surface closeout survives omitted and repeated retries", async (t) => {
  const f = await fixture(t, "standard");
  const surface = apiSurface("needs_follow_up", ["artifacts/api-review.md"]);
  await f.writeReviewState({
    surfaces: [surface],
    deferred: [{ id: "review", ...generic, surfaceIds: [surface.id] }],
  });
  const resolvedDeferred = [close("review")];
  const closed = f.draft(
    {
      resolvedDeferred,
      surfaces: [
        {
          id: surface.id,
          label: surface.label,
          disposition: "no_issue_found",
        },
      ],
    },
    true,
  );
  await assert.rejects(
    recordCodexSecurityScanDraftViaWorkbench(
      f.context,
      closed,
      async (args: string[]) => {
        const checkpoint = await readJson(
          args[args.indexOf("--checkpoint-path") + 1],
        );
        await saveScanDraftCheckpoint(f.context, checkpoint);
        throw new Error("interrupted draft write");
      },
    ),
    /interrupted draft write/,
  );
  for (const reviewState of [{}, { resolvedDeferred }, {}]) {
    await f.finishReview(reviewState);
    const saved = await f.read();

    assert.deepEqual(saved.deferred, []);
    assert.deepEqual(saved.resolvedDeferred, resolvedDeferred);
    assert.deepEqual(saved.surfaces, [
      { ...surface, disposition: "no_issue_found" },
    ]);
  }
});

test("worker: an empty checkpoint returns only retained follow-up surfaces", async (t) => {
  const f = await fixture(t, "worker");
  const followUp = {
    label: "Upload handler",
    disposition: "needs_follow_up",
    notes: "Check the second caller.",
    receiptRefs: ["artifacts/upload.md"],
  };
  const initial = draftApi.scanDraftInputSchema.parse(
    f.draft({
      surfaces: [followUp, { label: "API", disposition: "no_issue_found" }],
    }),
  );
  const saved = await f.write(initial);
  const initialReceipt = draftApi.scanDraftToolResponse(saved, initial);
  assert.equal(initialReceipt.retainedSurfaces, undefined);
  const id = initialReceipt.assignedSurfaces[0].id;

  const empty = f.draft();
  const receipt = draftApi.scanDraftToolResponse(await f.write(empty), empty);
  assert.equal(receipt.surfaceCount, 2);
  assert.equal(receipt.deferredCount, 0);
  assert.deepEqual(receipt.retainedSurfaces, [{ ...followUp, id }]);
});

for (const layout of ["standard", "worker"] as const) {
  test(`${layout}: interrupted publication yields stable IDs for linking, retry, closeout and reopening`, async (t) => {
    const f = await fixture(t, layout);
    const input = f.draft({
      surfaces: [{ label: "API", disposition: "needs_follow_up" }],
      deferred: [generic],
    });
    const original = structuredClone(input);
    await interruptDraftWrite(f.findingsPath, () => f.write(input));
    const { reviewState } = await f.write(input);
    const [surface] = reviewState.surfaces;
    const [task] = reviewState.deferred;
    assert.deepEqual(await f.read(), reviewState);
    assert.deepEqual(input, original);
    assert.equal(typeof task.id, "string");
    assert.equal(typeof surface.id, "string");
    const checkpoints = await snapshotFiles(f.checkpoints);
    assert.ok(checkpoints.length);
    for (const [, bytes] of checkpoints) {
      const saved = JSON.parse(bytes.toString());
      assert.equal(saved.reviewState.deferred[0].id, task.id);
      assert.equal(saved.reviewState.surfaces[0].id, surface.id);
    }
    const linked = {
      ...task,
      surfaceIds: [surface.id],
      notes: "Both callers inspected.",
    };
    assert.deepEqual(
      (await f.writeReviewState({ deferred: [linked] })).reviewState.deferred,
      [linked],
    );
    const done = { ...surface, disposition: "no_issue_found" };
    await f.finishReview({
      surfaces: [done],
      resolvedDeferred: [close(task.id)],
    });
    const updated = close(task.id, "Confirmed by second reviewer.");
    await f.finishReview({ resolvedDeferred: [updated] });
    const retried = await f.finishReview();
    assert.deepEqual(retried.reviewState.surfaces, [done]);
    assert.deepEqual(retried.reviewState.deferred, []);
    assert.deepEqual(retried.reviewState.resolvedDeferred, [updated]);
    const reopened = { ...linked, reason: "A new caller needs review." };
    await f.finishReview({ deferred: [reopened] });
    await f.writeReviewState({}, false);
    assert.equal(await f.readComplete(), false);
    await f.finishReview();
    const saved = await f.read();
    assert.deepEqual(saved.deferred, [reopened]);
    assert.deepEqual(saved.resolvedDeferred ?? [], []);
    for (const [filename, bytes] of checkpoints)
      assert.deepEqual(await readFile(filename), bytes);
  });
}

test("worker edits keep reserved, duplicated and candidate surface IDs independent", async (t) => {
  const f = await fixture(t, "worker");
  const surfaces = [
    { id: "api", label: "First API", disposition: "needs_follow_up" },
    { id: "api", label: "Second API", disposition: "needs_follow_up" },
    { id: "api-2", label: "Existing API", disposition: "needs_follow_up" },
    {
      candidateId: "Candidate A",
      label: "API",
      disposition: "needs_follow_up",
    },
  ];
  const initial = (await f.writeReviewState({ surfaces })).reviewState.surfaces;
  const [first, second, reserved, candidate] = initial;
  assert.deepEqual(
    [first.id, second.id, reserved.id],
    ["api", "api-3", "api-2"],
  );
  assert.match(candidate.id, /^[a-z0-9][a-z0-9._/-]*$/u);
  assert.equal(candidate.candidateId, "Candidate A");
  assert.deepEqual(
    (await f.writeReviewState({ surfaces })).reviewState.surfaces,
    initial,
  );
  const done = { ...second, disposition: "no_issue_found" };
  const updated = [first, done, reserved, candidate];
  assert.deepEqual(
    (await f.writeReviewState({ surfaces: updated })).reviewState.surfaces,
    updated,
  );
  const rejected = { ...candidate, disposition: "rejected" };
  await f.finishReview({ surfaces: [rejected] });
  assert.deepEqual(
    new Set((await f.finishReview()).reviewState.surfaces),
    new Set([first, done, reserved, rejected]),
  );
});

test("worker: generated surface IDs preserve distinct observations and reserved identities", async (t) => {
  const f = await fixture(t, "worker");
  const first = {
    label: "API",
    disposition: "needs_follow_up",
    notes: "First caller.",
  };
  const second = { ...first, notes: "Second caller." };
  const input = f.draft({ surfaces: [first, second] });
  const initial = await f.write(input);
  const ids = initial.reviewState.surfaces.map(({ id }: { id: string }) => id);
  assert.ok(ids.every((id: string) => typeof id === "string"));
  assert.equal(new Set(ids).size, 2);
  assert.deepEqual(
    (await f.write(input)).reviewState.surfaces,
    initial.reviewState.surfaces,
  );
  const changed = { ...first, notes: "A newly found caller." };
  const updated = await f.writeReviewState({ surfaces: [changed] });
  assert.equal(updated.reviewState.surfaces.length, 3);
  assert.ok(
    updated.reviewState.surfaces.some(
      (row: Record<string, unknown>) =>
        row.id === ids[0] && row.notes === first.notes,
    ),
  );
  const other = await fixture(t, "worker");
  const reserved = [
    first,
    second,
    { ...changed, id: ids[0] },
    { label: "Candidate", disposition: "needs_follow_up", candidateId: ids[1] },
  ];
  const saved = (await other.writeReviewState({ surfaces: reserved }))
    .reviewState.surfaces;
  assert.equal(new Set(saved.map(({ id }: { id: string }) => id)).size, 4);
  assert.equal(saved[2].id, ids[0]);
  assert.equal(saved[3].candidateId, ids[1]);
  assert.notEqual(saved[0].id, ids[0]);
  assert.notEqual(saved[3].id, ids[1]);
  for (const input of [other.draft({ surfaces: [saved[3]] }), other.draft()]) {
    const retained = (await other.write(input)).reviewState.surfaces;
    assert.equal(retained.length, saved.length);
    assert.deepEqual(
      retained.find(
        (row: Record<string, unknown>) => row.notes === second.notes,
      ),
      saved[1],
    );
  }
  assert.notEqual(saved[1].id, ids[1]);
});

test("worker: archived closures cannot discard a later explicitly reopened task", async (t) => {
  const f = await fixture(t, "worker");
  const pending = { id: "review", ...generic };
  await f.writeReviewState({ deferred: [pending] });
  await f.finishReview({ resolvedDeferred: [close(pending.id)] });
  const attempts = path.join(path.dirname(f.root), "attempts");
  await mkdir(attempts);
  await rename(f.root, path.join(attempts, "attempt-01"));
  await mkdir(f.root);
  await f.finishReview({ deferred: [pending] });
  await rename(f.root, path.join(attempts, "attempt-02"));
  await mkdir(f.root);
  await f.finishReview();
  assert.deepEqual((await f.read()).deferred, [pending]);
  assert.deepEqual((await f.read()).resolvedDeferred ?? [], []);
});

for (const selectedTime of [150, 200, 300]) {
  test(`standard: parent checkpoint selection at ${selectedTime} orders a closure`, async (t) => {
    const f = await fixture(t, "standard");
    const pending = { id: "review", ...generic };
    await f.writeReviewState({ deferred: [pending] });
    const closed = f.draft(
      { resolvedDeferred: [{ id: pending.id, reason: "Callers reviewed." }] },
      true,
    );
    await f.write(closed);
    await f.writeReviewState({ deferred: [pending] });
    let selected;
    for (const name of await readdir(f.checkpoints)) {
      const file = path.join(f.root, "checkpoints", name);
      const value = await readJson(file);
      const time = value.reviewState.resolvedDeferred?.length ? 100 : 200;
      await utimes(file, time, time);
      if (value.complete && value.reviewState.resolvedDeferred?.length)
        selected = name;
    }
    assert.ok(selected);
    for (const name of ["scan-manifest.json", "findings.json", "coverage.json"])
      await utimes(path.join(f.root, name), 200, 200);
    const head = f.headPath;
    await writeJson(head, { checkpoint: selected });
    await utimes(head, selectedTime, selectedTime);
    await f.finishReview();
    const saved = await f.read();
    if (selectedTime > 200) {
      assert.deepEqual(saved.deferred, []);
      assert.deepEqual(
        saved.resolvedDeferred,
        closed.reviewState.resolvedDeferred,
      );
    } else {
      assert.deepEqual(saved.deferred, [pending]);
      assert.equal(saved.resolvedDeferred, undefined);
    }
  });
}

for (const payload of ["generic", "candidate"] as const) {
  test(`worker: legacy unnamed ${payload} evidence remains pending after a named closeout`, async (t) => {
    const f = await fixture(t, "worker");
    const raw = {
      ...generic,
      ...(payload === "candidate"
        ? { candidate: { title: "Caller review." } }
        : {}),
    };
    const named = {
      ...raw,
      id: "named-review",
      notes: "Saved caller context.",
      ...(payload === "candidate" ? { candidateId: "named-candidate" } : {}),
    };
    await f.writeReviewState({ deferred: [named] });
    await f.checkpoint(f.draft({ deferred: [raw] }));
    const outcome =
      payload === "generic"
        ? { resolvedDeferred: [close(named.id)] }
        : {
            surfaces: [
              {
                candidateId: named.candidateId,
                label: "Caller",
                disposition: "rejected",
              },
            ],
          };
    await f.finishReview(outcome);
    await f.finishReview();
    const saved = await f.read();

    assert.ok(saved.deferred.length > 0);
    for (const { id, ...row } of saved.deferred) {
      assert.notEqual(id, named.id);
      assert.deepEqual(row, raw);
    }
  });
}

for (const complete of [false, true]) {
  test(`worker: retain a valid ${complete ? "terminal" : "progress"} draft before reading a malformed result`, async (t) => {
    const f = await fixture(t, "worker");
    const destination = path.join(f.root, "result.json");
    await writeFile(destination, "{broken");
    const submitted = f.draft(
      { deferred: [{ id: "pending", ...generic }] },
      complete,
    );
    await assert.rejects(f.write(submitted), /stored JSON is malformed/);
    const files = await readdir(f.checkpoints);
    assert.equal(files.length, 1);
    assert.deepEqual(
      await readJson(f.root, "checkpoints", files[0]),
      submitted,
    );
    await rm(destination);
    await f.finishReview();
    assert.deepEqual((await f.read()).deferred, submitted.reviewState.deferred);
  });
}

test("worker: unknown closures cannot create a checkpoint or overwrite a malformed result", async (t) => {
  const f = await fixture(t, "worker");
  const attempt = () =>
    f.finishReview({ resolvedDeferred: [close("unknown")] });
  await assert.rejects(attempt(), /names no saved generic deferral/);
  assert.deepEqual(await readdir(f.root), []);
  await writeFile(f.findingsPath, "{broken");
  await assert.rejects(attempt(), /stored JSON is malformed/);
  assert.deepEqual(await readdir(f.root), ["result.json"]);
  assert.equal(await readFile(f.findingsPath, "utf8"), "{broken");
});

for (const layout of ["standard", "worker"] as const) {
  for (const reopened of [false, true]) {
    test(`${layout}: accepted progress remains incomplete after a terminal draft, reopened=${reopened}`, async (t) => {
      const f = await fixture(t, layout);
      const task = { id: "review", ...generic };
      await f.finishReview({ deferred: [task] });
      if (reopened)
        await f.finishReview({ resolvedDeferred: [close(task.id)] });
      for (const input of [f.draft({ deferred: [task] }), f.draft()]) {
        await f.write(input);
        assert.equal(await f.readComplete(), false);
        if (layout === "worker") {
          const head = await readJson(f.root, "checkpoint-head.json");
          const checkpoint = await readJson(
            f.root,
            "checkpoints",
            head.checkpoint,
          );
          assert.equal(checkpoint.complete, false);
          assert.deepEqual(checkpoint.reviewState.deferred, [task]);
        }
      }
      await f.finishReview({ resolvedDeferred: [close(task.id)] });
      assert.notEqual(await f.readComplete(), false);
    });
  }
}

test("worker: unfinished surfaces retain later notes and receipts", async (t) => {
  const f = await fixture(t, "worker");
  const initial = {
    id: "api",
    label: "API review",
    disposition: "needs_follow_up",
    notes: "Initial evidence",
    receiptRefs: ["artifacts/initial.md"],
  };
  await f.finishReview({ completeness: "partial", surfaces: [initial] });
  const updated = {
    ...initial,
    notes: "Updated evidence",
    receiptRefs: ["artifacts/updated.md"],
  };
  await f.writeReviewState({ surfaces: [updated] });
  assert.deepEqual(
    (await f.read()).surfaces.find(
      (row: { id: string }) => row.id === initial.id,
    ),
    updated,
  );
  await f.finishReview();
  assert.deepEqual(
    (await f.read()).surfaces.find(
      (row: { id: string }) => row.id === initial.id,
    ),
    updated,
  );
});

for (const pendingBefore of [false, true]) {
  for (const pendingAfter of [false, true]) {
    test(`worker: surface-only progress respects retained pending work, before=${pendingBefore}, after=${pendingAfter}`, async (t) => {
      const f = await fixture(t, "worker");
      const reviewed = {
        id: "api",
        label: "API review",
        disposition: "no_issue_found",
        notes: "The original caller was reviewed.",
        receiptRefs: ["artifacts/original.md"],
      };
      const prior = { id: "prior-review", ...generic };
      const later = { id: "later-review", ...generic };
      await f.finishReview({
        surfaces: [reviewed],
        deferred: pendingBefore ? [prior] : [],
      });
      const followUp = {
        ...reviewed,
        disposition: "needs_follow_up",
        notes: "A newly discovered caller still needs review.",
        receiptRefs: ["artifacts/new-caller.md"],
      };
      for (const progress of [
        f.draft({
          surfaces: [followUp],
          deferred: pendingAfter ? [later] : [],
        }),
        f.draft(),
      ]) {
        await f.write(progress);
        const saved = await f.read();
        assert.deepEqual(
          saved.surfaces.find((row: { id: string }) => row.id === reviewed.id),
          pendingBefore ? followUp : reviewed,
        );
        const complete = await f.readComplete();
        if (pendingBefore || pendingAfter) assert.equal(complete, false);
        else assert.notEqual(complete, false);
      }
      await f.finishReview({
        surfaces: [reviewed],
        resolvedDeferred: [
          ...(pendingBefore ? [close(prior.id)] : []),
          ...(pendingAfter ? [close(later.id)] : []),
        ],
      });
      const finished = await f.read();
      assert.deepEqual(finished.deferred, []);
      assert.equal(finished.surfaces[0].disposition, "no_issue_found");
      assert.notEqual(await f.readComplete(), false);
    });
  }
}

test("standard: late progress survives an identical terminal retry", async (t) => {
  const f = await fixture(t, "standard");
  await f.finishReview();
  await f.writeReviewState({ deferred: [{ id: "late", ...generic }] });
  assert.equal(await f.readComplete(), false);
  const pending = (await f.read()).deferred;
  assert.deepEqual(pending, [{ id: "late", ...generic }]);
  await f.finishReview();
  assert.deepEqual((await f.read()).deferred, pending);
});

for (const reverse of [false, true]) {
  test(`worker: reject cross-row candidate identity ownership, reverse=${reverse}`, async (t) => {
    const f = await fixture(t, "worker");
    const deferred = [
      { id: "candidate-a", ...generic },
      { id: "candidate-task", candidateId: "candidate-a", ...generic },
    ];
    if (reverse) deferred.reverse();
    await assert.rejects(
      f.writeReviewState({ deferred }),
      /reviewState\.deferred repeats candidate-a/,
    );
    assert.deepEqual(await readdir(f.root), []);
    await f.writeReviewState({
      deferred: [{ id: "candidate-a", candidateId: "candidate-a", ...generic }],
    });
    await f.finishReview({
      surfaces: [
        {
          id: "outcome",
          candidateId: "candidate-a",
          label: "Candidate",
          disposition: "rejected",
        },
      ],
    });
    assert.deepEqual((await f.read()).deferred, []);
  });
}

for (const [alias, outcome] of [
  ["id", "rejected"],
  ["candidateId", "reported"],
]) {
  test(`standard: legacy candidate identity collisions retain independent generic work, alias=${alias}, outcome=${outcome}`, async (t) => {
    const f = await fixture(t, "standard");
    const surfaceId =
      alias === "candidateId" ? "candidate-a" : "generic-surface";
    const task = {
      id: alias === "candidateId" ? "candidate-a" : "candidate-task",
      ...generic,
      surfaceIds: [surfaceId],
    };
    const other = {
      id: "other-review",
      ...generic,
      surfaceIds: [surfaceId],
    };
    const followUp = reviewSurface(
      surfaceId,
      "Independent review",
      "needs_follow_up",
    );
    const deferred = [
      task,
      { id: "candidate-task", candidateId: "candidate-a", ...generic },
      other,
    ];
    await f.checkpoint(f.draft({ deferred, surfaces: [followUp] }));
    for (let attempt = 0; attempt < 2; attempt++) {
      const restored = await f.writeReviewState();
      assert.deepEqual(
        new Set(restored.reviewState.deferred),
        new Set(deferred),
      );
    }
    const terminal = {
      ...f.draft(
        {
          resolvedDeferred: [close(other.id)],
          surfaces: [
            { ...followUp, disposition: "no_issue_found" },
            {
              id: "outcome",
              candidateId: "candidate-a",
              label: "Candidate",
              disposition: outcome,
            },
          ],
        },
        true,
      ),
      findings: outcome === "reported" ? [findingFor("candidate-a")] : [],
    };
    for (const input of [terminal, f.draft({}, true), f.draft()]) {
      const result = await f.write(input);
      assert.deepEqual(result.reviewState.deferred, [task]);

      assert.equal(result.findingCount, outcome === "reported" ? 1 : 0);
      assert.deepEqual(
        result.reviewState.surfaces.filter(
          ({ id }: { id: string }) => id === followUp.id,
        ),
        [followUp],
      );
      if (outcome === "rejected")
        assert.equal(
          result.reviewState.surfaces.find(
            ({ id }: { id: string }) => id === "outcome",
          ).disposition,
          outcome,
        );
    }
    await assert.rejects(
      f.finishReview({ resolvedDeferred: [close(task.id)] }),
      /ambiguous saved deferred work/,
    );
  });
}

test("new tasks can reopen reviewed surfaces through either an explicit link or a matching ID", async (t) => {
  const f = await fixture(t, "worker");
  const surfaces = ["linked", "same-id", "unrelated"].map((id) =>
    reviewSurface(id, id, "no_issue_found"),
  );
  await f.finishReview({ surfaces });
  const followUp = surfaces.map((row) => ({
    ...row,
    disposition: "needs_follow_up",
  }));
  const deferred = [
    { id: "link", surfaceIds: ["linked"], ...generic },
    { id: "same-id", ...generic },
  ];
  await f.writeReviewState({ surfaces: followUp, deferred });
  const { reviewState } = await f.writeReviewState();
  assert.deepEqual(reviewState.deferred, deferred);
  assert.deepEqual(
    new Set(reviewState.surfaces),
    new Set([followUp[0], followUp[1], surfaces[2]]),
  );
  assert.equal(await f.readComplete(), false);
});

test("worker promotes valid provenance and keeps malformed sibling fields in history after sealing", async (t) => {
  const f = await fixture(t, "worker");
  const source = { id: "source-1", finding: { summary: "Original source." } };

  const fields = ["sourceFindingIds", "sourceFindings"] as const;
  const reports = fields.map(findingFor);
  const deferred = fields.map((candidateId, i) => ({
    id: candidateId,
    candidateId,
    reason: "Review remains.",
    finding: {
      ...reports[i],
      provenance: {
        ...reports[i]!.provenance,
        sourceFindingIds: i === 0 ? [null] : [source.id],
        sourceFindings: i === 0 ? [source] : [{ id: source.id, finding: null }],
        originalCandidates: [null, { original: candidateId }],
      },
    },
  }));
  await f.writeReviewState({ deferred });
  const input = f.findingsDraft(reports, { complete: true });
  await f.write(input);
  await f.write(input);
  const saved = await readJson(f.findingsPath);
  const parent = await fixture(t, "deep");
  await parent.writeFindings(saved.findings, { complete: true });
  for (const rows of [saved.findings, await finalizeParentFindings(parent)]) {
    assert.equal(rows.length, 2);
    for (const {
      candidateId: malformed,
      finding: { provenance: old },
    } of deferred) {
      const { provenance } = rows.find(
        (r: FixtureFinding) => r.provenance.candidateId === malformed,
      );
      const valid =
        malformed === "sourceFindingIds"
          ? "sourceFindings"
          : "sourceFindingIds";
      assert.deepEqual(provenance[valid], old[valid]);
      assert.deepEqual(provenance.originalCandidates, old.originalCandidates);
      assert.equal(provenance[malformed], undefined);
      assert.ok(
        provenance.previousFindings.some((r: FixtureFinding) =>
          isDeepStrictEqual(r.provenance[malformed], old[malformed]),
        ),
      );
    }
  }
});

const { validateDiscoveryArtifacts } = await importSource(
  "src/deep-scan/artifact-validation.ts",
);
const original = apiSurface("needs_follow_up", []);
const task = {
  id: "review",
  candidateId: "candidate",
  surfaceIds: [original.id],
  ...generic,
};
const independent = reviewSurface(
  "independent",
  "Independent",
  "needs_follow_up",
);
const done = {
  ...original,
  disposition: "no_issue_found",
  notes: "Additional evidence.",
};
const next = { id: "new", ...generic };
for (const [what, surfaces, deferred, expected] of [
  ["an independent surface", [original, independent], [task], [independent]],
  [
    "a task on the original surface",
    [original],
    [task, { ...next, surfaceIds: [original.id] }],
    [original],
  ],
  ["a completed surface and another task", [done], [task, next], [done]],
] as const) {
  test(`a resolved candidate replay stays admissible until the worker adds ${what}`, async (t) => {
    const f = await fixture(t, "worker");
    const progress = f.draft({ surfaces: [original], deferred: [task] });
    await f.write(progress);
    await f.writeFindings([findingFor("candidate")], { complete: true });
    const validate = () =>
      validateDiscoveryArtifacts(
        { workersRoot: f.root },
        f.findingsPath,
        f.context.scanId,
      );
    await f.write(progress);
    const accepted = await validate();
    assert.equal(accepted.findings.length, 1);
    assert.deepEqual(accepted.reviewState.surfaces, []);
    await f.writeReviewState({ surfaces, deferred: [...deferred] });
    await assert.rejects(validate(), /only a checkpoint/);
    const checkpoint = await readJson(f.findingsPath);
    assert.equal(checkpoint.findings.length, 1);
    assert.deepEqual(checkpoint.reviewState.surfaces, expected);
  });
}

test("Standard file declarations reach the workbench only in the submitted checkpoint", async (t) => {
  const scan = await fixture(t, "standard");
  await scan.checkpoint(scan.draft({ reviewedFiles: ["previous.py"] }));
  const paths = ["-source.py", "src/auth check.py"];
  for (const reviewedFiles of [paths, undefined]) {
    const input = scan.draft(
      reviewedFiles === undefined ? {} : { reviewedFiles },
    );
    await recordCodexSecurityScanDraftViaWorkbench(
      scan.context,
      input,
      async (args: string[]) => {
        const staged = await readJson(args[args.indexOf("--draft-path") + 1]);
        const submitted = await readJson(
          args[args.indexOf("--checkpoint-path") + 1],
        );
        assert.deepEqual(submitted.reviewState.reviewedFiles, reviewedFiles);
        assert.equal(Object.hasOwn(staged.reviewState, "reviewedFiles"), false);
        return {};
      },
    );
  }
  assert.equal(
    draftApi.scanDraftInputSchema.safeParse(scan.draft({ reviewedFiles: [1] }))
      .success,
    false,
  );
});

test("finding scope distinguishes exact files, directories, excluded branches and frozen diffs", () => {
  const file = {
    locations: [{ path: "src/api" }],
    extension: { retained: true },
  };
  const child = { locations: [{ path: "src/api/file.ts" }] };
  const nested = { locations: [{ path: "src/admin/login.ts" }] };
  const mixed = { locations: [...nested.locations, { path: "lib/a.ts" }] };
  const rows = [file, child, nested, mixed];
  const { findingsWithinScope } = draftApi;
  assert.deepEqual(
    findingsWithinScope(rows, {
      includePaths: ["src/api"],
      filePaths: ["src/api"],
    }),
    [file],
  );
  assert.deepEqual(findingsWithinScope(rows, { includePaths: ["src/api"] }), [
    file,
    child,
  ]);
  assert.deepEqual(
    findingsWithinScope(rows, {
      includePaths: ["."],
      excludePaths: ["src/admin"],
    }),
    [file, child, mixed],
  );
  assert.deepEqual(
    findingsWithinScope(rows, {
      includePaths: new Set(["src/api", "src/admin/login.ts"]),
      excludePaths: ["src/admin"],
    }),
    [file],
  );
});

test("canonical drafts preserve legacy evidence and extensions before assigning IDs", () => {
  const row = finding("Legacy review", {
    code_evidence: [{ id: "entry", code: "run()" }],
    root_cause: "Legacy explanation",
    extensions: { retained: true },
  });
  const reviewState = {
    surfaces: [{ label: "RPC", disposition: "needs_follow_up", extra: 123 }],
    deferred: [{ reason: "Review remains.", extra: true }],
    explicitExclusions: [],
  };
  const parsed = draftApi.parseCanonicalScanDraft({
    scanId,
    manifest: { scan: {} },
    findings: { findings: [row] },
    reviewState,
  });
  assert.deepEqual(parsed.findings, [row]);
  assert.deepEqual(parsed.reviewState, reviewState);
  assert.throws(() => draftApi.parseScanDraft(parsed));
  const { reviewState: normalized } = draftApi.parseScanDraft({
    ...parsed,
    findings: [],
  });
  assert.equal(typeof normalized.surfaces[0].id, "string");
  assert.deepEqual(normalized.surfaces[0].receiptRefs, []);
  assert.equal(normalized.surfaces[0].extra, 123);
  assert.equal(typeof normalized.deferred[0].id, "string");
  assert.equal(normalized.deferred[0].extra, true);
});

test("saved draft digest preserves bytes and distinguishes missing from empty", () => {
  assert.equal(
    draftApi.draftDigest([
      ["scan-manifest.json", Buffer.from("café\r\n")],
      ["findings.json", ""],
      ["coverage.json", undefined],
    ]),
    "0075981e05999905cfe931f981ddfacd27773de20d6f569e3ab951af0e5d5eb2",
  );
});

for (const layout of ["standard", "diff", "worker"] as const) {
  test(`${layout}: a saved candidate task cannot lose its owner`, async (t) => {
    const f = await fixture(t, layout);
    const task = { id: "slot", reason: "Check caller." };
    const owned = { ...task, candidateId: "first" };
    const write = (row: typeof task & { candidateId?: string | null }) =>
      f.writeReviewState({ deferred: [row] });
    await write(task);
    await write(owned);
    const before = await snapshotFiles(f.root);
    const edit = { ...task, reason: "Check sink." };
    await assert.rejects(write(edit), /belongs to another candidate/);
    await assert.rejects(write({ ...edit, candidateId: null }), /candidateId/);
    await assert.rejects(
      write({ ...edit, candidateId: "other" }),
      /belongs to another candidate/,
    );
    assert.deepEqual(await snapshotFiles(f.root), before);
    const valid = { ...edit, candidateId: owned.candidateId };
    await write(valid);
    assert.deepEqual((await f.read()).deferred, [valid]);
  });

  for (const kind of ["generic", "named", "sibling"])
    test(`${layout}: legacy candidate task collisions reserve ${kind} task IDs`, async (t) => {
      const f = await fixture(t, layout);
      const left = { id: "slot", candidateId: "left", reason: "Check caller." };
      const right = { ...left, candidateId: "right", reason: "Check guard." };
      // An authored task used the ID normally assigned to the second owner.
      const fallback =
        "deferred-" +
        hash("sha256", JSON.stringify([right.id, right.candidateId]));
      const third = {
        id: fallback,
        reason: "Check sink.",
        ...(kind === "named" && { candidateId: "third" }),
        ...(kind === "sibling" && { candidateId: right.candidateId }),
      };
      await f.writeReviewState({
        deferred: kind === "sibling" ? [left] : [left, third],
      });
      const old = f.draft({
        deferred: kind === "sibling" ? [right, third] : [right],
      });
      await f.checkpoint(old);
      await utimes(
        path.join(f.checkpoints, draftApi.scanDraftCheckpointName(old)),
        1,
        1,
      );
      const replay = async () =>
        (await draftApi.recoverSavedDraft(f.context, [])).input.reviewState
          .deferred;
      const recovered = await replay();
      assert.equal(
        new Set(recovered.map((row: { id: string }) => row.id)).size,
        3,
      );
      const guard = recovered.find(
        (row: { reason: string }) => row.reason === right.reason,
      );
      assert.deepEqual(
        new Set(recovered),
        new Set([left, third, { ...right, id: guard.id }]),
      );
      const edit = { ...guard, reason: "Check new guard." };
      await f.writeReviewState({ deferred: [edit] });
      assert.deepEqual(new Set(await replay()), new Set([left, third, edit]));
    });

  test(`${layout}: legacy candidate task collisions recover distinct editable IDs`, async (t) => {
    const f = await fixture(t, layout);
    const first = {
      candidateId: "proof",
      id: "proof",
      reason: "Check caller.",
    };
    const second = {
      ...first,
      id: "proof-2",
      reason: "Check guard.",
      surfaceIds: ["guard"],
    };
    const other = {
      id: "proof-2",
      candidateId: "proof-2",
      reason: "Check sink.",
    };

    // The old writer assigned proof-2 again on a partial submission. Its
    // published projection dropped the guard, but the checkpoint survived.
    await f.writeReviewState({ deferred: [other, first] }, true);
    const old = f.draft({ deferred: [first, second] });
    await f.checkpoint(old);
    await utimes(
      path.join(f.checkpoints, draftApi.scanDraftCheckpointName(old)),
      1,
      1,
    );

    const original = await snapshotFiles(f.checkpoints);
    const replay = async () =>
      (await draftApi.recoverSavedDraft(f.context, [])).input.reviewState
        .deferred;
    const recovered = await replay();
    assert.equal(
      new Set(recovered.map((row: { id: string }) => row.id)).size,
      3,
    );
    const guard = recovered.find(
      (row: { reason: string }) => row.reason === second.reason,
    );
    assert.deepEqual(
      new Set(recovered),
      new Set([first, other, { ...second, id: guard.id }]),
    );
    const edit = { ...guard, reason: "Check guard in the new caller." };
    await f.writeReviewState({ deferred: [edit] });
    assert.deepEqual(new Set(await replay()), new Set([first, other, edit]));
    await f.writeReviewState({ deferred: (await f.read()).deferred });
    assert.deepEqual(
      new Set((await f.read()).deferred),
      new Set([first, other, edit]),
    );
    for (const [name, contents] of original)
      assert.deepEqual(await readFile(name), contents);
  });
}

test("an unchanged sibling batch retries, but editing one gap requires its saved ID", async (t) => {
  const f = await fixture(t, "worker");
  const rows = ["caller", "guard"].map((reason) => ({
    candidateId: "proof",
    reason,
    candidate: { title: reason },
  }));
  const input = f.draft({ deferred: rows });
  const { assignedDeferred } = draftApi.scanDraftToolResponse(
    await f.write(input),
    input,
  );
  await f.write(input);
  const edit = { candidateId: "proof", reason: "another caller" };
  const original = await snapshotFiles(f.root);
  await assert.rejects(
    f.writeReviewState({ deferred: [edit] }),
    /reviewState\.deferred\[0\].*Reuse the saved task ID explicitly/,
  );
  await assert.rejects(
    f.writeReviewState({ deferred: [{ ...edit, candidateId: "proof-2" }] }),
    /reviewState\.deferred\[0\] belongs to another candidate/,
  );
  assert.deepEqual(await snapshotFiles(f.root), original);
  const updated = { ...edit, id: assignedDeferred[1].id };
  await f.writeReviewState({ deferred: [updated] });
  const expected = [
    { ...rows[1], ...updated },
    { ...rows[0], id: assignedDeferred[0].id },
  ];
  assert.deepEqual((await f.read()).deferred, expected);
  const replay = await draftApi.recoverSavedDraft(f.context, []);
  assert.deepEqual(replay.input.reviewState.deferred, expected);
});

test("retrying the exact checkpoint keeps the recovered owner of a shared ID", async (t) => {
  const f = await fixture(t, "worker");
  const left = { id: "slot", candidateId: "left", reason: "Check caller." };
  const right = { ...left, candidateId: "right", reason: "Check guard." };
  await f.writeReviewState({ deferred: [right] });
  const input = f.draft({ deferred: [left] });
  const saved = draftApi.parseScanDraft(input);
  await f.checkpoint(saved);
  await utimes(
    path.join(f.checkpoints, draftApi.scanDraftCheckpointName(saved)),
    1,
    1,
  );
  const recovered = (await draftApi.recoverSavedDraft(f.context, [])).input
    .reviewState.deferred;
  assert.ok(recovered.some((row: unknown) => isDeepStrictEqual(row, left)));
  await f.write(input);
  assert.deepEqual(new Set((await f.read()).deferred), new Set(recovered));
});
