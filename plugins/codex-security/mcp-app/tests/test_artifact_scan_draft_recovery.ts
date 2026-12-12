import { importSource } from "./import-module.ts";
import {
  finding,
  type FixtureFinding,
  recoverAndFinalize,
  dateDraftFiles,
} from "./scan-identity-recovery-fixture.ts";
import { apiSurface, reviewSurface } from "./scan-draft-fixture.ts";
import { fixturePython } from "./support/python.ts";
import { readJson, writeJson } from "./support/json.ts";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { hash } from "node:crypto";
import { promises as fsPromises } from "node:fs";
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
import test from "node:test";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual, promisify } from "node:util";
import {
  draftApi,
  draftFixture,
  fixture,
  interruptDraftAfterRaw,
  interruptDraftWrite,
  snapshotFiles,
  surfaceDisposition,
} from "./scan-draft-recovery-fixture.ts";

const { recordCodexSecurityScanDraftViaWorkbench, saveScanDraftCheckpoint } =
  draftApi;
const execFileAsync = promisify(execFile);
const generic = { reason: "Review remains.", paths: ["src/example.py"] };
const close = (id: string, reason = "Review completed.") => ({ id, reason });

const findingFor = (candidateId: string) =>
  finding("Synthetic review finding", {
    provenance: { source: "local_plugin", candidateId },
  });

for (const mode of ["standard", "diff"] as const) {
  for (const priorReport of [undefined, "report-a", "no-history"] as const) {
    test(`${mode} report-backed siblings after ${priorReport ?? "unqualified saved candidate"}`, async (t) => {
      const f = await fixture(t, mode);
      const candidateId = "candidate-shared";
      const row = (reportId?: string) => {
        const finding = findingFor(candidateId);
        finding.provenance.workerId = "discovery-worker-1";
        finding.extensions = { candidateId, ...(reportId ? { reportId } : {}) };
        return finding;
      };
      if (priorReport !== "no-history")
        await f.writeFindings([row(priorReport)]);
      await f.writeFindings([row("report-a"), row("report-b")]);
      const saved = (await readJson(f.root, "findings.json")).findings as {
        extensions: Record<string, unknown>;
        identity: unknown;
      }[];
      const rows = saved.filter((row) => row.extensions.reportId);
      assert.equal(
        rows.length,
        2,
        "both report-backed rows remain represented",
      );
      assert.equal(
        new Set(rows.map((row) => JSON.stringify(row.identity))).size,
        2,
        "distinct stable report-backed instances stay distinct",
      );
    });
  }
}

for (const uncertain of [
  "same observation",
  "authored instance",
  "different remediation",
  "two candidates",
]) {
  test(`standard: unlabelled finding with ${uncertain}`, async (t) => {
    const f = await fixture(t, "standard");
    const known = {
      ...findingFor("candidate-a"),
      identity: {
        anchor: "synthetic-review-finding",
        instance:
          uncertain === "authored instance"
            ? "first"
            : "synthetic-review-finding",
      },
    };
    const unknown = {
      ...findingFor("candidate-a"),
      provenance: { source: "local_plugin" },
      severity: { level: "high" },
      ...(uncertain === "different remediation"
        ? { remediation: "Review an independent sink." }
        : {}),
    };
    const observations = [known, unknown];
    if (uncertain === "two candidates") {
      observations.unshift({
        ...unknown,
        severity: { level: "low" },
        extensions: { candidateId: "candidate-b" },
      });
    }
    await f.write({ ...f.draft({}, true), findings: observations });
    const saved = (await readJson(f.root, "findings.json")).findings;
    if (uncertain === "same observation") {
      assert.equal(saved.length, 1);
      assert.deepEqual(saved[0].identity, known.identity);
      assert.equal(saved[0].provenance.candidateId, "candidate-a");
      assert.equal(saved[0].severity.level, "high");
    } else {
      assert.equal(saved.length, observations.length);
    }
    const pending = {
      id: "work",
      candidateId: "candidate-a",
      reason: "Review remains.",
    };
    await f.write(f.draft({ deferred: [pending] }, false));
    assert.deepEqual((await readJson(f.root, "findings.json")).findings, saved);
    assert.deepEqual((await readJson(f.root, "coverage.json")).deferred, []);
  });
}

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
  await execFileAsync(fixturePython, [
    fileURLToPath(
      new URL("../../scripts/finalize_scan_contract.py", import.meta.url),
    ),
    "--scan-dir",
    root,
  ]);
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
  await f.writeReviewState({}, true);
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
  await utimes(path.join(f.root, "checkpoint-head.json"), 1, 1);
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
        { anchor: "finding-2" },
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
  await f.writeReviewState({ resolvedDeferred: [close(pending.id)] }, true);
  assert.deepEqual((await f.read()).deferred, []);
});

for (const observation of ["checkpoint head", "worker result"]) {
  test(`worker: reopening survives replacement of the ${observation} during a read`, async (t) => {
    const f = await fixture(t, "worker");
    const task = { id: "review", ...generic };
    const headPath = path.join(f.root, "checkpoint-head.json");
    const resultPath = path.join(f.root, "result.json");
    await f.writeReviewState({ deferred: [task] });
    const reopenedHead = await readJson(headPath);
    await f.writeReviewState({ resolvedDeferred: [close(task.id)] }, true);
    assert.deepEqual((await f.read()).deferred, []);
    const checkpoints = path.join(f.root, "checkpoints");
    for (const name of await readdir(checkpoints)) {
      const checkpointPath = path.join(checkpoints, name);
      const checkpoint = await readJson(checkpointPath);
      const time = checkpoint.reviewState.deferred.length ? 50 : 100;
      await utimes(checkpointPath, time, time);
    }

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
    const replaceOnce = async (destination: string) => {
      if (replaced) return;
      // Windows can move the open result aside, but cannot overwrite its name.
      // Keep its original handle open while the pathname acquires the new mtime.
      if (process.platform === "win32" && destination === resultPath) {
        await rename(resultPath, path.join(f.root, "previous-result.json"));
      }
      await rename(replacementPath, destination);
      replaced = true;
    };
    const originalLstat = fsPromises.lstat;
    const originalReadFile = fsPromises.readFile;
    const originalOpen = fsPromises.open;
    if (observation === "checkpoint head") {
      t.mock.method(fsPromises, "lstat", (async (
        filename: Parameters<typeof originalLstat>[0],
        ...args: [options?: import("node:fs").StatOptions]
      ) => {
        const metadata = await originalLstat(filename, ...args);
        if (filename === headPath) await replaceOnce(headPath);
        return metadata;
      }) as typeof fsPromises.lstat);
    } else {
      // Replace after returning the old file's bytes, for both pathname and
      // descriptor readers. Its observation time must still belong to those bytes.
      t.mock.method(fsPromises, "readFile", (async (
        ...args: Parameters<typeof originalReadFile>
      ) => {
        const contents = await originalReadFile(...args);
        if (args[0] === resultPath) await replaceOnce(resultPath);
        return contents;
      }) as typeof fsPromises.readFile);
      t.mock.method(fsPromises, "open", (async (
        filename: Parameters<typeof originalOpen>[0],
        ...args: [flags: string | number, mode?: string | number]
      ) => {
        const handle = await originalOpen(filename, ...args);
        if (filename === resultPath) {
          const read = handle.readFile.bind(handle);
          handle.readFile = (async (...readArgs: Parameters<typeof read>) => {
            const contents = await read(...readArgs);
            await replaceOnce(resultPath);
            return contents;
          }) as typeof handle.readFile;
        }
        return handle;
      }) as typeof fsPromises.open);
    }
    const result = await f.writeReviewState({}, true);
    assert.equal(replaced, true);
    for (const reviewState of [result.reviewState, await f.read()]) {
      assert.deepEqual(reviewState.deferred, [task]);
      assert.deepEqual(reviewState.resolvedDeferred ?? [], []);
    }
  });
}

for (const headTime of [1, 2, 3]) {
  test(`worker: stopped recovery retains accepted reviewState with head time ${headTime}`, async (t) => {
    const f = await fixture(t, "worker");
    const surface = (id: string) => reviewSurface(id, id, "no_issue_found");
    await f.writeReviewState({ surfaces: [surface("existing")] }, true);
    const added = {
      surfaces: [surface("newly-reviewed")],
      explicitExclusions: [
        { pattern: "vendor/**", reason: "External dependency." },
      ],
      openQuestions: [
        { question: "Should a later review include dependencies?" },
      ],
    };
    const resultPath = path.join(f.root, "result.json");
    await interruptDraftWrite(resultPath, () =>
      f.writeReviewState(
        { ...added, surfaces: [surface("existing"), ...added.surfaces] },
        true,
      ),
    );
    const headPath = path.join(f.root, "checkpoint-head.json");
    const head = await readJson(headPath);
    const selectedPath = path.join(f.root, "checkpoints", head.checkpoint);
    const selected = await readJson(selectedPath);
    assert.deepEqual(selected.reviewState.surfaces, [
      surface("existing"),
      ...added.surfaces,
    ]);
    await utimes(resultPath, 2, 2);
    await utimes(headPath, headTime, headTime);
    await utimes(selectedPath, headTime, headTime);
    const originals = await snapshotFiles(f.root);
    const { stdout } = await execFileAsync(fixturePython, [
      "-c",
      `import json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from workbench_saved_results import merge_saved_results
root,output=Path(sys.argv[2]),Path(sys.argv[3])
worker={"id":"worker","kind":"discovery","artifact_dir":str(output),"result_manifest_path":None,"attempt":1,"status":"failed","merged_output_path":None}
binding={"status":"interrupted","allowedTargetKinds":["git_revision"],"target":{"kind":"git_revision","repository":"synthetic","revision":"head"},"scope":{"includePaths":["."],"excludePaths":[]},"coverageMode":"repository"}
first=merge_saved_results(root,sys.argv[4],binding,[worker],[],stopped=True,reason="interrupted")
replay=merge_saved_results(root,sys.argv[4],binding,[worker],[],stopped=True,reason="interrupted",frozen_source_digests=first[0]["scan"]["preservedSources"])
print(json.dumps([first[2],replay[2]]))`,
      path.join(import.meta.dirname, "../../scripts"),
      path.dirname(f.root),
      f.root,
      f.context.scanId!,
    ]);
    const [reviewState, replay] = JSON.parse(stdout);
    assert.deepEqual(replay, reviewState);
    for (const [field, rows] of Object.entries(added)) {
      assert.equal(
        (reviewState[field] ?? []).some((row: Record<string, unknown>) =>
          Object.entries(rows[0]).every(([key, value]) =>
            isDeepStrictEqual(row[key], value),
          ),
        ),
        headTime >= 2,
      );
    }
    assert.ok(
      reviewState.surfaces.some(
        (row: Record<string, unknown>) => row.id === "existing",
      ),
    );
    for (const [file, bytes] of originals)
      assert.deepEqual(await readFile(file), bytes);
  });
}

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
  await f.writeReviewState(
    { resolvedDeferred: [close(reopened.id), close(closed.id)] },
    true,
  );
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
  await f.writeReviewState(
    { surfaces: [done], resolvedDeferred: [close(b.id)] },
    true,
  );
  const { reviewState } = await f.writeReviewState({}, true);
  assert.deepEqual(reviewState.deferred, [moved]);
  assert.deepEqual(new Set(reviewState.surfaces), new Set([done, second]));
});

test("standard: a legacy ID-less checkpoint retains one closable task through host snapshots", async (t) => {
  const f = await fixture(t, "standard");
  await f.checkpoint(f.draft({ deferred: [generic] }));
  let id;
  for (const canonicalParent of [undefined, true]) {
    if (canonicalParent !== undefined) {
      await assert.rejects(
        f.write({ ...f.draft({}, true), canonicalParent }),
        /canonicalParent/,
      );
      const headPath = path.join(f.root, "checkpoint-head.json");
      const head = await readJson(headPath);
      const snapshot = {
        ...(await readJson(f.root, "checkpoints", head.checkpoint)),
        canonicalParent,
        previousParentCheckpoints: [`checkpoints/${head.checkpoint}`],
      };
      const contents = JSON.stringify(snapshot);
      const checkpoint = `${hash("sha256", contents)}.json`;
      await writeFile(path.join(f.root, "checkpoints", checkpoint), contents);
      await writeJson(headPath, { checkpoint });
    }
    const result = await f.writeReviewState({}, true);
    assert.equal(result.reviewState.deferred.length, 1);
    id ??= result.reviewState.deferred[0].id;
    assert.equal(result.reviewState.deferred[0].id, id);
  }
  await f.writeReviewState({ resolvedDeferred: [close(id)] }, true);
  const retried = await f.writeReviewState({}, true);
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
    const restored = await f.writeReviewState({}, true);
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
  const result = await f.writeReviewState({}, true);
  assert.equal(result.findingCount, 1);

  assert.deepEqual(result.reviewState.surfaces.map(surfaceDisposition), [
    { id: surface.id, disposition: surface.disposition },
  ]);
});

for (const outcome of ["reported", "rejected", "not_applicable"]) {
  test(`worker: redundant candidate closure requires its ordinary ${outcome} outcome`, async (t) => {
    const f = await fixture(t, "worker");
    const pending = {
      id: "candidate-task",
      candidateId: "candidate-review",
      ...generic,
    };
    const independent = { id: "independent-review", ...generic };
    await f.writeReviewState({ deferred: [pending, independent] });
    const terminal = f.draft(
      { resolvedDeferred: [close(pending.id), close(pending.candidateId)] },
      true,
    );
    await assert.rejects(f.write(terminal), /cannot close candidate/);
    assert.deepEqual((await f.read()).deferred, [pending, independent]);
    terminal.findings = [findingFor("unrelated-candidate")];
    await assert.rejects(f.write(terminal), /cannot close candidate/);
    assert.deepEqual((await f.read()).deferred, [pending, independent]);
    terminal.findings = [];
    if (outcome === "reported")
      terminal.findings = [findingFor(pending.candidateId)];
    else
      terminal.reviewState.surfaces = [
        {
          id: "candidate-surface",
          candidateId: pending.candidateId,
          label: "Candidate",
          disposition: outcome,
        },
      ];
    for (const input of [terminal, f.draft({}, true)]) {
      const result = await f.write(input);
      assert.equal(result.findingCount, outcome === "reported" ? 1 : 0);
      assert.deepEqual(result.reviewState.deferred, [independent]);
      assert.deepEqual(result.reviewState.resolvedDeferred ?? [], []);
    }
  });
}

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
    f.writeReviewState({ resolvedDeferred: repeated }, true),
    /reviewState.resolvedDeferred repeats review/,
  );
  assert.deepEqual(await snapshotFiles(f.root), before);
  await f.writeReviewState({ resolvedDeferred: [close(first.id)] }, true);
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
        await rm(path.join(f.root, "checkpoint-head.json"), { force: true });
        await rm(path.join(f.root, "checkpoints"), { recursive: true });
        const filename = path.join(
          f.root,
          layout === "worker" ? "result.json" : "coverage.json",
        );
        const saved = await readJson(filename);
        (layout === "worker" ? saved.reviewState : saved).deferred = tasks;
        await writeJson(filename, saved);
      }
      const snapshot = () => snapshotFiles(f.root);
      const original = await snapshot();
      await assert.rejects(
        f.writeReviewState({ resolvedDeferred: [close("review")] }, true),
        /cannot close ambiguous saved deferred work: review/,
      );
      assert.deepEqual(await snapshot(), original);
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const recovered = await f.writeReviewState({}, true);

        assert.deepEqual(recovered.reviewState.deferred, tasks);
        assert.deepEqual(recovered.reviewState.resolvedDeferred ?? [], []);
        const beforeClosure = await snapshot();
        await assert.rejects(
          f.writeReviewState({ resolvedDeferred: [close("review")] }, true),
          /cannot close ambiguous saved deferred work: review/,
        );
        assert.deepEqual(await snapshot(), beforeClosure);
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
  await f.writeReviewState({ resolvedDeferred: [closure] }, true);
  assert.deepEqual((await f.writeReviewState({}, true)).reviewState.deferred, [
    pending,
  ]);
  await f.writeReviewState(
    {
      surfaces: [
        {
          ...reviewSurface("outcome", "Caller", "rejected"),
          candidateId: pending.candidateId,
        },
      ],
    },
    true,
  );
  const { reviewState } = await f.writeReviewState({}, true);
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
    await f.writeReviewState({}, true);
    const saved = await f.read();

    assert.deepEqual(
      saved.deferred.find(
        (row: Record<string, unknown>) => row.id === named.id,
      ),
      named,
    );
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
    await f.writeReviewState(outcome, true);
    await f.writeReviewState({}, true);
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
    await f.writeReviewState(
      {
        resolvedDeferred: [close("api-review")],
        surfaces: [
          {
            ...(submittedId ? { id: submittedId } : {}),
            label: surface.label,
            disposition: "no_issue_found",
          },
        ],
      },
      true,
    );
    await f.writeReviewState({}, true);
    const saved = await f.read();
    assert.deepEqual(saved.deferred, []);
    assert.deepEqual(
      saved.surfaces.find(
        (row: Record<string, unknown>) => row.id === other.id,
      ),
      other,
    );

    assert.deepEqual(
      saved.surfaces.find(
        (row: Record<string, unknown>) => row.id === surface.id,
      ),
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
    await f.writeReviewState(next, true);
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
    await f.write(closed);
    const checkpoints = path.join(f.root, "checkpoints");
    for (const name of await readdir(checkpoints)) {
      const file = path.join(checkpoints, name);
      const row = await readJson(file);
      const time = row.reviewState.resolvedDeferred?.length ? 2 : 1;
      await utimes(file, time, time);
    }
    for (const name of layout === "worker"
      ? ["result.json", "checkpoint-head.json"]
      : [
          "coverage.json",
          "scan-manifest.json",
          "findings.json",
          "checkpoint-head.json",
        ])
      await utimes(path.join(f.root, name), 2, 2);
    const before = new Set(await readdir(checkpoints));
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
    for (const name of await readdir(checkpoints)) {
      if (!before.has(name)) {
        const time = observation === "tied" ? 2 : 3;
        await utimes(path.join(checkpoints, name), time, time);
      }
    }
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
      await f.writeReviewState({}, true);
      assert.deepEqual((await f.read()).deferred, []);
      assert.deepEqual((await f.read()).resolvedDeferred, [close(pending.id)]);
      const checkpointRoot = path.join(f.root, "checkpoints");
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
      await f.writeReviewState({}, true);
      const saved = await f.read();

      assert.deepEqual(saved.deferred, [reopened]);
      assert.deepEqual(saved.resolvedDeferred ?? [], []);
      await fail(closing);
      for (const [file, modified, bytes, fixedTime] of originalClosures) {
        assert.deepEqual(await readFile(file), bytes);
        if (fixedTime) assert.equal((await stat(file)).mtimeMs, modified);
      }
      await f.writeReviewState({}, true);
      const accepted = layout !== "worker" || destination === "result.json";
      assert.deepEqual((await f.read()).deferred, accepted ? [] : [reopened]);
      await f.write(closing);
      await f.writeReviewState({}, true);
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
  await saveScanDraftCheckpoint(
    f.context,
    f.draft({ resolvedDeferred: [close("review")] }, true),
  );
  const checkpoints = path.join(f.root, "checkpoints");
  for (const name of await readdir(checkpoints)) {
    const filename = path.join(checkpoints, name);
    const saved = await readJson(filename);
    const timestamp = saved.reviewState.deferred.length ? 100 : 200;
    await utimes(filename, timestamp, timestamp);
  }
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const recovered = await f.writeReviewState({}, true);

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
  await rm(path.join(f.root, "checkpoint-head.json"));
  await rm(path.join(f.root, "checkpoints"), { recursive: true });
  await f.checkpoint(f.draft({ deferred: [generic, generic] }));
  const restored = await f.writeReviewState({}, true);
  assert.deepEqual(restored.reviewState.deferred, [first, second]);
  const partial = await f.writeReviewState(
    { resolvedDeferred: [close(first.id)] },
    true,
  );
  assert.deepEqual(partial.reviewState.deferred, [second]);
  await f.writeReviewState({ resolvedDeferred: [close(second.id)] }, true);
  const { reviewState } = await f.writeReviewState({}, true);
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
    await f.writeReviewState(reviewState, true);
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
    const checkpoints = await snapshotFiles(path.join(f.root, "checkpoints"));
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
    await f.writeReviewState(
      { surfaces: [done], resolvedDeferred: [close(task.id)] },
      true,
    );
    const updated = close(task.id, "Confirmed by second reviewer.");
    await f.writeReviewState({ resolvedDeferred: [updated] }, true);
    const retried = await f.writeReviewState({}, true);
    assert.deepEqual(retried.reviewState.surfaces, [done]);
    assert.deepEqual(retried.reviewState.deferred, []);
    assert.deepEqual(retried.reviewState.resolvedDeferred, [updated]);
    const reopened = { ...linked, reason: "A new caller needs review." };
    await f.writeReviewState({ deferred: [reopened] }, true);
    await f.writeReviewState({}, false);
    assert.equal(await f.readComplete(), false);
    await f.writeReviewState({}, true);
    const saved = await f.read();
    assert.deepEqual(saved.deferred, [reopened]);
    assert.deepEqual(saved.resolvedDeferred ?? [], []);
    for (const [filename, bytes] of checkpoints)
      assert.deepEqual(await readFile(filename), bytes);
  });
}

test("worker: duplicate authored surface IDs preserve each observation", async (t) => {
  const f = await fixture(t, "worker");
  const rows = [
    { id: "api", label: "First API", disposition: "needs_follow_up" },
    { id: "api", label: "Second API", disposition: "needs_follow_up" },
    { id: "api-2", label: "Existing API", disposition: "needs_follow_up" },
  ];
  const initial = await f.writeReviewState({ surfaces: rows });
  assert.deepEqual(
    initial.reviewState.surfaces.map(({ id }: { id: string }) => id),
    ["api", "api-3", "api-2"],
  );
  assert.deepEqual(
    (await f.writeReviewState({ surfaces: rows })).reviewState.surfaces,
    initial.reviewState.surfaces,
  );
  const updated = initial.reviewState.surfaces.map(
    (row: Record<string, unknown>) =>
      row.id === "api-3" ? { ...row, disposition: "no_issue_found" } : row,
  );
  const saved = await f.writeReviewState({ surfaces: updated });
  assert.equal(saved.reviewState.surfaces.length, 3);
  assert.equal(
    saved.reviewState.surfaces.find(({ id }: { id: string }) => id === "api")
      .disposition,
    "needs_follow_up",
  );
  assert.equal(
    saved.reviewState.surfaces.find(({ id }: { id: string }) => id === "api-3")
      .disposition,
    "no_issue_found",
  );
});

test("worker: surface IDs remain valid independently of candidate names", async (t) => {
  const f = await fixture(t, "worker");
  const candidate = {
    candidateId: "Candidate A",
    label: "API",
    disposition: "needs_follow_up",
  };
  const initial = await f.writeReviewState({ surfaces: [candidate] });
  const [surface] = initial.reviewState.surfaces;
  assert.match(surface.id, /^[a-z0-9][a-z0-9._/-]*$/u);
  assert.equal(surface.candidateId, candidate.candidateId);
  await f.writeReviewState(
    { surfaces: [{ ...surface, disposition: "rejected" }] },
    true,
  );
  const retried = await f.writeReviewState({}, true);
  assert.deepEqual(retried.reviewState.surfaces, [
    { ...surface, disposition: "rejected" },
  ]);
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
  await f.writeReviewState({ resolvedDeferred: [close(pending.id)] }, true);
  const attempts = path.join(path.dirname(f.root), "attempts");
  await mkdir(attempts);
  await rename(f.root, path.join(attempts, "attempt-01"));
  await mkdir(f.root);
  await f.writeReviewState({ deferred: [pending] }, true);
  await rename(f.root, path.join(attempts, "attempt-02"));
  await mkdir(f.root);
  await f.writeReviewState({}, true);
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
    for (const name of await readdir(path.join(f.root, "checkpoints"))) {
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
    const head = path.join(f.root, "checkpoint-head.json");
    await writeJson(head, { checkpoint: selected });
    await utimes(head, selectedTime, selectedTime);
    await f.writeReviewState({}, true);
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
    await f.writeReviewState(outcome, true);
    await f.writeReviewState({}, true);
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
    const files = await readdir(path.join(f.root, "checkpoints"));
    assert.equal(files.length, 1);
    assert.deepEqual(
      await readJson(f.root, "checkpoints", files[0]),
      submitted,
    );
    await rm(destination);
    await f.writeReviewState({}, true);
    assert.deepEqual((await f.read()).deferred, submitted.reviewState.deferred);
  });
}

for (const malformed of [false, true]) {
  test(`worker: reject an unknown closure without a checkpoint, malformed result=${malformed}`, async (t) => {
    const f = await fixture(t, "worker");
    if (malformed) await writeFile(path.join(f.root, "result.json"), "{broken");
    await assert.rejects(
      f.writeReviewState(
        {
          resolvedDeferred: [{ id: "unknown", reason: "Unsupported closure." }],
        },
        true,
      ),
      malformed
        ? /stored JSON is malformed/
        : /names no saved generic deferral/,
    );
    assert.deepEqual(await readdir(f.root), malformed ? ["result.json"] : []);
  });
}

for (const layout of ["standard", "worker"] as const) {
  for (const reopened of [false, true]) {
    test(`${layout}: accepted progress remains incomplete after a terminal draft, reopened=${reopened}`, async (t) => {
      const f = await fixture(t, layout);
      const task = { id: "review", ...generic };
      await f.writeReviewState({ deferred: [task] }, true);
      if (reopened)
        await f.writeReviewState({ resolvedDeferred: [close(task.id)] }, true);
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
      await f.writeReviewState({ resolvedDeferred: [close(task.id)] }, true);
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
  await f.writeReviewState(
    { completeness: "partial", surfaces: [initial] },
    true,
  );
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
  await f.writeReviewState({}, true);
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
      await f.writeReviewState(
        { surfaces: [reviewed], deferred: pendingBefore ? [prior] : [] },
        true,
      );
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
      await f.writeReviewState(
        {
          surfaces: [reviewed],
          resolvedDeferred: [
            ...(pendingBefore ? [close(prior.id)] : []),
            ...(pendingAfter ? [close(later.id)] : []),
          ],
        },
        true,
      );
      const finished = await f.read();
      assert.deepEqual(finished.deferred, []);
      assert.equal(finished.surfaces[0].disposition, "no_issue_found");
      assert.notEqual(await f.readComplete(), false);
    });
  }
}

test("standard: late progress survives an identical terminal retry", async (t) => {
  const f = await fixture(t, "standard");
  await f.writeReviewState({}, true);
  await f.writeReviewState({ deferred: [{ id: "late", ...generic }] });
  assert.equal(await f.readComplete(), false);
  const pending = (await f.read()).deferred;
  assert.deepEqual(pending, [{ id: "late", ...generic }]);
  await f.writeReviewState({}, true);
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
    await f.writeReviewState(
      {
        surfaces: [
          {
            id: "outcome",
            candidateId: "candidate-a",
            label: "Candidate",
            disposition: "rejected",
          },
        ],
      },
      true,
    );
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
    await f.checkpoint(
      f.draft({
        deferred: [
          task,
          { id: "candidate-task", candidateId: "candidate-a", ...generic },
          other,
        ],
        surfaces: [followUp],
      }),
    );
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const restored = await f.writeReviewState();
      assert.equal(restored.reviewState.deferred.length, 3);
      assert.ok(
        restored.reviewState.deferred.some(
          (row: Record<string, unknown>) => row.candidateId === "candidate-a",
        ),
      );
      assert.ok(
        restored.reviewState.deferred.some((row: Record<string, unknown>) =>
          isDeepStrictEqual(row, task),
        ),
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
      f.writeReviewState({ resolvedDeferred: [close(task.id)] }, true),
      /ambiguous saved deferred work/,
    );
  });
}

test("new tasks can reopen reviewed surfaces through either an explicit link or a matching ID", async (t) => {
  const f = await fixture(t, "worker");
  const surfaces = ["linked", "same-id", "unrelated"].map((id) =>
    reviewSurface(id, id, "no_issue_found"),
  );
  await f.writeReviewState({ surfaces }, true);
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

for (const malformed of ["sourceFindingIds", "sourceFindings"]) {
  test(`worker: deferred provenance promotion ${malformed}`, async (t) => {
    const f = await fixture(t, "worker");
    const source = {
      id: "source-1",
      finding: { summary: "Original source." },
    };
    const old = findingFor("review");
    Object.assign(old.provenance, {
      sourceFindingIds:
        malformed === "sourceFindingIds" ? [null] : ["source-1"],
      sourceFindings:
        malformed === "sourceFindings"
          ? [{ id: "source-1", finding: null }]
          : [source],
      originalCandidates: [null, { original: "candidate" }],
    });
    await f.writeReviewState({
      deferred: [
        {
          id: "review",
          candidateId: "review",
          reason: "Review remains.",
          finding: old,
        },
      ],
    });
    const reported = {
      ...old,
      provenance: { source: "local_plugin", candidateId: "review" },
    };
    const input = f.findingsDraft([reported], { complete: true });
    await f.write(input);
    await f.write(input);
    const saved = await readJson(f.findingsPath);
    assert.equal(saved.findings.length, 1);
    const provenance = saved.findings[0].provenance;
    for (const field of ["sourceFindingIds", "sourceFindings"] as const) {
      if (malformed === field) {
        assert.equal(provenance[field], undefined);
        assert.ok(
          (provenance.previousFindings as FixtureFinding[]).some((row) =>
            isDeepStrictEqual(row.provenance[field], old.provenance[field]),
          ),
        );
      } else assert.deepEqual(provenance[field], old.provenance[field]);
    }
    assert.deepEqual(provenance.originalCandidates, [
      null,
      { original: "candidate" },
    ]);
    const parent = await fixture(t, "deep");
    await parent.writeFindings(saved.findings, { complete: true });
    assert.equal((await finalizeParentFindings(parent)).length, 1);
  });
}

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

for (const complete of [false, true]) {
  test(`worker: receipt read failures retain new progress, complete=${complete}`, async (t) => {
    const scan = await fixture(t, "deep");
    const output = path.join(
      scan.root,
      "artifacts/deep_discovery/workers/reviewer/output",
    );
    await mkdir(path.join(output, "artifacts"), { recursive: true });
    await writeFile(
      path.join(output, "artifacts/review.md"),
      "Prior review.\n",
    );
    const f = draftFixture(output, "worker");
    await f.write(
      f.draft({
        surfaces: [
          {
            id: "review",
            label: "Prior review",
            disposition: "no_issue_found",
            receiptRefs: ["artifacts/review.md"],
          },
        ],
      }),
    );
    const archive = path.join(path.dirname(f.root), "attempts/attempt-01");
    await mkdir(path.dirname(archive));
    await rename(f.root, archive);
    await mkdir(f.root);
    const receipt = path.join(archive, "artifacts/review.md");
    await rm(receipt);
    await mkdir(receipt);
    await assert.rejects(
      f.write({
        ...f.draft({}, complete),
        findings: [findingFor("new-candidate")],
      }),
      /archived coverage receipt: the requested artifact is not a safe regular file/,
    );
    await rm(receipt, { recursive: true });
    await writeFile(receipt, "Prior review.\n");
    await f.write(f.draft());
    const result = await readJson(f.root, "result.json");
    assert.deepEqual(
      result.findings.map(
        (row: ReturnType<typeof findingFor>) => row.provenance.candidateId,
      ),
      ["new-candidate"],
    );
  });
}

for (const complete of [false, true]) {
  for (const malformed of [false, true]) {
    test(`worker: retain a valid ${complete ? "terminal" : "progress"} draft before reading an invalid result, malformed=${malformed}`, async (t) => {
      const f = await fixture(t, "worker");
      const destination = path.join(f.root, "result.json");
      await writeFile(
        destination,
        malformed
          ? "{broken"
          : JSON.stringify({
              ...f.draft(),
              scanId: "7b95abf2-dc04-47a9-9950-53b5c2057f50",
            }),
      );
      const submitted = f.draft(
        { deferred: [{ id: "pending", ...generic }] },
        complete,
      );
      await assert.rejects(
        f.write(submitted),
        malformed ? /stored JSON is malformed/ : /belongs to a different scan/,
      );
      const files = await readdir(path.join(f.root, "checkpoints"));
      assert.equal(files.length, 1);
      assert.deepEqual(
        await readJson(f.root, "checkpoints", files[0]),
        submitted,
      );
      await rm(destination);
      await f.write(f.draft({}, true));
      assert.deepEqual(
        (await f.read()).deferred,
        submitted.reviewState.deferred,
      );
    });
  }
}

for (const saved of ["missing", "malformed", "different scan"]) {
  test(`worker: reject an unknown closure without a checkpoint, saved result=${saved}`, async (t) => {
    const f = await fixture(t, "worker");
    if (saved !== "missing")
      await writeFile(
        path.join(f.root, "result.json"),
        saved === "malformed"
          ? "{broken"
          : JSON.stringify({
              ...f.draft(),
              scanId: "7b95abf2-dc04-47a9-9950-53b5c2057f50",
            }),
      );
    await assert.rejects(
      f.write(
        f.draft(
          {
            resolvedDeferred: [
              { id: "unknown", reason: "Unsupported closure." },
            ],
          },
          true,
        ),
      ),
      saved === "malformed"
        ? /stored JSON is malformed/
        : saved === "different scan"
          ? /belongs to a different scan/
          : /names no saved generic deferral/,
    );
    assert.deepEqual(
      await readdir(f.root),
      saved === "missing" ? [] : ["result.json"],
    );
  });
}

for (const layout of ["standard", "diff", "worker"] as const) {
  for (const added of [false, true]) {
    test(`${layout}: ignored progress reconciles an interrupted raw terminal checkpoint, added=${added}`, async (t) => {
      const f = await fixture(t, layout);
      const existing = findingFor("candidate-a");
      const pending = { id: "pending-review", ...generic };
      await f.write({
        ...f.draft({ deferred: [pending] }),
        findings: [existing],
      });
      const later = {
        ...findingFor("candidate-b"),
        title: "Later finding",
        locations: [{ path: "src/example.py", startLine: 2 }],
      };
      // A raw checkpoint is durable before its reconciled checkpoint and result are written.
      await saveScanDraftCheckpoint(
        f.context,
        { ...f.draft({}, true), findings: added ? [later] : [] },
        false,
      );
      if (layout === "worker") await dateDraftFiles(f.root, 100);
      const result = await f.write(
        f.draft({
          surfaces: [
            {
              id: "candidate-a",
              candidateId: "candidate-a",
              label: "Late rejection",
              disposition: "rejected",
              receiptRefs: [],
            },
          ],
        }),
      );
      assert.equal(result.findingCount, added ? 2 : 1);
      assert.deepEqual(result.reviewState.surfaces, []);
      assert.deepEqual(result.reviewState.deferred, [pending]);
      assert.deepEqual((await f.read()).deferred, [pending]);
    });
  }
}

for (const explicit of ["neither", "scope", "threatModel", "both"]) {
  test(`worker: terminal recovery preserves ordered metadata, explicit=${explicit}`, async (t) => {
    const f = await fixture(t, "worker");
    const pending = { id: "review", ...generic };
    const metadata = (name: string) => ({
      scope: { summary: `${name} scope` },
      threatModel: { summary: `${name} model` },
    });
    await f.write({
      ...f.draft({ deferred: [pending] }),
      ...metadata("older"),
    });
    const checkpoints = path.join(f.root, "checkpoints");
    for (const name of await readdir(checkpoints))
      await utimes(path.join(checkpoints, name), 100, 100);
    await utimes(path.join(f.root, "result.json"), 100, 100);
    await utimes(path.join(f.root, "checkpoint-head.json"), 100, 100);
    const terminal = {
      ...f.draft({ deferred: [pending] }, true),
      ...(explicit === "scope" || explicit === "both"
        ? { scope: metadata("terminal").scope }
        : {}),
      ...(explicit === "threatModel" || explicit === "both"
        ? { threatModel: metadata("terminal").threatModel }
        : {}),
    };
    await saveScanDraftCheckpoint(f.context, terminal, false);
    for (const name of await readdir(checkpoints)) {
      const checkpoint = await readJson(checkpoints, name);
      if (checkpoint.complete)
        await utimes(path.join(checkpoints, name), 200, 200);
    }
    await saveScanDraftCheckpoint(f.context, {
      ...f.draft({ deferred: [pending] }),
      ...metadata("newer"),
    });
    await utimes(path.join(f.root, "checkpoint-head.json"), 300, 300);
    for (let replay = 0; replay < 2; replay++) {
      await f.write(f.draft());
      const saved = await readJson(f.root, "result.json");
      assert.deepEqual(saved.scope, terminal.scope ?? metadata("newer").scope);
      assert.deepEqual(
        saved.threatModel,
        terminal.threatModel ?? metadata("newer").threatModel,
      );
      assert.deepEqual(saved.reviewState.deferred, [pending]);
    }
  });
}

for (const metadata of [
  "omitted",
  "empty",
  "explicit",
  "absent",
  "latest",
  "current",
]) {
  test(`deep: interrupted terminal preserves retained metadata, model=${metadata}`, async (t) => {
    const f = await fixture(t, "deep");
    const oldModel = { summary: "Earlier model" };
    const latestModel = { summary: "Latest saved model" };
    const terminalModel =
      metadata === "empty"
        ? { summary: "Explicit model", assets: [], trustBoundaries: [] }
        : metadata === "explicit"
          ? { summary: "Explicit model" }
          : undefined;
    const stale = { id: "old-work", reason: "Earlier review" };
    await f.write({
      ...f.draft({ deferred: [stale] }),
      findings: [findingFor("old-finding")],
      scope: { summary: "Earlier scope" },
      ...(metadata === "absent" ? {} : { threatModel: oldModel }),
    });
    const checkpoints = path.join(f.root, "checkpoints");
    for (const name of await readdir(checkpoints))
      await utimes(path.join(checkpoints, name), 100, 100);
    for (const name of [
      "findings.json",
      "coverage.json",
      "scan-manifest.json",
      "checkpoint-head.json",
    ])
      await utimes(path.join(f.root, name), 100, 100);
    if (metadata === "latest") {
      await saveScanDraftCheckpoint(f.context, {
        ...f.draft(),
        threatModel: latestModel,
        scope: { summary: "Latest saved scope" },
      });
      for (const name of await readdir(checkpoints)) {
        const saved = await readJson(checkpoints, name);
        if (saved.threatModel?.summary === latestModel.summary)
          await utimes(path.join(checkpoints, name), 150, 150);
      }
    }
    // Legacy writers could stop after saving raw terminal input, before publication.
    await saveScanDraftCheckpoint(f.context, {
      ...f.draft({}, true),
      ...(terminalModel === undefined ? {} : { threatModel: terminalModel }),
    });
    const originalCheckpoints = new Map<string, string>();
    for (const name of await readdir(checkpoints)) {
      const filename = path.join(checkpoints, name);
      const contents = await readFile(filename, "utf8");
      originalCheckpoints.set(name, contents);
      if (JSON.parse(contents).complete) await utimes(filename, 200, 200);
    }
    for (let replay = 0; replay < 2; replay++) {
      const result = await f.write({
        ...f.draft(),
        ...(metadata === "current"
          ? { threatModel: { summary: "Current progress model" } }
          : {}),
      });
      const saved = (await readJson(f.root, "scan-manifest.json")).scan;
      assert.deepEqual(
        saved.threatModel,
        terminalModel ??
          (metadata === "absent"
            ? undefined
            : metadata === "latest"
              ? latestModel
              : oldModel),
      );
      assert.equal(
        saved.scope.summary,
        metadata === "latest" ? "Latest saved scope" : "Earlier scope",
      );
      assert.notEqual(saved.complete, false);
      assert.equal(result.findingCount, 0);
      assert.deepEqual(result.reviewState.deferred, []);
      assert.deepEqual(result.reviewState.surfaces, []);
      assert.deepEqual((await readJson(f.root, "findings.json")).findings, []);
    }
    for (const [name, contents] of originalCheckpoints)
      assert.equal(
        await readFile(path.join(checkpoints, name), "utf8"),
        contents,
      );
  });
}

for (const layout of ["standard", "diff", "worker"] as const) {
  test(`${layout}: progress survives a raw terminal checkpoint with unresolved saved work`, async (t) => {
    const f = await fixture(t, layout);
    await f.write(
      f.draft({
        deferred: [{ candidateId: "candidate-a", reason: "Review remains." }],
      }),
    );
    await saveScanDraftCheckpoint(f.context, f.draft({}, true), false);
    await f.write({ ...f.draft(), findings: [findingFor("candidate-a")] });
    const retried = await f.write(f.draft({}, true));
    assert.equal(retried.findingCount, 1);
  });

  test(`${layout}: late progress can explicitly reopen a closed ID by candidate alias`, async (t) => {
    const f = await fixture(t, layout);
    await f.write(f.draft({ deferred: [{ id: "review", ...generic }] }));
    await f.write(f.draft({ resolvedDeferred: [close("review")] }, true));
    const reopened = { id: "follow-up", candidateId: "review", ...generic };
    const result = await f.write(f.draft({ deferred: [reopened] }));
    assert.ok(
      result.reviewState.deferred.some(
        (row: { candidateId?: string }) => row.candidateId === "review",
      ),
    );
    assert.deepEqual(result.reviewState.resolvedDeferred ?? [], []);
    const replay = await f.write(f.draft());
    assert.deepEqual(replay.reviewState.deferred, result.reviewState.deferred);
    assert.deepEqual(replay.reviewState.resolvedDeferred ?? [], []);
  });

  test(`${layout}: interrupted reopening survives later empty progress`, async (t) => {
    const f = await fixture(t, layout);
    const task = { id: "review", ...generic };
    await f.write(f.draft({ deferred: [task] }));
    await f.write(f.draft({ resolvedDeferred: [close(task.id)] }, true));
    await interruptDraftWrite(
      path.join(f.root, layout === "worker" ? "result.json" : "findings.json"),
      () => f.write(f.draft({ deferred: [task] })),
    );
    await f.write(f.draft());
    for (const coverage of [
      await f.read(),
      (await f.write(f.draft({}, true))).reviewState,
    ]) {
      assert.deepEqual(coverage.deferred, [task]);
      assert.deepEqual(coverage.resolvedDeferred ?? [], []);
    }
  });

  test(`${layout}: ignored late progress keeps an accepted terminal marker`, async (t) => {
    const f = await fixture(t, layout);
    const terminal = {
      ...f.draft({}, true),
      findings: [findingFor("accepted")],
    };
    await f.write(terminal);
    const checkpointRoot = path.join(f.root, "checkpoints");
    const checkpoints = new Map(
      await Promise.all(
        (await readdir(checkpointRoot)).map(
          async (name) =>
            [
              name,
              await readFile(path.join(checkpointRoot, name), "utf8"),
            ] as const,
        ),
      ),
    );
    await f.write(f.draft());
    for (const [name, contents] of checkpoints)
      assert.equal(
        await readFile(path.join(checkpointRoot, name), "utf8"),
        contents,
      );
    const selected = await readJson(f.root, "checkpoint-head.json");
    const selectedDraft = await readJson(checkpointRoot, selected.checkpoint);
    assert.notEqual(selectedDraft.complete, false);
    assert.deepEqual(selectedDraft.reviewState.deferred, []);
    assert.deepEqual(
      selectedDraft.findings.map(
        (row: ReturnType<typeof findingFor>) => row.provenance.candidateId,
      ),
      ["accepted"],
    );
    if (layout !== "worker") {
      await recordCodexSecurityScanDraftViaWorkbench(
        f.context,
        f.draft(),
        async (args: string[]) => {
          const checkpoint = JSON.parse(
            await readFile(args[args.indexOf("--checkpoint-path") + 1], "utf8"),
          );
          assert.equal(checkpoint.complete, false);
          assert.deepEqual(checkpoint.findings, []);
          const publication = JSON.parse(
            await readFile(args[args.indexOf("--draft-path") + 1], "utf8"),
          );
          assert.notEqual(publication.manifest.scan.complete, false);
          assert.deepEqual(
            publication.findings.findings.map(
              (row: FixtureFinding) => row.provenance.candidateId,
            ),
            ["accepted"],
          );
          return { status: "draft_written" };
        },
      );
    }
    const replay = await f.write(terminal);
    assert.equal(replay.findingCount, 1);
    const published = await readJson(
      f.root,
      layout === "worker" ? "result.json" : "scan-manifest.json",
    );
    assert.notEqual(
      layout === "worker" ? published.complete : published.scan.complete,
      false,
    );
    assert.deepEqual((await f.read()).deferred, []);
  });

  for (const together of [false, true]) {
    test(`${layout}: distinct candidate IDs retain separate findings at the same location, together=${together}`, async (t) => {
      const f = await fixture(t, layout);
      if (!together)
        await f.write({ ...f.draft(), findings: [findingFor("candidate-a")] });
      const terminal = {
        ...f.draft({}, true),
        findings: [
          ...(together ? [findingFor("candidate-a")] : []),
          findingFor("candidate-b"),
        ],
      };
      for (let retry = 0; retry < 2; retry++) {
        const result = await f.write(terminal);
        assert.equal(result.findingCount, 2);
        const saved = JSON.parse(
          await readFile(
            path.join(
              f.root,
              layout === "worker" ? "result.json" : "findings.json",
            ),
            "utf8",
          ),
        );
        assert.deepEqual(
          new Set(
            saved.findings.map(
              (row: ReturnType<typeof findingFor>) =>
                row.provenance.candidateId,
            ),
          ),
          new Set(["candidate-a", "candidate-b"]),
        );
        if (layout !== "worker")
          assert.equal(
            new Set(
              saved.findings.map((row: { identity: unknown }) =>
                JSON.stringify(row.identity),
              ),
            ).size,
            2,
          );
      }
    });
  }
}

for (const title of [
  ".env exposes state",
  "/admin access check",
  "_debug leaks state",
]) {
  test(`standard: generated identities remain readable for ${title}`, async (t) => {
    const f = await fixture(t, "standard");
    const finding = findingFor("unused");
    Reflect.deleteProperty(finding.provenance, "candidateId");
    finding.title = title;
    const draft = { ...f.draft({}, true), findings: [finding] };
    await f.write(draft);
    const saved = JSON.parse(
      await readFile(path.join(f.root, "findings.json"), "utf8"),
    );
    assert.match(saved.findings[0].identity.anchor, /^[a-z0-9][a-z0-9._/-]*$/);
    assert.equal((await f.write(draft)).findingCount, 1);
  });
}

test("worker: malformed deferred identity remains evidence without poisoning the accepted finding", async (t) => {
  const f = await fixture(t, "worker");
  const previous = {
    ...findingFor("candidate-a"),
    identity: { anchor: ".invalid" },
  };
  await f.write(
    f.draft({
      deferred: [{ candidateId: "candidate-a", ...generic, finding: previous }],
    }),
  );
  await f.write({
    ...f.draft({}, true),
    findings: [findingFor("candidate-a")],
  });
  const saved = JSON.parse(
    await readFile(path.join(f.root, "result.json"), "utf8"),
  );
  assert.equal(draftApi.scanDraftInputSchema.safeParse(saved).success, true);
  assert.deepEqual(saved.findings[0].provenance.previousFindings, [previous]);
  assert.equal(
    (
      await f.write({
        ...f.draft({}, true),
        findings: [findingFor("candidate-a")],
      })
    ).findingCount,
    1,
  );
});

test("replaying labelled and unlabelled observations keeps their published identities", async (t) => {
  const f = await fixture(t, "standard");
  const finding = findingFor("candidate-a");
  const findings = [
    { ...finding, identity: { anchor: "candidate-a" } },
    {
      ...finding,
      provenance: { source: "local_plugin" },
      severity: { level: "high" },
    },
  ];
  for (const complete of [false, true]) {
    await f.write({ ...f.draft({}, complete), findings });
    const saved = (await readJson(f.root, "findings.json")).findings;
    assert.deepEqual(
      saved.map(
        (row: {
          identity: { anchor: string };
          severity: { level: string };
        }) => [row.identity.anchor, row.severity.level],
      ),
      [
        ["candidate-a", "low"],
        ["synthetic-review-finding", "high"],
      ],
    );
  }
});

for (const revised of ["workers", "authored duplicates"] as const) {
  test(`replaying ownerless progress preserves submitted ${revised}`, async (t) => {
    const f = await fixture(t, "standard");
    const finding = findingFor("candidate-a");
    await f.write({ ...f.draft({}, false), findings: [finding, finding] });
    const [saved] = (await readJson(f.root, "findings.json")).findings;
    const rows =
      revised === "workers"
        ? ["worker-a", "worker-b"].map((workerId) => ({
            ...finding,
            provenance: { ...finding.provenance, workerId },
          }))
        : [finding, finding].map((row) => ({
            ...row,
            identity: saved.identity,
          }));
    await f.write({ ...f.draft({}, true), findings: rows });
    const result = (await readJson(f.root, "findings.json")).findings;
    if (revised === "workers")
      assert.deepEqual(
        result.flatMap((row: FixtureFinding) => row.provenance.workerId ?? []),
        ["worker-a", "worker-b"],
      );
    else
      assert.deepEqual(
        result.map((row: FixtureFinding) => row.identity),
        [saved.identity, saved.identity],
      );
  });
}

async function recoverPublishedFindings(
  f: Awaited<ReturnType<typeof fixture>>,
  stopped: boolean | "first" = false,
): Promise<
  Array<
    ReturnType<typeof findingFor> & {
      identity: { anchor: string; instance?: string };
    }
  >
> {
  const { stdout } = await execFileAsync(
    process.env.PYTHON?.trim() || "python3",
    [
      "-c",
      `import json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from finalize_scan_contract import _recover_unsealed_findings
root=Path(sys.argv[2])
manifest=json.loads((root/"scan-manifest.json").read_text())
findings=json.loads((root/"findings.json").read_text())
if sys.argv[4] != "false":
    from workbench_saved_results import merge_saved_results
    coverage=json.loads((root/"coverage.json").read_text())
    scan=manifest["scan"]
    binding={"status":"interrupted","target":scan["target"],"scope":scan["scope"],"allowedTargetKinds":[scan["target"]["kind"]],"coverageMode":coverage["mode"]}
    first=merge_saved_results(root,sys.argv[3],binding,[],[],stopped=True,reason="stopped")
    replay=merge_saved_results(root,sys.argv[3],binding,[],[],stopped=True,reason="stopped",frozen_source_digests=first[0]["scan"]["preservedSources"])
    manifest,findings,_=replay if sys.argv[4] == "true" else first
manifest["scan"]["id"]=findings["scanId"]=sys.argv[3]
_recover_unsealed_findings(manifest,findings,Path(sys.argv[1]).parent/"schemas",root,[])
print(json.dumps(findings["findings"]))`,
      fileURLToPath(new URL("../../scripts", import.meta.url)),
      f.root,
      f.context.scanId!,
      String(stopped),
    ],
  );
  return JSON.parse(stdout);
}

for (const layout of ["standard", "diff", "deep"] as const) {
  for (const sequence of ["BA", "BAA", "ABA"]) {
    if (layout === "deep" && sequence !== "BA") continue;
    test(`${layout}: stopped publication and frozen replay retain candidates from ${sequence}`, async (t) => {
      const f = await fixture(t, layout);
      await f.write({
        ...f.draft({}, true),
        findings: [...sequence].map((candidate, index) => ({
          ...findingFor(candidate),
          severity: { level: index === sequence.length - 1 ? "high" : "low" },
        })),
      });
      const { stdout } = await execFileAsync(
        process.env.PYTHON?.trim() || "python3",
        [
          "-c",
          `import json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from workbench_saved_results import merge_saved_results
from finalize_scan_contract import _recover_unsealed_findings
root=Path(sys.argv[2])
manifest=json.loads((root/"scan-manifest.json").read_text())
coverage=json.loads((root/"coverage.json").read_text())
scan=manifest["scan"]
binding={"status":"interrupted","target":scan["target"],"scope":scan["scope"],"allowedTargetKinds":[scan["target"]["kind"]],"coverageMode":coverage["mode"]}
first=merge_saved_results(root,sys.argv[3],binding,[],[],stopped=True,reason="stopped")
replay=merge_saved_results(root,sys.argv[3],binding,[],[],stopped=True,reason="stopped",frozen_source_digests=first[0]["scan"]["preservedSources"])
stages=[]
for manifest,findings,_ in [first,replay]:
    manifest["scan"]["id"]=findings["scanId"]=sys.argv[3]
    _recover_unsealed_findings(manifest,findings,Path(sys.argv[1]).parent/"schemas",root,[])
    stages.append({f["provenance"]["candidateId"]:{"severity":f["severity"]["level"],"identity":f["identity"]} for f in findings["findings"]})
    assert len(findings["findings"])==2,findings
print(json.dumps(stages))`,
          fileURLToPath(new URL("../../scripts", import.meta.url)),
          f.root,
          f.context.scanId!,
        ],
      );
      const stages = JSON.parse(stdout);
      assert.deepEqual(stages[0], stages[1]);
      assert.equal(stages[0].A.severity, "high");
      assert.equal(stages[0].B.severity, "low");
    });
  }
}

for (const layout of ["standard", "diff"] as const) {
  for (const order of ["AB", "BA"]) {
    test(`${layout}: repeated publication preserves candidate identity aliases in ${order}`, async (t) => {
      const f = await fixture(t, layout);
      const input = {
        ...f.draft({}, true),
        findings: [...order].map(findingFor),
      };
      let expected: unknown;
      for (let publication = 0; publication < 3; publication++) {
        await f.write(input);
        for (const stopped of ["first", true] as const) {
          const findings = await recoverPublishedFindings(f, stopped);
          assert.equal(findings.length, 2);
          const identities = Object.fromEntries(
            findings.map((row) => [row.provenance.candidateId, row.identity]),
          );
          assert.deepEqual(Object.keys(identities).sort(), ["A", "B"]);
          expected ??= identities;
          assert.deepEqual(identities, expected);
        }
      }
    });
  }
}

for (const layout of ["standard", "diff"] as const) {
  test(`${layout}: repeated observations of one candidate retain the strongest finding`, async (t) => {
    const f = await fixture(t, layout);
    await f.write({
      ...f.draft({}, true),
      findings: [
        findingFor("candidate-a"),
        { ...findingFor("candidate-a"), severity: { level: "high" } },
      ],
    });
    const findings = await recoverPublishedFindings(f);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity.level, "high");
  });
  test(`${layout}: repeated embedded evidence does not strengthen an observation`, async (t) => {
    const f = await fixture(t, layout);
    const evidence = {
      id: "source",
      label: "Synthetic source",
      path: "src/example.py",
      startLine: 1,
      code: "return request.query.example;",
      explanation: "The synthetic source supplies the evidence.",
    };
    const original = { ...findingFor("candidate-a"), codeEvidence: [evidence] };
    await f.write({
      ...f.draft({}, true),
      findings: [
        original,
        {
          ...original,
          summary: "The same evidence appears again.",
          rootCause: {
            summary: "The same source is repeated.",
            codeEvidence: [evidence, { ...evidence, id: "copy" }],
          },
        },
      ],
    });
    for (const stopped of [false, "first", true] as const) {
      const findings = await recoverPublishedFindings(f, stopped);
      assert.equal(findings.length, 1);
      assert.equal(findings[0].summary, original.summary);
    }
  });
  for (const embedded of ["codeEvidence", "code_evidence"] as const) {
    test(`${layout}: repeated observations retain stronger embedded ${embedded}`, async (t) => {
      const f = await fixture(t, layout);
      const code = "return request.query.example;";
      const stronger = {
        ...findingFor("candidate-a"),
        summary: "The observation includes source evidence.",
        rootCause: {
          summary: "The source demonstrates the candidate.",
          [embedded]: [{ id: "source", code }],
        },
      };
      await f.write({
        ...f.draft({}, true),
        findings: [findingFor("candidate-a"), stronger],
      });
      for (const stopped of [false, "first", true] as const) {
        const findings = await recoverPublishedFindings(f, stopped);
        assert.equal(findings.length, 1);
        assert.equal(findings[0].summary, stronger.summary);
      }
    });
  }
  test(`${layout}: retrying a published singleton with a revision preserves its identity`, async (t) => {
    const f = await fixture(t, layout);
    const original = findingFor("candidate-a");
    await f.write({ ...f.draft({}, true), findings: [original] });
    const before = await readJson(f.root, "findings.json");
    await f.write({
      ...f.draft({}, true),
      findings: [original, { ...original, severity: { level: "high" } }],
    });
    const after = await readJson(f.root, "findings.json");
    assert.equal(after.findings.length, 1);
    assert.equal(after.findings[0].severity.level, "high");
    assert.deepEqual(after.findings[0].identity, before.findings[0].identity);
  });
  for (const sibling of [false, true]) {
    test(`${layout}: a stronger successor reuses retained candidate identity, sibling=${sibling}`, async (t) => {
      const f = await fixture(t, layout);
      await f.write({
        ...f.draft({}, true),
        findings: [
          ...(sibling ? [findingFor("candidate-other")] : []),
          findingFor("candidate-a"),
          { ...findingFor("candidate-a"), severity: { level: "medium" } },
        ],
      });
      const before = await recoverPublishedFindings(f);
      const originalIdentity = before.find(
        (row) => row.provenance.candidateId === "candidate-a",
      )!.identity;
      await f.write({
        ...f.draft({}, true),
        findings: [
          { ...findingFor("candidate-a"), severity: { level: "high" } },
        ],
      });
      const findings = await recoverPublishedFindings(f);
      assert.equal(findings.length, sibling ? 2 : 1);
      const successor = findings.find(
        (row) => row.provenance.candidateId === "candidate-a",
      );
      assert.ok(successor);
      assert.equal(successor.severity.level, "high");
      assert.deepEqual(successor.identity, originalIdentity);
    });
  }
  test(`${layout}: sequential candidates cannot reuse retained sibling identities`, async (t) => {
    const f = await fixture(t, layout);
    const candidates = ["candidate-a", "candidate-b", "candidate-c"];
    for (const candidate of candidates)
      await f.write({
        ...f.draft({}, true),
        findings: [findingFor(candidate)],
      });
    const findings = await recoverPublishedFindings(f);
    assert.equal(findings.length, 3);
    assert.deepEqual(
      new Set(findings.map((row) => row.provenance.candidateId)),
      new Set(candidates),
    );
  });
}

for (const layout of ["standard", "diff"] as const) {
  for (const owner of ["candidateId", "workerId"] as const) {
    for (const explicit of [false, true]) {
      test(`${layout}: an unlabelled observation retains its published ${owner}, explicit=${explicit}`, async (t) => {
        const f = await fixture(t, layout);
        const original = findingFor("shared");
        const other = findingFor("shared");
        original.provenance[owner] = "first";
        other.provenance[owner] = "second";
        original.severity.level = "high";
        if (explicit)
          original.identity = { anchor: "synthetic-review-finding" };
        await f.write({ ...f.draft(), findings: [original] });
        const prior = (await readJson(f.root, "findings.json")).findings[0];
        const unlabelled = structuredClone(original);
        delete unlabelled.provenance[owner];

        await f.write({ ...f.draft({}, true), findings: [other, unlabelled] });
        const { findings } = await readJson(f.root, "findings.json");
        const byOwner = (id: string) =>
          findings.find((row: FixtureFinding) => row.provenance[owner] === id);
        assert.equal(findings.length, 2);
        assert.deepEqual(byOwner("first").identity, prior.identity);
        assert.notDeepEqual(byOwner("second").identity, prior.identity);
        assert.equal(byOwner("second").severity.level, "low");
      });
    }
  }

  test(`${layout}: conflicting saved instances do not select the last candidate identity`, async (t) => {
    const f = await fixture(t, layout);
    const first = {
      ...findingFor("candidate-a"),
      identity: { anchor: "synthetic-review-finding", instance: "first" },
    };
    const second = {
      ...findingFor("candidate-a"),
      identity: { anchor: "synthetic-review-finding", instance: "second" },
      summary: "An independent report must remain published.",
    };
    await f.write({
      ...f.draft({}, true),
      findings: [
        first,
        second,
        { ...findingFor("candidate-a"), severity: { level: "high" } },
      ],
    });
    const findings = await recoverPublishedFindings(f);
    assert.ok(findings.some((finding) => finding.summary === second.summary));
    assert.ok(findings.some((finding) => finding.severity.level === "high"));
  });
}

for (const layout of ["standard", "diff"] as const) {
  for (const first of ["none", "candidate", "explicit"]) {
    for (const second of ["none", "candidate", "explicit"]) {
      for (const separate of [false, true]) {
        test(`${layout}: observation metadata ${first}/${second} deduplicates, separate=${separate}`, async (t) => {
          const f = await fixture(t, layout);
          const observations = [first, second].map((metadata, index) => {
            const finding = findingFor("synthetic-review-finding");
            if (metadata === "none")
              Reflect.deleteProperty(finding.provenance, "candidateId");
            if (metadata === "explicit")
              finding.identity = {
                anchor: "synthetic-review-finding",
                ...(separate ? {} : { instance: "synthetic-review-finding" }),
              };
            finding.severity.level = index === 0 ? "high" : "low";
            return finding;
          });
          if (separate) {
            for (const finding of observations)
              await f.write({ ...f.draft({}, true), findings: [finding] });
          } else {
            await f.write({ ...f.draft({}, true), findings: observations });
          }
          const findings = await recoverPublishedFindings(f);
          assert.equal(findings.length, 1);
          assert.equal(findings[0].severity.level, separate ? "low" : "high");
        });
      }
    }
  }
}

for (const layout of ["standard", "diff"] as const) {
  test(`${layout}: candidate metadata can follow an identityless weaker observation`, async (t) => {
    const f = await fixture(t, layout);
    const unknown = findingFor("candidate-a");
    Reflect.deleteProperty(unknown.provenance, "candidateId");
    await f.write({
      ...f.draft({}, true),
      findings: [
        unknown,
        { ...findingFor("candidate-a"), severity: { level: "high" } },
      ],
    });
    const findings = await recoverPublishedFindings(f);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity.level, "high");
  });
}

for (const layout of ["standard", "diff"] as const) {
  for (const explicitFirst of [false, true]) {
    test(`${layout}: candidate identity reuse distinguishes locations, explicit first=${explicitFirst}`, async (t) => {
      const f = await fixture(t, layout);
      const generated = findingFor("shared-candidate");
      const explicit = {
        ...findingFor("shared-candidate"),
        identity: { anchor: "synthetic-review-finding", instance: "original" },
        locations: [{ path: "src/independent.py", startLine: 2 }],
      };
      await f.write({
        ...f.draft({}, true),
        findings: explicitFirst ? [explicit, generated] : [generated, explicit],
      });
      const saved = await readJson(f.root, "findings.json");
      for (const findings of [
        saved.findings,
        await recoverPublishedFindings(f),
      ]) {
        assert.equal(findings.length, 2);
        assert.deepEqual(
          findings.find(
            (finding: typeof explicit) =>
              finding.locations[0]!.path === "src/independent.py",
          ).identity,
          explicit.identity,
        );
        assert.notDeepEqual(
          findings.find(
            (finding: typeof generated) =>
              finding.locations[0]!.path === "src/example.py",
          ).identity,
          explicit.identity,
        );
      }
    });
  }
}

for (const layout of ["standard", "diff"] as const) {
  for (const equivalent of ["end line", "location order"]) {
    test(`${layout}: candidate identity reuse preserves equivalent ${equivalent}`, async (t) => {
      const f = await fixture(t, layout);
      const generated = findingFor("shared-candidate");
      if (equivalent === "location order")
        generated.locations.push({ path: "src/second.py", startLine: 2 });
      const explicit = {
        ...structuredClone(generated),
        identity: { anchor: "synthetic-review-finding", instance: "original" },
        locations:
          equivalent === "end line"
            ? [{ path: "src/example.py", startLine: 1, endLine: 1 }]
            : [...generated.locations].reverse(),
      };
      await f.write({ ...f.draft({}, true), findings: [generated, explicit] });
      const saved = await readJson(f.root, "findings.json");
      for (const finding of saved.findings)
        assert.deepEqual(finding.identity, explicit.identity);
      const recovered = await recoverPublishedFindings(f);
      assert.equal(recovered.length, 1);
      assert.deepEqual(recovered[0]!.identity, explicit.identity);
    });
  }
}

test("a stronger unowned observation keeps the uniquely matched worker", async (t) => {
  const f = await fixture(t, "standard");
  const owned = findingFor("shared-candidate");
  owned.provenance.workerId = "worker-a";
  const revision = {
    ...findingFor("shared-candidate"),
    severity: { level: "high" },
  };
  await f.write({ ...f.draft({}, true), findings: [owned, revision] });

  for (const stopped of [false, "first", true] as const) {
    const findings = await recoverPublishedFindings(f, stopped);
    assert.equal(findings.length, 1);
    assert.equal(findings[0]!.severity.level, "high");
    assert.equal(findings[0]!.provenance.workerId, "worker-a");
  }
});

for (const layout of ["standard", "diff"] as const) {
  for (const owners of [
    [undefined, "worker-a"],
    ["worker-a", undefined],
    ["worker-a", "worker-b"],
    ["", "worker-a"],
    ["worker-a", ""],
    ["", ""],
    [undefined, { note: "synthetic metadata" }],
    [{ note: "synthetic metadata" }, undefined],
    [undefined, ["synthetic metadata"]],
    [["synthetic metadata"], undefined],
    ["worker-a", { note: "synthetic metadata" }],
    [["synthetic metadata"], "worker-a"],
  ]) {
    for (const separate of owners.every((owner) => typeof owner === "string")
      ? [false]
      : [false, true]) {
      test(`${layout}: optional worker ownership ${JSON.stringify(owners)} retains candidate identity, separate=${separate}`, async (t) => {
        const f = await fixture(t, layout);
        const observations = owners.map((workerId, index) => ({
          ...findingFor("shared-candidate"),
          severity: { level: index === 0 ? "low" : "high" },
          provenance: {
            ...findingFor("shared-candidate").provenance,
            ...(workerId === undefined ? {} : { workerId }),
          },
        }));
        if (separate) {
          for (const finding of observations)
            await f.write({ ...f.draft({}, true), findings: [finding] });
        } else {
          await f.write({ ...f.draft({}, true), findings: observations });
        }
        for (const stopped of [false, "first", true] as const) {
          const findings = await recoverPublishedFindings(f, stopped);
          const distinct = owners.every(
            (owner) => typeof owner === "string" && owner.length > 0,
          );
          assert.equal(findings.length, distinct ? 2 : 1);
          assert.equal(
            findings.filter((finding) => finding.severity.level === "high")
              .length,
            1,
          );
        }
      });
    }
  }
}

for (const layout of ["standard", "diff"] as const) {
  for (const owners of [
    ["worker-a", undefined, "worker-b"],
    ["worker-b", undefined, "worker-a"],
    [undefined, "worker-a", "worker-b"],
    [undefined, "worker-b", "worker-a"],
    ["worker-a", "worker-b", undefined],
    ["worker-b", "worker-a", undefined],
  ]) {
    test(`${layout}: unknown ownership does not bridge worker identities ${owners.join("/")}`, async (t) => {
      const f = await fixture(t, layout);
      await f.write({
        ...f.draft({}, true),
        findings: owners.map((workerId) => ({
          ...findingFor("shared-candidate"),
          provenance: {
            ...findingFor("shared-candidate").provenance,
            ...(workerId === undefined ? {} : { workerId }),
          },
        })),
      });
      const saved = await readJson(f.root, "findings.json");
      const identities = new Map(
        saved.findings.map(
          (finding: {
            provenance: { workerId?: string };
            identity: { anchor: string; instance?: string };
          }) => [finding.provenance.workerId, finding.identity],
        ),
      );
      assert.notDeepEqual(
        identities.get("worker-a"),
        identities.get("worker-b"),
      );
      assert.notDeepEqual(
        identities.get(undefined),
        identities.get("worker-a"),
      );
      assert.notDeepEqual(
        identities.get(undefined),
        identities.get("worker-b"),
      );
      for (const stopped of [false, "first", true] as const) {
        const findings = await recoverPublishedFindings(f, stopped);
        assert.equal(findings.length, 3);
        assert.deepEqual(
          new Set(
            findings.map((finding) =>
              Reflect.get(finding.provenance, "workerId"),
            ),
          ),
          new Set(owners),
        );
      }
    });
  }
}

for (const layout of ["standard", "diff"] as const) {
  for (const workerId of [
    { note: "synthetic metadata" },
    ["synthetic metadata"],
  ]) {
    test(`${layout}: structured metadata matches equivalent unowned finding, array=${Array.isArray(workerId)}`, async (t) => {
      const f = await fixture(t, layout);
      const stronger = {
        ...findingFor("shared-candidate"),
        severity: { level: "high" },
        provenance: {
          ...findingFor("shared-candidate").provenance,
          workerId,
        },
      };
      await f.write({
        ...f.draft({}, true),
        findings: [findingFor("shared-candidate"), stronger],
      });
      for (const stopped of [false, "first", true] as const) {
        const findings = await recoverPublishedFindings(f, stopped);
        assert.equal(findings.length, 1);
        assert.equal(findings[0]!.severity.level, "high");
        assert.deepEqual(
          Reflect.get(findings[0]!.provenance, "workerId"),
          workerId,
        );
      }
    });
  }
}

for (const layout of ["standard", "diff"] as const) {
  for (const workerId of [
    { note: "synthetic metadata" },
    ["synthetic metadata"],
  ]) {
    for (const history of [false, true]) {
      test(`${layout}: structured worker metadata remains recoverable, array=${Array.isArray(workerId)}, history=${history}`, async (t) => {
        const f = await fixture(t, layout);
        const original = {
          ...findingFor("shared-candidate"),
          provenance: {
            ...findingFor("shared-candidate").provenance,
            workerId,
          },
        };
        const finding = history
          ? {
              ...findingFor("shared-candidate"),
              severity: { level: "high" },
              provenance: {
                ...findingFor("shared-candidate").provenance,
                previousFindings: [original],
              },
            }
          : original;
        await f.write({ ...f.draft({}, true), findings: [finding] });
        for (const stopped of [false, "first", true] as const) {
          const findings = await recoverPublishedFindings(f, stopped);
          assert.equal(findings.length, 1);
          const retained = history
            ? (findings[0]!.provenance.previousFindings as FixtureFinding[])[0]!
            : findings[0]!;
          assert.deepEqual(retained.provenance.workerId, workerId);
        }
      });
    }
  }
}

for (const [time, superseded] of [
  [200, false],
  [150, false],
  [200, true],
] as const) {
  test(`deep: interrupted progress follows its terminal publication, time=${time}, superseded=${superseded}`, async (t) => {
    const f = await fixture(t, "deep");
    await f.write(f.draft({}, true));
    const checkpointRoot = path.join(f.root, "checkpoints");
    const terminal = await readdir(checkpointRoot);
    const deferred = [{ id: "pending", ...generic }];
    await interruptDraftAfterRaw(() =>
      f.write({
        ...f.draft({ deferred }),
        findings: [findingFor("later-finding")],
      }),
    );
    if (superseded) await f.write(f.draft({}, true));
    await dateDraftFiles(f.root, 200);
    await dateDraftFiles(checkpointRoot, time);
    for (const name of terminal)
      await utimes(path.join(checkpointRoot, name), 100, 100);
    await utimes(path.join(f.root, "checkpoint-head.json"), 100, 100);

    await f.write(f.draft());
    assert.deepEqual((await f.read()).deferred, superseded ? [] : deferred);
    assert.equal((await f.readComplete()) === false, !superseded);
    const { findings } = await readJson(f.root, "findings.json");
    assert.deepEqual(
      findings.map((row: FixtureFinding) => row.provenance.candidateId),
      superseded ? [] : ["later-finding"],
    );
  });
}

for (const [layout, history] of [
  ["deep", "empty"],
  ["deep", "outstanding"],
  ["deep", "tied"],
  ["standard", "empty"],
] as const) {
  test(`${layout}: retained terminal history stays ordered after ${history} progress`, async (t) => {
    const f = await fixture(t, layout);
    const stale = {
      id: "old-work",
      reason: "Earlier review",
      surfaceIds: ["old-surface"],
    };
    const surface = {
      id: "old-surface",
      label: "Earlier surface",
      disposition: "needs_follow_up",
      reason: "Review pending",
      receiptRefs: [],
    };
    await f.write({
      ...f.draft({ deferred: [stale], surfaces: [surface] }),
      findings: [findingFor("old-finding")],
    });
    const checkpointRoot = path.join(f.root, "checkpoints");
    const oldCheckpoints = new Set(await readdir(checkpointRoot));
    const current = { id: "new-work", reason: "Current review" };
    const pending = history === "outstanding" ? [current] : [];
    await f.write(f.draft({ deferred: pending }, true));
    const terminal = await f.read();
    assert.deepEqual(terminal.deferred, layout === "deep" ? pending : [stale]);
    const oldContents = new Map<string, string>();
    for (const name of await readdir(checkpointRoot)) {
      const filename = path.join(checkpointRoot, name);
      const old = oldCheckpoints.has(name);
      const time = old && history !== "tied" ? 100 : 200;
      await utimes(filename, time, time);
      if (old) oldContents.set(name, await readFile(filename, "utf8"));
    }
    for (const name of [
      "findings.json",
      "coverage.json",
      "scan-manifest.json",
      "checkpoint-head.json",
    ])
      await utimes(path.join(f.root, name), 200, 200);
    const result = await f.write({
      ...f.draft(),
      findings:
        history === "outstanding" ? [findingFor("current-finding")] : [],
    });
    const retainsOld = layout === "standard";
    const expectedDeferred = retainsOld ? [stale] : pending;
    assert.deepEqual(result.reviewState.deferred, expectedDeferred);
    assert.deepEqual(result.reviewState.surfaces, retainsOld ? [surface] : []);
    assert.deepEqual(await f.read(), result.reviewState);
    const findings = await readJson(f.root, "findings.json");
    assert.deepEqual(
      findings.findings
        .map((row: ReturnType<typeof findingFor>) => row.provenance.candidateId)
        .sort(),
      history === "outstanding"
        ? ["current-finding"]
        : retainsOld
          ? ["old-finding"]
          : [],
    );
    const manifest = await readJson(f.root, "scan-manifest.json");
    if (layout === "deep" && history === "empty")
      assert.notEqual(manifest.scan.complete, false);
    for (const [name, contents] of oldContents)
      assert.equal(
        await readFile(path.join(checkpointRoot, name), "utf8"),
        contents,
      );
  });
}

for (const layout of ["worker", "standard"] as const) {
  for (const duplicate of [false, true]) {
    for (const tied of [false, true]) {
      test(`${layout}: legacy surfaces survive interrupted terminal recovery, duplicate=${duplicate}, tied=${tied}`, async (t) => {
        const f = await fixture(t, layout);
        const surfaces = [
          {
            id: "legacy-shared",
            label: "First legacy surface",
            disposition: "needs_follow_up",
            receiptRefs: [],
          },
          {
            id: duplicate ? "legacy-shared" : "legacy-second",
            label: "Second legacy surface",
            disposition: "needs_follow_up",
            receiptRefs: [],
          },
        ];
        // Older writers accepted distinct observations with the same explicit ID.
        await saveScanDraftCheckpoint(
          f.context,
          f.draft({
            surfaces,
            deferred: [
              { id: "review", ...generic, surfaceIds: ["legacy-shared"] },
            ],
          }),
        );
        const terminalSurface = {
          id: "legacy-shared-2",
          label: "Independent terminal surface",
          disposition: "no_issue_found",
          receiptRefs: [],
        };
        // The terminal checkpoint is durable before reconciled output publication.
        await saveScanDraftCheckpoint(
          f.context,
          f.draft(
            {
              surfaces: [terminalSurface],
              resolvedDeferred: [close("review")],
            },
            true,
          ),
          false,
        );
        const checkpoints = path.join(f.root, "checkpoints");
        for (const name of await readdir(checkpoints)) {
          const checkpoint = await readJson(checkpoints, name);
          const timestamp = !tied && checkpoint.complete ? 200 : 100;
          await utimes(path.join(checkpoints, name), timestamp, timestamp);
        }
        if (layout === "worker")
          await utimes(path.join(f.root, "checkpoint-head.json"), 100, 100);
        const result = await f.write(f.draft());
        assert.equal(result.surfaceCount, 3);
        assert.deepEqual(
          result.reviewState.surfaces
            .map((surface: { label: string }) => surface.label)
            .sort(),
          [...surfaces, terminalSurface].map((surface) => surface.label).sort(),
        );
        assert.equal(
          new Set(
            result.reviewState.surfaces.map(
              (surface: { id: string }) => surface.id,
            ),
          ).size,
          3,
        );
        assert.deepEqual(
          (await f.read()).surfaces,
          result.reviewState.surfaces,
        );
        assert.deepEqual(
          (await f.write(f.draft())).reviewState.surfaces,
          result.reviewState.surfaces,
        );
      });
    }
  }
}

for (const layout of ["standard", "diff"] as const) {
  for (const firstInstance of ["first", "synthetic-review-finding"]) {
    test(`${layout}: repeated raw observations retain one identity beside explicit siblings, instance=${firstInstance}`, async (t) => {
      const f = await fixture(t, layout);
      const finding = findingFor("candidate-shared-observation");
      const explicit = [firstInstance, "second"].map((instance) => ({
        ...finding,
        identity: { anchor: "synthetic-review-finding", instance },
      }));
      const draft = {
        ...f.draft(),
        findings: [...explicit, finding, structuredClone(finding)],
      };
      await f.write(draft);
      const rows = (await readJson(f.root, "findings.json")).findings as {
        identity: { anchor: string; instance?: string };
      }[];
      assert.equal(rows.length, 3);
      assert.deepEqual(
        rows.slice(0, 2).map((row) => row.identity),
        explicit.map((row) => row.identity),
      );
      assert.equal((await recoverPublishedFindings(f, false)).length, 3);
      assert.equal(
        new Set(rows.map((row) => JSON.stringify(row.identity))).size,
        3,
      );
      await f.write(draft);
      assert.deepEqual(
        (await readJson(f.root, "findings.json")).findings.map(
          (row: { identity: unknown }) => row.identity,
        ),
        rows.map((row) => row.identity),
      );
    });
  }
}

for (const layout of ["standard", "diff"] as const) {
  for (const firstInstance of ["first", "synthetic-review-finding"]) {
    for (const unequal of [false, true]) {
      test(`${layout}: stronger raw replay keeps generated identity beside explicit siblings, instance=${firstInstance}, unequal=${unequal}`, async (t) => {
        const f = await fixture(t, layout);
        const finding = findingFor("candidate-shared-observation");
        const explicit = [firstInstance, "second"].map((instance) => ({
          ...finding,
          identity: { anchor: "synthetic-review-finding", instance },
        }));
        const draft = {
          ...f.draft(),
          findings: [...explicit, finding, structuredClone(finding)],
        };
        await f.write(draft);
        const before = (await readJson(f.root, "findings.json")).findings as {
          identity: { anchor: string; instance?: string };
        }[];
        const stronger = {
          ...draft,
          findings: [
            ...explicit,
            { ...finding, severity: { level: "high" } },
            { ...finding, severity: { level: unequal ? "critical" : "high" } },
          ],
        };
        await f.write(stronger);
        const replay = (await readJson(f.root, "findings.json")).findings as {
          identity: { anchor: string; instance?: string };
        }[];
        assert.equal(replay.length, 3, JSON.stringify({ before, replay }));
        assert.deepEqual(
          replay.map((row) => row.identity),
          before.map((row) => row.identity),
        );
        const recovered = await recoverPublishedFindings(f);
        assert.equal(recovered.length, 3);
        const generated = recovered.find(
          (row) =>
            JSON.stringify(row.identity) ===
            JSON.stringify(before[2]!.identity),
        );
        assert.equal(generated?.severity.level, unequal ? "critical" : "high");
        await f.write(stronger);
        assert.deepEqual(
          (await readJson(f.root, "findings.json")).findings.map(
            (row: { identity: unknown }) => row.identity,
          ),
          before.map((row) => row.identity),
        );
      });
    }
  }
}
