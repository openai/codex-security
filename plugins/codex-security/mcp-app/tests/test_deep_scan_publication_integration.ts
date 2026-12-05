import { fixturePython as python } from "./support/python.ts";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, test, type TestContext } from "node:test";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { buildServer } from "./build-server.ts";
import { importModule } from "./import-module.ts";
import { readJson } from "./support/json.ts";
import { readOnlyParentSandboxState } from "./sandbox-state.ts";
import { finding as sourceFinding } from "./scan-draft-fixture.ts";
import type { RunArtifactWorkbench } from "../src/artifact-context.ts";
import type {
  DeepScanRunState,
  DeepScanWorkerMutation,
} from "../src/deep-scan/types.ts";
import type {
  DeepScanPublication,
  ScanDraftInput,
} from "../src/artifact-scan-draft.ts";

type HostModule = Pick<
  typeof import("../src/deep-scan/store.ts"),
  "WorkbenchDeepScanStore"
> &
  Pick<
    typeof import("../src/deep-scan/coordinator.ts"),
    "DeepScanCoordinator"
  > &
  Pick<
    typeof import("../src/artifact-context.ts"),
    "createScanArtifactContext"
  > &
  Pick<
    typeof import("../src/artifact-scan-draft.ts"),
    | "recordCodexSecurityScanDraftViaWorkbench"
    | "recordCodexSecurityWorkerScanDraft"
  >;
type ToolResult = Awaited<ReturnType<Client["callTool"]>>;
interface FixturePaths {
  target?: string;
  scanRoot?: string;
  deepConfig?: string;
}
type Scenario = readonly [
  label: string,
  offsets: readonly [number, number],
  ids: readonly [string, string],
  paths?: FixturePaths,
  recoveryOnly?: boolean,
  reducerLabels?: readonly [string, string],
];
type PublicationFixture = Awaited<ReturnType<typeof createFixture>>;

const execFileAsync = promisify(execFile);
const testsRoot = path.dirname(fileURLToPath(import.meta.url));
const mcpAppRoot = path.resolve(testsRoot, "..");
const pluginRoot = path.resolve(mcpAppRoot, "..");
const workbenchPath = path.join(pluginRoot, "scripts", "workbench_db.py");
const owner = "publication-test-owner";
const reviewState: ScanDraftInput["reviewState"] = {
  surfaces: [],
  explicitExclusions: [],
  deferred: [],
};
const highId = "ffffffff-ffff-4fff-8fff-ffffffffffff";
const lowId = "00000000-0000-4000-8000-000000000001";
const bundleRoot = await mkdtemp(
  path.join(tmpdir(), "deep-publication-bundle-"),
);
after(() => rm(bundleRoot, { recursive: true, force: true }));
const serverPath = path.join(bundleRoot, "server.cjs");
await buildServer(serverPath, {
  define: {
    __dirname: JSON.stringify(mcpAppRoot),
    "import.meta.url": "__filename",
  },
  target: "node20",
});
const host = (await importModule({
  stdin: {
    contents: [
      'export { WorkbenchDeepScanStore } from "./src/deep-scan/store.ts";',
      'export { DeepScanCoordinator } from "./src/deep-scan/coordinator.ts";',
      'export { createScanArtifactContext } from "./src/artifact-context.ts";',
      'export { recordCodexSecurityScanDraftViaWorkbench, recordCodexSecurityWorkerScanDraft } from "./src/artifact-scan-draft.ts";',
    ].join("\n"),
    resolveDir: mcpAppRoot,
  },
  loader: { ".md": "text" },
})) as HostModule;
const {
  WorkbenchDeepScanStore,
  DeepScanCoordinator,
  createScanArtifactContext,
  recordCodexSecurityScanDraftViaWorkbench,
  recordCodexSecurityWorkerScanDraft,
} = host;

test("three Standard scans publish two distinct findings with their original evidence", async (t) => {
  const { run, store, completeScan, runWorkbench, call } = await createFixture(
    t,
    {
      deepConfig:
        "[deep_scan]\nworkers = 1\nstop_after_no_new = 1\nmax_discovery_runs = 3\n",
    },
  );
  const { run: claimed } = await store.claimCoordinator({
    scanId: run.scanId,
    threadId: owner,
  });
  const context = await createScanArtifactContext(run.scanId, runWorkbench, {
    requireRunning: true,
  });
  const readFeed = (afterCursor = 0) =>
    call(
      "list_codex_security_finding_updates",
      { scanId: run.scanId, afterCursor },
      { "openai/threadId": "independent-publication-reader" },
    );
  function feedPage(result: ToolResult) {
    assertSuccess(result);
    return result.structuredContent as {
      status: string;
      nextCursor: number;
      updates: { kind: string; findingId: string; title: string }[];
    };
  }
  const workerReads: ToolResult[] = [];
  const coordinator = new DeepScanCoordinator({
    run: claimed,
    store,
    pluginRoot,
    executor: {
      async run(request) {
        const label = path.basename(path.dirname(request.workingDirectory));
        const sink =
          label === "discovery-0002"
            ? "response.write(account)"
            : "response.write(tenant)";
        const finding = sourceFinding("query", "fixture.py");
        await recordCodexSecurityWorkerScanDraft(
          {
            ...request.artifactContext!,
            repoRoot: run.targetPath,
            scanId: run.scanId,
          },
          {
            scanId: run.scanId,
            findings: [
              {
                ...finding,
                identity: undefined,
                provenance: {
                  ...finding.provenance,
                  candidateId: "worker-local-id",
                },
                title: sink,
                codeEvidence: [
                  {
                    id: "sink",
                    label: "Output",
                    explanation: "Unescaped response",
                    path: "fixture.py",
                    startLine: 1,
                    code: sink,
                  },
                ],
              },
            ],
            reviewState,
          },
        );
        // The worker has written its result. Only earlier iterations have committed.
        workerReads.push(await readFeed());
        return {};
      },
    },
    onComplete: async (draft, signal, publication) => {
      await recordCodexSecurityScanDraftViaWorkbench(
        context,
        draft,
        runWorkbench,
        signal,
        publication,
      );
    },
  });
  coordinator.start();
  const terminal = await coordinator.wait(undefined, 30_000);
  assert.equal(terminal?.status, "succeeded");
  assert.equal(terminal.dispatchedCount, 3);
  const duringDiscovery = workerReads.map(feedPage);
  assert.deepEqual(
    duringDiscovery.map((page) => [
      page.status,
      page.updates.filter((u) => u.kind === "reviewed").map((u) => u.title),
    ]),
    [
      ["running", []],
      ["running", ["response.write(tenant)"]],
      ["running", ["response.write(tenant)", "response.write(account)"]],
    ],
  );
  assertSuccess(await completeScan());
  const saved = JSON.parse(
    (await snapshot(run)).files["findings.json"]!,
  ).findings;
  assert.deepEqual(
    saved.map(
      (f: { provenance: { sourceFindingIds: string[] } }) =>
        f.provenance.sourceFindingIds.length,
    ),
    [2, 1],
  );
  const expectedIds = saved
    .map((f: { findingId: string }) => f.findingId)
    .sort();
  const reviewed = duringDiscovery[2].updates.filter(
    (u) => u.kind === "reviewed",
  );
  assert.deepEqual(reviewed.map((u) => u.findingId).sort(), expectedIds);
  const terminalFeed = feedPage(await readFeed(duringDiscovery[2].nextCursor));
  assert.equal(terminalFeed.status, "complete");
  const finals = terminalFeed.updates.filter((u) => u.kind === "finalized");
  assert.deepEqual(finals.map((u) => u.findingId).sort(), expectedIds);
  assert.deepEqual(
    feedPage(await readFeed(terminalFeed.nextCursor)).updates,
    [],
  );
});

test("public partial drafts retain checkpoints after coordinator adoption", async (t) => {
  const fixture = await createFixture(t);
  const { run, store, runWorkbench } = fixture;
  assertSuccess(await fixture.recordDraft(partial(run, "generation-one")));
  const first = await checkpoints(run);
  // Main retains the submitted checkpoint and normalized parent snapshot.
  assert.equal(Object.keys(first).length, 2);
  const claim = await store.claimCoordinator({
    scanId: run.scanId,
    threadId: owner,
  });
  assert.equal(claim.acquired, true);
  assert.equal(claim.run.coordinatorGeneration, 2);

  assertSuccess(await fixture.recordDraft(partial(run, "generation-two")));
  const retained = await checkpoints(run);
  assert.equal(Object.keys(retained).length, 4);
  for (const [name, bytes] of Object.entries(first))
    assert.equal(retained[name], bytes);
  assert.deepEqual(
    new Set(
      Object.values(retained).flatMap((bytes) =>
        JSON.parse(bytes).reviewState.deferred.map(
          (item: { candidateId: string }) => item.candidateId,
        ),
      ),
    ),
    new Set(["generation-one", "generation-two"]),
  );

  const before = await snapshot(run);
  assertToolError(
    await fixture.recordDraft({
      ...partial(run, "unfenced-final"),
      complete: true,
    }),
    /current coordinator lease/,
  );
  const writeDraft = await openDraftWriter(run.scanId, runWorkbench);
  await assert.rejects(
    writeDraft(partial(run, "stale-generation"), runWorkbench, undefined, {
      coordinatorGeneration: 1,
      resultPath: null,
    }),
    /newer generation/,
  );
  assertToolError(await fixture.completeScan(), /deep/i);
  assert.deepEqual(await snapshot(run), before);
  assert.deepEqual(await readdir(path.join(run.scanDir, "drafts")), []);
});

const scenarios: Scenario[] = [
  ["increasing timestamps", [1, 2], [highId, lowId]],
  ["equal timestamps and descending UUIDs", [1, 1], [highId, lowId]],
  ["decreasing timestamps", [2, 1], [lowId, highId]],
  ["equal timestamps and ascending UUIDs", [1, 1], [lowId, highId]],
  [
    "legacy reducer label",
    [1, 1],
    [highId, lowId],
    undefined,
    false,
    ["dedup-0002-legacy", "dedup-0001"],
  ],
  [
    "large reducer sequence",
    [1, 1],
    [highId, lowId],
    undefined,
    false,
    ["dedup-9007199254740992", "dedup-9007199254740993"],
  ],
  [
    "scan root collision, live publication",
    [1, 1],
    [highId, lowId],
    { scanRoot: "dedup-123/scans" },
  ],
  [
    "scan root collision, recovery",
    [1, 1],
    [highId, lowId],
    { scanRoot: "dedup-123/scans" },
    true,
  ],
  [
    "target name collision, live publication",
    [1, 1],
    [highId, lowId],
    { target: "dedup-456-target" },
  ],
  [
    "target name collision, recovery",
    [1, 1],
    [highId, lowId],
    { target: "dedup-456-target" },
    true,
  ],
];
for (const [
  label,
  offsets,
  ids,
  paths,
  recoveryOnly,
  reducerLabels,
] of scenarios) {
  test(`selected reducer survives recovery and public completion: ${label}`, async (t) => {
    const fixture = await createFixture(t, paths);
    const { run, store, runWorkbench, instant } = fixture;
    assertSuccess(
      await fixture.recordDraft(partial(run, "parent-checkpoint-only")),
    );
    const parentCheckpoints = await checkpoints(run);
    assert.equal(Object.keys(parentCheckpoints).length, 2);
    const claimed = await store.claimCoordinator({
      scanId: run.scanId,
      threadId: owner,
    });
    assert.equal(claimed.run.coordinatorGeneration, 2);
    assert.equal(claimed.run.config.stopAfterNoNew, 4);
    const results = await commitReducers(fixture, offsets, ids, reducerLabels);
    const persisted = await store.get(run.scanId, owner);
    assert.equal(persisted.noNewStreak, 4);
    assert.ok(persisted.persistedWorkers);
    assert.deepEqual(
      persisted.persistedWorkers
        .filter((worker) => worker.kind === "discovery")
        .map((worker) => worker.mergeState),
      Array(4).fill("merged"),
    );
    const writeDraft = await openDraftWriter(run.scanId, runWorkbench);
    const publish = async (index: number, coordinatorGeneration = 2) =>
      writeDraft(
        {
          ...JSON.parse(await readFile(results[index], "utf8")),
          reviewState,
        },
        runWorkbench,
        undefined,
        { coordinatorGeneration, resultPath: results[index] },
      );

    if (!recoveryOnly) {
      await publish(1);
      const selected = await snapshot(run);
      await assert.rejects(publish(0), /superseded publication selection/);
      await assert.rejects(publish(1, 1), /newer generation/);
      assert.deepEqual(await snapshot(run), selected);
    }

    const publications: DeepScanPublication[] = [];
    const coordinator = new DeepScanCoordinator({
      run: persisted,
      store,
      pluginRoot,
      executor: {
        run() {
          throw new Error("Recovery must reuse the committed workers.");
        },
      },
      clock: { now: () => Date.parse(instant), sleep: async () => {} },
      onComplete: async (draft, signal, publication) => {
        publications.push(publication);
        await writeDraft(draft, runWorkbench, signal, publication);
        await assertInterleavedProgressRetained(fixture);
      },
    });
    coordinator.start();
    const terminal = await coordinator.wait(undefined, 30_000);
    assert.equal(
      terminal?.status,
      "succeeded",
      terminal?.error ?? "Coordinator did not succeed",
    );
    assert.deepEqual(publications, [
      { coordinatorGeneration: 2, resultPath: results[1] },
    ]);

    const beforeCompletion = await snapshot(run);
    const lateDraft = partial(run, "late-parent-checkpoint");
    assertToolError(await fixture.recordDraft(lateDraft));
    assert.deepEqual(await snapshot(run), beforeCompletion);
    assertSuccess(await fixture.completeScan());
    const sealed = await snapshot(run);
    const manifest = JSON.parse(sealed.files["scan-manifest.json"]);
    assert.equal(
      manifest.scan.threatModel.summary,
      reducerLabels?.[1] ?? "dedup-0002",
    );
    assert.ok(manifest.scan.artifacts.length);
    assert.deepEqual(JSON.parse(sealed.files["findings.json"]).findings, []);
    assert.equal(manifest.scan.status, "completed");
    assert.equal(sealed.files["coverage.json"], undefined);
    assert.ok(sealed.files["report.md"]);
    for (const [name, bytes] of Object.entries(parentCheckpoints)) {
      assert.equal(
        sealed.checkpoints[name],
        bytes,
        "completion retains the immutable parent checkpoint",
      );
    }
    assert.deepEqual(sealed.checkpoints, beforeCompletion.checkpoints);
    assertSuccess(await fixture.completeScan());
    assert.deepEqual(
      await snapshot(run),
      sealed,
      "completion replay is byte-stable",
    );
    assertToolError(await fixture.recordDraft(lateDraft));
    assert.deepEqual(
      await snapshot(run),
      sealed,
      "late writes cannot replace sealed results",
    );
  });
}

for (const [claimed, outputFailure] of [
  [false, false],
  [false, true],
  [true, false],
  [true, true],
]) {
  test(`legacy discovery parent with claimed=${claimed} ${outputFailure ? "retains failure after an output write error" : "retains progress before first completion"}`, async (t) => {
    const fixture = await createFixture(t);
    const { run, store, runWorkbench } = fixture;
    if (claimed) {
      const claim = await store.claimCoordinator({
        scanId: run.scanId,
        threadId: owner,
      });
      assert.equal(claim.acquired, true);
      assert.equal(claim.run.coordinatorGeneration, 2);
    }
    await commitReducers(fixture, [1, 2], [highId, lowId]);
    const discovery = path.join(run.scanDir, "artifacts", "02_discovery");
    await mkdir(discovery, { recursive: true });
    await writeFile(path.join(discovery, "in_scope_files.txt"), "fixture.py\n");
    await writeFile(path.join(discovery, "candidate_ledger.jsonl"), "");
    const manifestPath = path.join(run.scanDir, "coordinator-manifest.json");
    await writeFile(manifestPath, "{}\n");
    const terminal = await store.finish({
      scanId: run.scanId,
      reason: "saturated",
      manifestPath,
      omittedWorkerIds: [],
    });
    assert.equal(terminal.status, "succeeded");
    assert.equal(terminal.coordinatorGeneration, claimed ? 2 : 1);
    assert.equal(terminal.manifestPath, manifestPath);
    if (!outputFailure) {
      assertSuccess(await fixture.recordDraft(partial(run, "legacy-progress")));
      const progress = await checkpoints(run);
      assert.ok(Object.keys(progress).length > 0);
      assertToolError(await fixture.completeScan(), /incomplete/);
      assert.deepEqual(await checkpoints(run), progress);
    }
    assertSuccess(
      await fixture.recordDraft({
        scanId: run.scanId,
        complete: true,
        findings: [],
        reviewState,
      }),
    );
    if (outputFailure) {
      const report = path.join(run.scanDir, "report.html");
      await mkdir(report);
      assertToolError(await fixture.completeScan(), /report\.html/);
      await rm(report, { recursive: true });
      const context = await runWorkbench(["get-scan", "--scan-id", run.scanId]);
      assert.equal(
        (context.scan as { progress: { status: string } }).progress.status,
        "failed",
      );
      const interrupted = await snapshot(run);
      assertToolError(
        await fixture.recordDraft({
          ...partial(run, "late-legacy-draft"),
          complete: true,
          threatModel: { summary: "Late replacement" },
        }),
      );
      assert.deepEqual(await snapshot(run), interrupted);
      assertToolError(await fixture.completeScan(), /running/);
    } else {
      assertSuccess(await fixture.completeScan());
    }
  });
}

test("legacy terminal aggregate rejects late public drafts with both complete flags", async (t) => {
  const fixture = await createFixture(t);
  const { run, store, runWorkbench } = fixture;
  await commitReducers(fixture, [1, 2], [highId, lowId]);
  const writeDraft = await openDraftWriter(run.scanId, runWorkbench);
  const draft: ScanDraftInput = {
    scanId: run.scanId,
    complete: true,
    findings: [],
    reviewState,
    threatModel: { summary: "Selected aggregate" },
  };
  await assert.rejects(
    writeDraft(draft, async (args) => {
      await runWorkbench(args);
      throw new Error("Synthetic lost publication response");
    }),
    /lost publication response/,
  );
  const published = await snapshot(run);
  await writeDraft(draft, runWorkbench);
  assert.deepEqual(await snapshot(run), published);
  await assertInterleavedProgressRetained(fixture);
  const terminal = await store.finish({
    scanId: run.scanId,
    reason: "saturated",
    manifestPath: path.join(run.scanDir, "scan-manifest.json"),
    omittedWorkerIds: [],
  });
  assert.equal(terminal.status, "succeeded");
  assert.equal(terminal.coordinatorGeneration, 1);
  const report = path.join(run.scanDir, "report.html");
  await mkdir(report);
  assertToolError(await fixture.completeScan(), /report\.html/);
  await rm(report, { recursive: true });
  const interrupted = await snapshot(run);
  for (const complete of [false, true]) {
    assertToolError(
      await fixture.recordDraft({
        ...partial(run, "late-progress"),
        complete,
        threatModel: { summary: "Late replacement" },
      }),
      /terminal|publication/,
    );
    assert.deepEqual(await snapshot(run), interrupted);
  }
  assertSuccess(await fixture.completeScan());
  const completed = await snapshot(run);
  assert.deepEqual(
    JSON.parse(completed.files["scan-manifest.json"]).scan.review,
    JSON.parse(interrupted.files["scan-manifest.json"]).scan.review,
  );
  assert.equal(
    JSON.parse(completed.files["scan-manifest.json"]).scan.threatModel.summary,
    "Selected aggregate",
  );
  assert.deepEqual(completed.checkpoints, interrupted.checkpoints);
});

for (const claimed of [false, true]) {
  test(`partial drafts retain a capped publication with claimed=${claimed}`, async (t) => {
    const fixture = await createFixture(t);
    const { run, store, runWorkbench, instant } = fixture;
    const selectedRun = claimed
      ? (await store.claimCoordinator({ scanId: run.scanId, threadId: owner }))
          .run
      : run;
    const writeDraft = await openDraftWriter(run.scanId, runWorkbench);
    const elapsedSeconds = ((run.config.maxTimeHours ?? 1) + 1) * 3_600;
    fixture.setTime(elapsedSeconds);
    const deadline = Date.parse(instant) + elapsedSeconds * 1_000;
    const coordinator = new DeepScanCoordinator({
      run: selectedRun,
      store,
      pluginRoot,
      executor: {
        run() {
          throw new Error("Expired coordinator must not start a worker.");
        },
      },
      clock: { now: () => deadline, sleep: async () => {} },
      onComplete: async (draft, signal, publication) => {
        await writeDraft(
          draft,
          runWorkbench,
          signal,
          claimed ? publication : undefined,
        );
        await assertInterleavedProgressRetained(fixture);
      },
    });
    coordinator.start();
    const terminal = await coordinator.wait(undefined, 30_000);
    assert.equal(
      terminal?.status,
      "succeeded",
      terminal?.error ?? "Coordinator did not succeed",
    );
    assert.equal(terminal?.terminalReason, "capped");

    const report = path.join(run.scanDir, "report.html");
    await mkdir(report);
    assertToolError(await fixture.completeScan(), /report\.html/);
    await rm(report, { recursive: true });
    const interrupted = await snapshot(run);

    assertToolError(
      await fixture.recordDraft(partial(run, "late-progress")),
      /coordinator lease|terminal/,
    );
    assert.deepEqual(await snapshot(run), interrupted);
    assertSuccess(await fixture.completeScan());
    const completed = await snapshot(run);
    assert.ok(
      JSON.parse(completed.files["scan-manifest.json"]).scan.artifacts.length,
    );
    assert.deepEqual(
      JSON.parse(completed.files["scan-manifest.json"]).scan.review,
      JSON.parse(interrupted.files["scan-manifest.json"]).scan.review,
    );
    assert.deepEqual(completed.checkpoints, interrupted.checkpoints);
    assert.equal((await store.get(run.scanId, owner)).terminalReason, "capped");
    const joined = await fixture.call(
      "start_codex_security_deep_scan",
      { scanId: run.scanId },
      {
        "codex/sandbox-state-meta": readOnlyParentSandboxState(run.targetPath),
      },
    );
    assertSuccess(joined);
    const receipt = joined.structuredContent as Record<string, unknown>;
    assert.equal(receipt.completedAudits, 0);
    assert.equal(receipt.terminalReason, "capped");
    assert.match(
      String(receipt.instructions),
      /deadline.*before any Standard scan completed/i,
    );
  });
}

for (const status of ["failed", "interrupted"] as const) {
  test(`selected publication retains ${status} and exact failure replay`, async (t) => {
    const { run, store, runWorkbench } = await createFixture(t);
    await store.claimCoordinator({ scanId: run.scanId, threadId: owner });
    const writeDraft = await openDraftWriter(run.scanId, runWorkbench);
    const draft: ScanDraftInput = {
      scanId: run.scanId,
      findings: [],
      reviewState,
    };
    const publication = { coordinatorGeneration: 2, resultPath: null };
    await assert.rejects(
      writeDraft(
        draft,
        async (args) => {
          await runWorkbench(args);
          throw new Error("Synthetic lost publication response");
        },
        undefined,
        publication,
      ),
      /lost publication response/,
    );
    await writeDraft(draft, runWorkbench, undefined, publication);
    const message = "Synthetic failure after publication";
    const failed = await store.fail(run.scanId, message, status);
    assert.equal(failed.status, status);
    assert.equal(
      failed.manifestPath,
      path.join(run.scanDir, "scan-manifest.json"),
    );
    assert.deepEqual(await store.fail(run.scanId, message, status), failed);
    await assert.rejects(
      store.fail(run.scanId, message + " changed", status),
      /immutable/,
    );
    const differentManifest = path.join(run.scanDir, "different-manifest.json");
    await writeFile(differentManifest, "{}\n");
    await assert.rejects(
      store.fail(run.scanId, message, status, differentManifest),
      /immutable/,
    );
  });
}

async function assertInterleavedProgressRetained(fixture: PublicationFixture) {
  const { run } = fixture;
  const before = await snapshot(run);
  const progress = {
    scanId: run.scanId,
    complete: false,
    findings: [],
    reviewState: {
      ...reviewState,
      deferred: [
        {
          id: "interleaved-progress",
          candidateId: "interleaved-progress",
          reason: "Synthetic review remains pending.",
          paths: ["fixture.py"],
        },
      ],
    },
    threatModel: { summary: "Unselected progress model" },
  };
  assertSuccess(await fixture.recordDraft(progress));
  const after = await snapshot(run);
  assert.deepEqual(after.files, before.files);
  for (const [name, contents] of Object.entries(before.checkpoints))
    assert.equal(after.checkpoints[name], contents);
  const added = Object.keys(after.checkpoints).filter(
    (name) => !(name in before.checkpoints),
  );
  assert.equal(added.length, 1);
  const { publication, ...checkpoint } = JSON.parse(
    after.checkpoints[added[0]],
  );
  assert.deepEqual(checkpoint, progress);
  const previousHead = JSON.parse(before.files["checkpoint-head.json"]);
  assert.deepEqual(publication, {
    previousCheckpoint: previousHead.checkpoint ?? null,
    previousInputCheckpoint: previousHead.inputCheckpoint ?? null,
  });
}

async function createFixture(t: TestContext, paths: FixturePaths = {}) {
  const root = await mkdtemp(path.join(tmpdir(), "deep-publication-"));
  const client = new Client({
    name: "publication-integration",
    version: "1.0.0",
  });
  t.after(async () => {
    await client.close();
    await rm(root, { recursive: true, force: true });
  });
  const targetPath = path.join(root, paths.target ?? "target");
  await mkdir(targetPath);
  await writeFile(
    path.join(targetPath, "fixture.py"),
    "# Synthetic publication fixture\n",
  );
  const environment: Record<string, string> = Object.fromEntries(
    Object.entries({
      ...process.env,
      CODEX_HOME: path.join(root, "home"),
      CODEX_SECURITY_STATE_DIR: path.join(root, "state"),
      CODEX_SECURITY_SCAN_ROOT: path.join(root, paths.scanRoot ?? "scans"),
    }).filter((entry): entry is [string, string] => entry[1] !== undefined),
  );
  delete environment.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH;
  if (paths.deepConfig) {
    const configDir = path.join(environment.CODEX_HOME, "codex-security");
    await mkdir(configDir, { recursive: true });
    await writeFile(path.join(configDir, "config.toml"), paths.deepConfig);
  }
  const instant = new Date().toISOString();
  let now = instant;
  const runWorkbench: RunArtifactWorkbench = async (args, input) => {
    const child = execFileAsync(
      python,
      [path.join(testsRoot, "clock_workbench.py"), workbenchPath, ...args],
      {
        cwd: pluginRoot,
        env: { ...environment, TEST_WORKBENCH_NOW: now },
        timeout: 30_000,
        maxBuffer: 4 * 1024 * 1024,
      },
    );
    assert.ok(child.child.stdin);
    child.child.stdin.end(input);
    return JSON.parse((await child).stdout) as Record<string, unknown>;
  };
  const store = new WorkbenchDeepScanStore(runWorkbench);
  const run = await store.begin({
    targetPath,
    scope: ".",
    threadId: owner,
    scanRoot: environment.CODEX_SECURITY_SCAN_ROOT,
  });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [serverPath, "--stdio"],
    cwd: mcpAppRoot,
    env: environment,
    stderr: "pipe",
  });
  if (transport.stderr instanceof Readable) transport.stderr.resume();
  let connected: Promise<void> | undefined;
  async function call(
    name: string,
    args: Record<string, unknown> | ScanDraftInput,
    meta = {},
  ) {
    await (connected ??= client.connect(transport));
    return client.callTool({
      name,
      arguments: { ...args },
      _meta: { "openai/threadId": owner, ...meta },
    });
  }
  return {
    run,
    store,
    runWorkbench,
    instant,
    environment,
    setTime(offset: number) {
      now = new Date(Date.parse(instant) + offset * 1_000).toISOString();
      return now;
    },
    call,
    recordDraft: (draft: ScanDraftInput | Record<string, unknown>) =>
      call("record_codex_security_scan_draft", draft),
    completeScan: () =>
      call("complete_codex_security_scan", { scanId: run.scanId }),
  };
}

async function openDraftWriter(scanId: string, runner: RunArtifactWorkbench) {
  const context = await createScanArtifactContext(scanId, runner, {
    requireRunning: true,
  });
  return recordCodexSecurityScanDraftViaWorkbench.bind(undefined, context);
}

async function commitReducers(
  fixture: PublicationFixture,
  offsets: readonly [number, number],
  ids: readonly [string, string],
  reducerLabels?: readonly [string, string],
) {
  const { run, store } = fixture;
  const results = [];
  for (let batch = 0; batch < 2; batch++) {
    const workerIds = [];
    for (let index = batch * 2 + 1; index <= batch * 2 + 2; index++) {
      const id = `10000000-0000-4000-8000-${String(index).padStart(12, "0")}`;
      const label = `discovery-${String(index).padStart(4, "0")}`;
      const artifact = await workerArtifact(run, "workers", label);
      const update: DeepScanWorkerMutation = {
        id,
        scanId: run.scanId,
        kind: "discovery",
        status: "running",
        attempt: 1,
        threadId: `session-${label}`,
        ...artifact,
      };
      await store.updateWorker(update);
      const resultManifestPath = path.join(artifact.artifactDir, "result.json");
      await writeFile(
        resultManifestPath,
        JSON.stringify({ scanId: run.scanId, findings: [], reviewState }),
      );
      await store.updateWorker({
        ...update,
        status: "succeeded",
        resultManifestPath,
      });
      workerIds.push(id);
    }
    const label =
      reducerLabels?.[batch] ?? `dedup-${String(batch + 1).padStart(4, "0")}`;
    const artifact = await workerArtifact(run, "dedup", label);
    const id = ids[batch];
    const resultManifestPath = path.join(artifact.artifactDir, "result.json");
    await writeFile(
      resultManifestPath,
      JSON.stringify({
        scanId: run.scanId,
        findings: [],
        threatModel: { summary: label },
      }),
    );
    fixture.setTime(offsets[batch]);
    await store.recordIteration({
      id,
      scanId: run.scanId,
      workerIds,
      resultPath: resultManifestPath,
      noNewStreak: (batch + 1) * workerIds.length,
      consecutiveErrors: 0,
    });
    fixture.setTime(0);
    results.push(resultManifestPath);
  }
  return results;
}

async function workerArtifact(
  run: DeepScanRunState,
  kind: "workers" | "dedup",
  label: string,
) {
  const artifactDir = path.join(
    run.scanDir,
    "artifacts",
    "deep_discovery",
    kind,
    label,
    ...(kind === "workers" ? ["output"] : []),
  );
  const promptPath = path.join(
    kind === "workers" ? path.dirname(artifactDir) : artifactDir,
    "prompt.md",
  );
  await mkdir(artifactDir, { recursive: true });
  await writeFile(promptPath, `Synthetic ${label}\n`);
  return { artifactDir, promptPath };
}

function partial(run: DeepScanRunState, candidateId: string): ScanDraftInput {
  return {
    scanId: run.scanId,
    complete: false,
    findings: [],
    reviewState: {
      ...reviewState,
      deferred: [
        {
          candidateId,
          reason: "Synthetic review remains pending.",
          paths: ["fixture.py"],
        },
      ],
    },
  };
}

async function checkpoints(run: DeepScanRunState) {
  const directory = path.join(run.scanDir, "checkpoints");
  const files: Record<string, string> = {};
  for (const name of await readdir(directory))
    files[name] = await readFile(path.join(directory, name), "utf8");
  return files;
}

async function snapshot(run: DeepScanRunState) {
  const files: Record<string, string> = {};
  for (const name of [
    "scan-manifest.json",
    "findings.json",
    "coverage.json",
    "report.md",
    "checkpoint-head.json",
    "threatmodel.md",
  ]) {
    try {
      files[name] = await readFile(path.join(run.scanDir, name), "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
  }
  return { files, checkpoints: await checkpoints(run) };
}

function assertSuccess(result: ToolResult) {
  assert.notEqual(result.isError, true, JSON.stringify(result));
}

function assertToolError(result: ToolResult, pattern?: RegExp) {
  assert.equal(result.isError, true, JSON.stringify(result));
  if (pattern) assert.match(JSON.stringify(result), pattern);
}

async function publicationFixture(
  t: TestContext,
  workflow = "deep-scan-mcp/v1",
) {
  const fixture = await createFixture(t);
  const { run, store, runWorkbench, environment } = fixture;
  const database = path.join(
    environment.CODEX_SECURITY_STATE_DIR,
    "workbench.sqlite3",
  );
  const sql = async (script: string, ...args: string[]) =>
    (
      await execFileAsync(
        python,
        ["-c", script, database, run.scanId, ...args],
        { env: environment },
      )
    ).stdout;
  await sql(
    `import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as c:
    c.execute("UPDATE deep_scan_runs SET workflow_version = ? WHERE scan_id = ?", (sys.argv[3], sys.argv[2]))
`,
    workflow,
  );
  const claim = await store.claimCoordinator({
    scanId: run.scanId,
    threadId: owner,
  });
  assert.equal(claim.run.coordinatorGeneration, 2);
  const results = await commitReducers(fixture, [1, 2], [highId, lowId]);
  await mkdir(path.join(run.scanDir, "checkpoints"), { recursive: true });
  const draft: ScanDraftInput = {
    ...JSON.parse(await readFile(results[1], "utf8")),
    reviewState,
  };
  const writeDraft = await openDraftWriter(run.scanId, runWorkbench);
  return {
    ...fixture,
    sql,
    results,
    draft,
    publish: (runner = runWorkbench) =>
      writeDraft(draft, runner, undefined, {
        coordinatorGeneration: 2,
        resultPath: results[1],
      }),
    workers: async (): Promise<PublicationWorkers> =>
      JSON.parse(
        await sql(`import json, sqlite3, sys
c = sqlite3.connect(sys.argv[1]); c.row_factory = sqlite3.Row
print(json.dumps({
    "workflow": c.execute("SELECT workflow_version FROM deep_scan_runs WHERE scan_id = ?", (sys.argv[2],)).fetchone()[0],
    "owner": dict(c.execute("SELECT workspace_id, deep_scan_owner_thread_id, continuation_thread_id, handoff_claim_token FROM scans WHERE id = ?", (sys.argv[2],)).fetchone()),
    "workers": [dict(r) for r in c.execute("SELECT * FROM deep_scan_workers WHERE scan_id = ? ORDER BY id", (sys.argv[2],))],
    "inputs": [dict(r) for r in c.execute("SELECT * FROM deep_scan_dedup_inputs WHERE dedup_worker_id IN (SELECT id FROM deep_scan_workers WHERE scan_id = ?) ORDER BY dedup_worker_id, discovery_worker_id", (sys.argv[2],))],
}))`),
      ),
  };
}

type AcceptedPublicationFixture = Awaited<
  ReturnType<typeof publicationFixture>
>;
interface PublicationPaths {
  draftPath: string;
  checkpointPath: string;
}
interface PublicationRequest {
  args: string[];
  input?: string | Buffer;
  draft: string;
  checkpoint: string;
}
interface PublicationHooks {
  before?: (attempt: number, paths: PublicationPaths) => void | Promise<void>;
  after?: (attempt: number, paths: PublicationPaths) => void | Promise<void>;
}
interface PublicationWorkers {
  workflow: string;
  owner: {
    workspace_id: string | null;
    deep_scan_owner_thread_id: string | null;
    continuation_thread_id: string | null;
    handoff_claim_token: string | null;
  };
  workers: Record<string, unknown>[];
  inputs: Record<string, unknown>[];
}
function publicationRunner(
  fixture: AcceptedPublicationFixture,
  { before, after }: PublicationHooks = {},
) {
  const requests: PublicationRequest[] = [];
  let writes = 0;
  const run: RunArtifactWorkbench = async (args, input) => {
    if (args[0] !== "write-scan-draft")
      return fixture.runWorkbench(args, input);
    const draftPath = args[args.indexOf("--draft-path") + 1];
    const checkpointPath = args[args.indexOf("--checkpoint-path") + 1];
    requests.push({
      args: [...args],
      input,
      draft: await readFile(draftPath, "utf8"),
      checkpoint: await readFile(checkpointPath, "utf8"),
    });
    await before?.(requests.length, { draftPath, checkpointPath });
    const result = await fixture.runWorkbench(args, input);
    writes++;
    await after?.(requests.length, { draftPath, checkpointPath });
    return result;
  };
  return { run, requests, writes: () => writes };
}

for (const workflow of ["deep-scan-mcp/v1", "deep-security-scan/v1"]) {
  for (const [loseResponse, receiptIoFailure] of [
    [false, false],
    [true, false],
    [false, true],
  ] as const) {
    test(`${workflow} finishes accepted publication (lost=${loseResponse}, receipt I/O failure=${receiptIoFailure})`, async (t) => {
      const f = await publicationFixture(t, workflow);
      if (receiptIoFailure)
        f.environment.TEST_WORKBENCH_RECEIPT_IO_FAILURE = "1";
      const before = await f.workers();
      const expectedReviews = before.workers
        .filter(
          (worker) =>
            worker.kind === "discovery" && worker.status === "succeeded",
        )
        .map((worker) => ({ workerId: worker.id, attempt: worker.attempt }));
      assert.equal(expectedReviews.length, 4);
      const expectedDraft = {
        ...f.draft,
        reviewState: { ...f.draft.reviewState, reviews: expectedReviews },
      };
      const sources = await Promise.all(
        f.results.map((file) => readFile(file)),
      );
      let accepted: Awaited<ReturnType<typeof snapshot>> | undefined;
      const runner = publicationRunner(f, {
        after: async (attempt, { draftPath }) => {
          if (attempt === 1) accepted = await snapshot(f.run);
          else assert.deepEqual(await snapshot(f.run), accepted);
          if (receiptIoFailure) {
            await assert.rejects(
              readFile(draftPath.replace(/\.json$/, ".accepted.json")),
              { code: "ENOENT" },
            );
          }
          if (loseResponse && attempt === 1) {
            f.setTime(10);
            throw new Error("Synthetic accepted publication response loss");
          }
        },
      });
      let publications = 0;
      const coordinator = new DeepScanCoordinator({
        run: await f.store.get(f.run.scanId, owner),
        store: f.store,
        pluginRoot,
        executor: {
          run() {
            assert.fail("Publication recovery cannot dispatch workers");
          },
        },
        clock: { now: () => Date.parse(f.instant), sleep: async () => {} },
        onComplete: async (draft, signal, publication) => {
          publications++;
          assert.deepEqual(draft, expectedDraft);
          assert.deepEqual(publication, {
            coordinatorGeneration: 2,
            resultPath: f.results[1],
          });
          const writeDraft = await openDraftWriter(f.run.scanId, runner.run);
          await writeDraft(draft, runner.run, signal, publication);
        },
      });
      coordinator.start();
      const terminal = await coordinator.settled();
      assert.equal(
        terminal.status,
        "succeeded",
        terminal.error ?? "publication failed",
      );
      assert.equal(terminal.terminalReason, "saturated");
      assert.equal((await f.workers()).workflow, workflow);
      assert.equal(terminal.coordinatorGeneration, 2);
      assert.equal(publications, 1);
      assert.equal(runner.requests.length, loseResponse ? 2 : 1);
      assert.equal(runner.writes(), loseResponse ? 2 : 1);
      if (loseResponse)
        assert.deepEqual(runner.requests[1], runner.requests[0]);
      assert.deepEqual(await f.workers(), before);
      assert.deepEqual(
        await Promise.all(f.results.map((file) => readFile(file))),
        sources,
      );
      const parent = await f.runWorkbench([
        "complete-scan",
        "--scan-id",
        f.run.scanId,
      ]);
      assert.equal(
        (parent.scan as { progress: { status: string } }).progress.status,
        "complete",
      );
      assert.deepEqual(await f.workers(), before);
      assert.deepEqual(await readdir(path.join(f.run.scanDir, "drafts")), []);
    });
  }
}

test("accepted response recovery preserves an omitted threat model and the accepted bytes", async (t) => {
  const f = await publicationFixture(t);
  await f.publish();
  f.setTime(5);
  delete f.draft.threatModel;
  let accepted: Awaited<ReturnType<typeof snapshot>> | undefined;
  const runner = publicationRunner(f, {
    async after(attempt) {
      if (attempt === 1) {
        accepted = await snapshot(f.run);
        f.setTime(10);
        throw new Error("Synthetic accepted publication response loss");
      }
    },
  });
  assert.equal((await f.publish(runner.run)).status, "draft_written");
  assert.ok(runner.requests[0].args.includes("--expected-draft-digest"));
  assert.equal(runner.requests.length, 2);
  assert.deepEqual(runner.requests[1], runner.requests[0]);
  assert.deepEqual(await snapshot(f.run), accepted);
});

test("accepted response recovery cannot replace a later publication from the same coordinator", async (t) => {
  const f = await publicationFixture(t);
  let newer: Awaited<ReturnType<typeof snapshot>> | undefined;
  const runner = publicationRunner(f, {
    async after(attempt) {
      assert.equal(attempt, 1, "The superseded replay cannot publish");
      f.setTime(10);
      f.draft.threatModel = { summary: "Later accepted model" };
      await f.publish();
      newer = await snapshot(f.run);
      throw new Error("Synthetic accepted publication response loss");
    },
  });
  await assert.rejects(f.publish(runner.run), /canonical scan results changed/);
  assert.equal(runner.requests.length, 2);
  assert.deepEqual(await snapshot(f.run), newer);
});

test("receipt cleanup failures preserve publication success", async (t) => {
  const f = await publicationFixture(t);
  const filesystem = await import("node:fs");
  const original = filesystem.promises.rm;
  for (const [index, code] of ["EPERM", "EACCES", "EIO"].entries()) {
    const completedAt = f.setTime(10 + index);
    let attempted = false;
    const remove = t.mock.method(
      filesystem.promises,
      "rm",
      async (...[file, options]: Parameters<typeof original>) => {
        if (String(file).endsWith(".accepted.json")) {
          attempted = true;
          throw Object.assign(new Error(`Synthetic receipt cleanup ${code}`), {
            code,
          });
        }
        return original(file, options);
      },
    );
    assert.equal((await f.publish()).status, "draft_written");
    const manifest = await readJson(f.run.scanDir, "scan-manifest.json");
    assert.equal(manifest.scan.completedAt, completedAt, code);
    assert.ok(attempted, code);
    remove.mock.restore();
  }
});

test("receipt I/O failure cannot authorize replay after response loss", async (t) => {
  const f = await publicationFixture(t);
  f.environment.TEST_WORKBENCH_RECEIPT_IO_FAILURE = "1";
  const workers = await f.workers();
  const lost = new Error("Synthetic accepted publication response loss");
  let accepted: Awaited<ReturnType<typeof snapshot>> | undefined;
  const runner = publicationRunner(f, {
    after: async (_attempt, { draftPath }) => {
      accepted = await snapshot(f.run);
      await assert.rejects(
        readFile(draftPath.replace(/\.json$/, ".accepted.json")),
        { code: "ENOENT" },
      );
      throw lost;
    },
  });
  await assert.rejects(f.publish(runner.run), (error) => error === lost);
  assert.equal(runner.requests.length, 1);
  assert.equal(runner.writes(), 1);
  assert.deepEqual(await snapshot(f.run), accepted);
  assert.deepEqual(await f.workers(), workers);
  assert.deepEqual(await readdir(path.join(f.run.scanDir, "drafts")), []);
});

for (const matching of [false, true]) {
  test(`failure before acceptance is one attempt (matching=${matching})`, async (t) => {
    const f = await publicationFixture(t);
    if (matching) await f.publish();
    const before = await snapshot(f.run);
    const workers = await f.workers();
    for (const code of ["EACCES", "ECONNRESET"]) {
      const original = Object.assign(new Error(`Synthetic precommit ${code}`), {
        code,
      });
      const runner = publicationRunner(f, {
        before() {
          throw original;
        },
      });
      await assert.rejects(
        f.publish(runner.run),
        (error) => error === original,
      );
      assert.equal(runner.requests.length, 1);
      assert.equal(runner.writes(), 0);
      assert.deepEqual(await snapshot(f.run), before);
      assert.deepEqual(await f.workers(), workers);
      assert.deepEqual(await readdir(path.join(f.run.scanDir, "drafts")), []);
    }
  });
}

for (const takeover of ["coordinator", "continuation"]) {
  test(`accepted publication replay rejects a replacement ${takeover}`, async (t) => {
    const f = await publicationFixture(t);
    const workers = await f.workers();
    let accepted: Awaited<ReturnType<typeof snapshot>> | undefined;
    const runner = publicationRunner(f, {
      after: async (attempt) => {
        assert.equal(attempt, 1, "A stale replay must not commit");
        accepted = await snapshot(f.run);
        if (takeover === "coordinator") {
          f.setTime(120);
          const replacement = new WorkbenchDeepScanStore(f.runWorkbench);
          const claim = await replacement.claimCoordinator({
            scanId: f.run.scanId,
            threadId: owner,
          });
          assert.equal(claim.acquired, true);
          assert.equal(claim.run.coordinatorGeneration, 3);
        } else {
          await f.sql(`import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as c:
    c.execute("UPDATE scans SET handoff_claim_token = ?, continuation_thread_id = ? WHERE id = ?", ("00000000-0000-4000-8000-000000000099", "new-owner", sys.argv[2]))
`);
          workers.owner.handoff_claim_token =
            "00000000-0000-4000-8000-000000000099";
          workers.owner.continuation_thread_id = "new-owner";
        }
        throw new Error("Synthetic response loss after takeover");
      },
    });
    await assert.rejects(
      f.publish(runner.run),
      takeover === "coordinator" ? /newer generation/ : /another continuation/,
    );
    assert.equal(runner.requests.length, 2);
    assert.equal(runner.writes(), 1);
    assert.deepEqual(runner.requests[1], runner.requests[0]);
    assert.deepEqual(await snapshot(f.run), accepted);
    assert.deepEqual(await f.workers(), workers);
    assert.deepEqual(await readdir(path.join(f.run.scanDir, "drafts")), []);
  });
}

test("a failed accepted publication replay has no third attempt", async (t) => {
  const f = await publicationFixture(t);
  let accepted: Awaited<ReturnType<typeof snapshot>> | undefined;
  const failure = new Error("Synthetic replay failure");
  const runner = publicationRunner(f, {
    before(attempt) {
      if (attempt === 2) throw failure;
    },
    async after() {
      accepted = await snapshot(f.run);
      throw new Error("Synthetic accepted response loss");
    },
  });
  await assert.rejects(f.publish(runner.run), (error) => error === failure);
  assert.equal(runner.requests.length, 2);
  assert.equal(runner.writes(), 1);
  assert.deepEqual(runner.requests[1], runner.requests[0]);
  assert.deepEqual(await snapshot(f.run), accepted);
  assert.deepEqual(await readdir(path.join(f.run.scanDir, "drafts")), []);
});

test("raw publication repeats the same staged paths without changing their bytes", async (t) => {
  const f = await publicationFixture(t);
  const workers = await f.workers();
  let calls = 0;
  await f.publish(async (args, input) => {
    assert.equal(
      ++calls,
      1,
      "Raw replay assertions must not trigger host recovery",
    );
    const stagedPaths = ["--draft-path", "--checkpoint-path"].map(
      (flag) => args[args.indexOf(flag) + 1],
    );
    const staged = await Promise.all(stagedPaths.map((file) => readFile(file)));
    const first = await f.runWorkbench(args, input);
    const accepted = await snapshot(f.run);
    assert.deepEqual(
      await Promise.all(stagedPaths.map((file) => readFile(file))),
      staged,
    );
    f.setTime(10);
    assert.deepEqual(await f.runWorkbench(args, input), first);
    assert.deepEqual(
      await Promise.all(stagedPaths.map((file) => readFile(file))),
      staged,
    );
    assert.deepEqual(await snapshot(f.run), accepted);
    return first;
  });
  assert.deepEqual(await f.workers(), workers);
  assert.deepEqual(await readdir(path.join(f.run.scanDir, "drafts")), []);
});

for (const changed of ["draftPath", "checkpointPath"] as const) {
  test(`publication acknowledgment must match the original ${changed}`, async (t) => {
    const f = await publicationFixture(t);
    const lost = new Error(
      "Synthetic response loss after different staged input",
    );
    const runner = publicationRunner(f, {
      async before(attempt, paths) {
        const document = JSON.parse(await readFile(paths[changed], "utf8"));
        document.threatModel = { summary: "Different staged input" };
        await writeFile(paths[changed], JSON.stringify(document));
      },
      after() {
        throw lost;
      },
    });
    await assert.rejects(f.publish(runner.run), (error) => error === lost);
    assert.equal(runner.requests.length, 1);
    assert.equal(runner.writes(), 1);
    assert.deepEqual(await readdir(path.join(f.run.scanDir, "drafts")), []);
  });
}
