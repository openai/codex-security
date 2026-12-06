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
import { test, type TestContext } from "node:test";
import { promisify } from "node:util";
import { startMcpClient } from "./support/mcp-client.ts";
import {
  applicationRoot as mcpAppRoot,
  buildTemporaryServer,
} from "./build-server.ts";
import { importModule } from "./import-module.ts";
import { readJson } from "./support/json.ts";
import { readOnlyParentSandboxState } from "./sandbox-state.ts";
import { finding as sourceFinding } from "./scan-draft-fixture.ts";
import type { RunArtifactWorkbench } from "../src/artifact-context.ts";
import type {
  DeepScanRunState,
  DeepScanWorkerMutation,
} from "../src/deep-scan/types.ts";
import type { ScanDraftInput } from "../src/artifact-scan-draft.ts";

type HostModule = typeof import("../src/deep-scan/store.ts") &
  typeof import("../src/deep-scan/coordinator.ts") &
  typeof import("../src/artifact-context.ts") &
  typeof import("../src/artifact-scan-draft.ts");
type Client = Awaited<ReturnType<typeof startMcpClient>>;
type ToolResult = Awaited<ReturnType<Client["request"]>>;
type PublicationFixture = Awaited<ReturnType<typeof createFixture>>;

const execFileAsync = promisify(execFile);
const testsRoot = import.meta.dirname;
const { pluginRoot, serverPath } = await buildTemporaryServer();
const workbenchPath = path.join(pluginRoot, "scripts", "workbench_db.py");
const owner = "publication-test-owner";
const reviewState: ScanDraftInput["reviewState"] = {
  surfaces: [],
  explicitExclusions: [],
  deferred: [],
};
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
      cap: 3,
    },
  );
  const { run: claimed } = await store.claimCoordinator({
    scanId: run.scanId,
    threadId: owner,
  });
  const context = await createScanArtifactContext(run.scanId, runWorkbench, {
    requireRunning: true,
  });
  const feed = async (afterCursor = 0) => {
    const result = await call(
      "list_codex_security_finding_updates",
      { scanId: run.scanId, afterCursor },
      { "openai/threadId": "independent-reader" },
    );
    assertSuccess(result);
    return result.structuredContent as {
      nextCursor: number;
      updates: { findingId: string; kind: string }[];
    };
  };
  const pages: Awaited<ReturnType<typeof feed>>[] = [];
  const coordinator = new DeepScanCoordinator({
    run: claimed,
    store,
    pluginRoot,
    executor: {
      async run(request) {
        pages.push(await feed());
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
  assertSuccess(await completeScan());
  const { findings } = await readJson(run.scanDir, "findings.json");
  const ids = findings.map((f: { findingId: string }) => f.findingId);
  const reviewed = pages.map((p) =>
    p.updates.filter((u) => u.kind === "reviewed").map((u) => u.findingId),
  );
  assert.deepEqual(reviewed, [[], ids.slice(0, 1), ids]);
  const terminalPage = await feed(pages[2].nextCursor);
  assert.deepEqual(
    terminalPage.updates
      .filter((u) => u.kind === "finalized")
      .map((u) => u.findingId)
      .sort(),
    [...ids].sort(),
  );
  assert.deepEqual((await feed(terminalPage.nextCursor)).updates, []);
  type Saved = {
    title: string;
    provenance: {
      sourceFindings: { finding: { codeEvidence: { code: string }[] } }[];
    };
  };
  const tenant = "response.write(tenant)",
    account = "response.write(account)";
  assert.deepEqual(
    findings.map((f: Saved) => [
      f.title,
      f.provenance.sourceFindings.map((s) => s.finding.codeEvidence[0].code),
    ]),
    [
      [tenant, [tenant, tenant]],
      [account, [account]],
    ],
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

test("recovery selects the exact numeric reducer despite misleading names, UUIDs and timestamps, then replays a lost publication response", async (t) => {
  const f = await createFixture(t, { cap: 4, streak: 4 });
  const { run, store, runWorkbench } = f;
  // Older runs use the other supported workflow identifier.
  await f.sql(
    "UPDATE deep_scan_runs SET workflow_version = 'deep-security-scan/v1' WHERE scan_id = ?",
  );
  assertSuccess(await f.recordDraft(partial(run, "earlier-progress")));
  const parent = await checkpoints(run);
  await store.claimCoordinator({ scanId: run.scanId, threadId: owner });
  const large = "dedup-9007199254740993";
  const reducers = await commitReducers(f, [
    ["dedup-9007199254740994-legacy", 2, 9],
    ["dedup-9007199254740992", 1, 7],
    [large, 1, 8],
    ["dedup-99", 2, 6],
  ]);
  const persisted = await store.get(run.scanId, owner);
  assert.deepEqual(
    persisted
      .persistedWorkers!.filter((worker) => worker.kind === "dedup")
      .map((worker) => worker.resultManifestPath),
    [reducers[1], reducers[2], reducers[3], reducers[0]],
  );
  const publication = { coordinatorGeneration: 2, resultPath: reducers[2] };
  const writeDraft = await openDraftWriter(run.scanId, runWorkbench);
  const prior = await snapshot(run);
  await assert.rejects(
    writeDraft(
      { ...(await readJson(reducers[1])), reviewState },
      runWorkbench,
      undefined,
      {
        ...publication,
        resultPath: reducers[1],
      },
    ),
    /superseded publication selection/,
  );
  assert.deepEqual(await snapshot(run), prior);
  const sources = () => Promise.all(reducers.map((file) => readFile(file)));
  const bytes = await sources();
  const runner = loseResponse(f);
  const coordinator = new DeepScanCoordinator({
    run: persisted,
    store,
    pluginRoot,
    executor: {
      run() {
        assert.fail("expected committed workers");
      },
    },
    onComplete: async (draft, signal, selected) => {
      assert.deepEqual(selected, publication);
      assert.deepEqual(
        draft.reviewState.reviews,
        [0, 1, 2, 3].map((index) => ({
          workerId: discoveryId(index),
          attempt: 1,
        })),
      );
      await writeDraft(draft, runner.run, signal, selected);
      await assertInterleavedProgressRetained(f);
    },
  });
  coordinator.start();
  const terminal = await coordinator.settled();
  assert.equal(
    terminal.terminalReason,
    "saturated",
    terminal.error ?? "publication failed",
  );
  runner.assertReplay();
  const retained = await checkpoints(run);
  for (const [file, data] of Object.entries(parent))
    assert.equal(retained[file], data);
  assertSuccess(await f.completeScan());
  const sealed = await snapshot(run);
  const { scan } = JSON.parse(sealed.files["scan-manifest.json"]);
  assert.equal(scan.threatModel.summary, large);
  assert.ok(scan.artifacts.length);
  assert.deepEqual(sealed.checkpoints, retained);
  assert.ok(sealed.files["report.md"]);
  assertSuccess(await f.completeScan());
  assertToolError(await f.recordDraft(partial(run, "late")));
  assert.deepEqual(await snapshot(run), sealed);
  assert.deepEqual(await sources(), bytes);
  const final = await store.get(run.scanId, owner);
  assert.deepEqual(final.persistedWorkers, persisted.persistedWorkers);
  assert.deepEqual(final.persistedDedupInputs, persisted.persistedDedupInputs);
  await assertClean(run);
});

for (const [claimed, outputFailure] of [
  [false, false],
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
    await commitReducers(fixture, [["dedup-0001", 1, 9]]);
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
        if (!claimed) {
          draft.threatModel = { summary: "Selected legacy model" };
          await assert.rejects(
            writeDraft(draft, async (args) => {
              await runWorkbench(args);
              throw lost;
            }),
            lost,
          );
        } else fixture.environment.TEST_WORKBENCH_RECEIPT_IO_FAILURE = "1";
        await writeDraft(
          draft,
          runWorkbench,
          signal,
          claimed ? publication : undefined,
        );
        if (!claimed) await assertInterleavedProgressRetained(fixture);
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

    for (const complete of [true, false])
      assertToolError(
        await fixture.recordDraft({
          ...partial(run, "late-progress"),
          complete,
        }),
        /coordinator lease|terminal/,
      );
    assert.deepEqual(await snapshot(run), interrupted);
    assertSuccess(await fixture.completeScan());
    const completed = await snapshot(run);
    const { scan } = JSON.parse(completed.files["scan-manifest.json"]);
    assert.ok(scan.artifacts.length);
    if (!claimed)
      assert.equal(scan.threatModel.summary, "Selected legacy model");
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

test("an interrupted publication can replay only the same reason and manifest", async (t) => {
  const f = await publicationFixture(t);
  const { store, run } = f;
  await f.publish();
  const status = "interrupted";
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

async function assertInterleavedProgressRetained(fixture: PublicationFixture) {
  const { run } = fixture;
  const before = await snapshot(run);
  const progress = {
    ...partial(run, "interleaved-progress"),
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

async function createFixture(t: TestContext, { cap = 1, streak = 1 } = {}) {
  const root = await mkdtemp(path.join(tmpdir(), "deep-publication-"));
  let client: Client | undefined;
  t.after(async () => {
    await client?.close();
    await rm(root, { recursive: true, force: true });
  });
  const targetPath = path.join(root, "dedup-456-target");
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
      CODEX_SECURITY_SCAN_ROOT: path.join(root, "dedup-123", "scans"),
    }).filter((entry): entry is [string, string] => entry[1] !== undefined),
  );
  delete environment.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH;
  const configDir = path.join(environment.CODEX_HOME, "codex-security");
  await mkdir(configDir, { recursive: true });
  await writeFile(
    path.join(configDir, "config.toml"),
    `[deep_scan]\nworkers = 1\nstop_after_no_new = ${streak}\nmax_discovery_runs = ${cap}\nmax_time_hours = 1\n`,
  );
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
  async function sql(statement: string) {
    const database = path.join(
      environment.CODEX_SECURITY_STATE_DIR,
      "workbench.sqlite3",
    );
    await execFileAsync(
      python,
      [
        "-c",
        `import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as c:
    c.execute(sys.argv[2], (sys.argv[3],))
`,
        database,
        statement,
        run.scanId,
      ],
      { env: environment },
    );
  }
  async function call(
    name: string,
    args: Record<string, unknown> | ScanDraftInput,
    meta = {},
  ) {
    client ??= await startMcpClient(
      {
        command: process.execPath,
        args: [serverPath, "--stdio"],
        cwd: mcpAppRoot,
        env: environment,
        stderr: "ignore",
      },
      "publication-integration",
    );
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
    sql,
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

const discoveryId = (index: number) =>
  `10000000-0000-4000-8000-00000000000${index}`;
async function commitReducers(
  f: PublicationFixture,
  labels: [label: string, offset: number, idSuffix: number][],
) {
  const { run, store } = f;
  const draft = { scanId: run.scanId, findings: [], reviewState };
  const results = [];
  for (const [batch, [label, offset, idSuffix]] of labels.entries()) {
    const worker = await workerArtifact(
      run,
      "workers",
      `discovery-000${batch + 1}`,
    );
    const id = discoveryId(batch);
    const update: DeepScanWorkerMutation = {
      ...worker,
      id,
      scanId: run.scanId,
      kind: "discovery",
      status: "running",
      attempt: 1,
      threadId: `session-${batch}`,
    };
    await store.updateWorker(update);
    const resultManifestPath = path.join(worker.artifactDir, "result.json");
    await writeFile(resultManifestPath, JSON.stringify(draft));
    await store.updateWorker({
      ...update,
      status: "succeeded",
      resultManifestPath,
    });
    const reducer = await workerArtifact(run, "dedup", label);
    const resultPath = path.join(reducer.artifactDir, "result.json");
    await writeFile(
      resultPath,
      JSON.stringify({
        scanId: draft.scanId,
        findings: [],
        threatModel: { summary: label },
      }),
    );
    f.setTime(offset);
    await store.recordIteration({
      id: `20000000-0000-4000-8000-00000000000${idSuffix}`,
      scanId: run.scanId,
      workerIds: [id],
      resultPath,
      noNewStreak: batch + 1,
      consecutiveErrors: 0,
    });
    f.setTime(0);
    results.push(resultPath);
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
          id: candidateId,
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

async function publicationFixture(t: TestContext) {
  const f = await createFixture(t);
  const { run, store, runWorkbench } = f;
  await store.claimCoordinator({ scanId: run.scanId, threadId: owner });
  const draft: ScanDraftInput = {
    scanId: run.scanId,
    findings: [],
    reviewState,
    threatModel: { summary: "Accepted model" },
  };
  const writeDraft = await openDraftWriter(run.scanId, runWorkbench);
  return {
    ...f,
    draft,
    publish: (runner = runWorkbench) =>
      writeDraft(draft, runner, undefined, {
        coordinatorGeneration: 2,
        resultPath: null,
      }),
  };
}

const lost = new Error("Lost write response");
async function assertClean(run: DeepScanRunState) {
  assert.deepEqual(await readdir(path.join(run.scanDir, "drafts")), []);
}

function stagedPaths(args: string[]) {
  return ["--draft-path", "--checkpoint-path"].map(
    (flag) => args[args.indexOf(flag) + 1],
  );
}
function loseResponse(f: PublicationFixture, afterFirst?: () => Promise<void>) {
  const requests: string[][] = [];
  let previous: Awaited<ReturnType<typeof snapshot>> | undefined;
  let response: unknown;
  const run: RunArtifactWorkbench = async (args, input) => {
    assert.equal(args[0], "write-scan-draft");
    const bytes = () =>
      Promise.all(stagedPaths(args).map((path) => readFile(path, "utf8")));
    const files = await bytes();
    requests.push([...args, ...files]);
    const result = await f.runWorkbench(args, input);
    assert.deepEqual(await bytes(), files);
    if (requests.length === 1) {
      response = result;
      f.setTime(10);
      await afterFirst?.();
      previous = await snapshot(f.run);
      throw lost;
    }
    assert.deepEqual(result, response);
    assert.deepEqual(await snapshot(f.run), previous);
    return result;
  };
  return {
    run,
    requests,
    assertReplay() {
      assert.equal(requests.length, 2);
      assert.deepEqual(requests[1], requests[0]);
    },
    async assertRetained() {
      assert.deepEqual(await snapshot(f.run), previous);
      await assertClean(f.run);
    },
  };
}

test("accepted replay of a draft with an omitted model keeps the earlier model and identical staged input", async (t) => {
  const f = await publicationFixture(t);
  await f.publish();
  const model = f.draft.threatModel;
  delete f.draft.threatModel;
  f.setTime(5);
  const replay = loseResponse(f);
  assert.equal((await f.publish(replay.run)).status, "draft_written");
  assert.deepEqual(
    (await readJson(f.run.scanDir, "scan-manifest.json")).scan.threatModel,
    model,
  );
  assert.ok(replay.requests[0].includes("--expected-draft-digest"));
  replay.assertReplay();
  await replay.assertRetained();
});

test("a failed transport replay returns its error after two attempts and retains the accepted draft", async (t) => {
  const f = await publicationFixture(t);
  const failure = Object.assign(new Error("Connection reset during replay"), {
    code: "ECONNRESET",
  });
  const replay = loseResponse(f, async () => {
    t.mock.method(f, "runWorkbench", async () => {
      throw failure;
    });
  });
  await assert.rejects(f.publish(replay.run), (error) => error === failure);
  replay.assertReplay();
  await replay.assertRetained();
});

for (const [change, error] of [
  ["canonical result", /canonical scan results changed/],
  ["coordinator", /newer generation/],
  ["continuation", /another continuation/],
] as const) {
  test(`an accepted replay is fenced when the ${change} has changed`, async (t) => {
    const f = await publicationFixture(t);
    const runner = loseResponse(f, async () => {
      if (change === "canonical result") {
        f.draft.threatModel = { summary: "Later model" };
        await f.publish();
      } else if (change === "coordinator") {
        f.setTime(120);
        const replacement = new WorkbenchDeepScanStore(f.runWorkbench);
        const { run } = await replacement.claimCoordinator({
          scanId: f.run.scanId,
          threadId: owner,
        });
        assert.equal(run.coordinatorGeneration, 3);
      } else {
        await f.sql(
          "UPDATE scans SET handoff_claim_token = '00000000-0000-4000-8000-000000000099', continuation_thread_id = 'new-owner' WHERE id = ?",
        );
      }
    });
    await assert.rejects(f.publish(runner.run), error);
    runner.assertReplay();
    await runner.assertRetained();
  });
}

test("an unacknowledged write is never replayed even if the desired bytes are already present", async (t) => {
  const f = await publicationFixture(t);
  await f.publish();
  const before = await snapshot(f.run);
  const precommit = t.mock.fn(async () => {
    throw lost;
  });
  await assert.rejects(f.publish(precommit), lost);
  assert.equal(precommit.mock.callCount(), 1);
  assert.deepEqual(await snapshot(f.run), before);
  f.environment.TEST_WORKBENCH_RECEIPT_IO_FAILURE = "1";
  f.draft.threatModel = { summary: "Unacknowledged model" };
  const replay = loseResponse(f);
  await assert.rejects(f.publish(replay.run), lost);
  assert.equal(replay.requests.length, 1);
  await replay.assertRetained();
  assert.equal(
    (await readJson(f.run.scanDir, "scan-manifest.json")).scan.threatModel
      .summary,
    "Unacknowledged model",
  );
});

for (const [index, name] of ["draft", "checkpoint"].entries()) {
  test(`an acknowledgment for a changed ${name} cannot authorize replay`, async (t) => {
    const f = await publicationFixture(t);
    let calls = 0;
    await assert.rejects(
      f.publish(async (args, input) => {
        calls++;
        const file = stagedPaths(args)[index];
        const document = await readJson(file);
        const scan = index === 0 ? document.manifest.scan : document;
        scan.threatModel = { summary: "Different staged input" };
        await writeFile(file, JSON.stringify(document));
        await f.runWorkbench(args, input);
        throw lost;
      }),
      lost,
    );
    assert.equal(calls, 1);
    await assertClean(f.run);
  });
}

test("receipt cleanup errors leave the committed write successful", async (t) => {
  const f = await publicationFixture(t);
  const { promises } = await import("node:fs");
  const original = promises.rm;
  t.mock.method(
    promises,
    "rm",
    async (...[file, options]: Parameters<typeof original>) => {
      if (String(file).endsWith(".accepted.json"))
        throw Object.assign(new Error("cleanup failed"), { code: "EIO" });
      return original(file, options);
    },
  );
  assert.equal((await f.publish()).status, "draft_written");
  const [receipt, ...other] = await readdir(path.join(f.run.scanDir, "drafts"));
  assert.match(receipt, /\.accepted\.json$/);
  assert.deepEqual(other, []);
  assert.equal(
    (await readJson(f.run.scanDir, "scan-manifest.json")).scan.threatModel
      .summary,
    "Accepted model",
  );
});
