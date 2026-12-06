import type { WorkbenchOptions } from "../src/workbench-client.js";
import { WORKBENCH_PYTHON } from "../src/server/workbench-process.ts";
import { fixturePython } from "./support/python.ts";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { TestContext } from "node:test";
import { promisify } from "node:util";

import type { JsonObject } from "../src/types.js";
import type { CodexWorkerRequest } from "../src/deep-scan/types.js";
import { bundledMcpServerUrl, importModule } from "./import-module.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

type FixtureRuntime = typeof import("../src/deep-scan/recovery-settings.js") &
  typeof import("../src/deep-scan/artifacts.js") &
  typeof import("../src/deep-scan/coordinator.js") &
  typeof import("../src/deep-scan/store.js") &
  typeof import("../src/artifact-context.js") &
  typeof import("../src/artifact-scan-draft.js");

export type DiscoveryAttempt = (context: {
  resumed: boolean;
  output: string;
  scanDir: string;
  record: (
    draft: JsonObject,
  ) => ReturnType<typeof recordCodexSecurityWorkerScanDraft>;
}) => Promise<void>;

interface CoverageFixtureOptions {
  // Prepopulate an accepted legacy reducer from the first N discovery workers.
  acceptedWorkers?: number;
  acceptedFindings?: JsonObject[];
  outcome?:
    | "completion"
    | "recovery"
    | "no parent"
    | "frozen recovery"
    | "cancellation";
}
interface ProjectedRecord {
  id?: string;
  provenance: { workerId: string; attempt: number; candidateId?: string };
}
interface PublishedCoverage {
  surfaces: (ProjectedRecord & {
    id: string;
    label: string;
    candidateId?: string;
    disposition: string;
    receiptRefs: string[];
  })[];
  deferred: (ProjectedRecord & {
    id: string;
    candidateId?: string;
    reason: string;
    surfaceIds: string[];
  })[];
  resolvedDeferred?: { id: string; reason: string }[];
  explicitExclusions: (ProjectedRecord & { pattern: string })[];
  openQuestions: (ProjectedRecord & {
    question: string;
    followUpPrompt?: string;
  })[];
  reviews: { workerId: string; attempt: number }[];
}
export async function readFixtureCoverage(
  scanDir: string,
  stateDir = path.resolve(scanDir, "../../../state"),
): Promise<PublishedCoverage> {
  const { stdout } = await exec(fixturePython, [
    "-c",
    `import json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from workbench_test_support import read_review_state
print(json.dumps(read_review_state(Path(sys.argv[2]),Path(sys.argv[3]))))`,
    path.join(pluginRoot, "tests"),
    stateDir,
    scanDir,
  ]);
  return JSON.parse(stdout);
}

const pluginRoot = fileURLToPath(new URL("../../", import.meta.url));
const exec = promisify(execFile);
const {
  captureDeepScanExecutionSettings,
  archiveDirectory,
  getCodexSecurityCompletedScan,
  DeepScanCoordinator,
  WorkbenchDeepScanStore,
  createScanArtifactContext,
  recordCodexSecurityScanDraftViaWorkbench,
  recordCodexSecurityWorkerScanDraft,
} = (await importModule({
  stdin: {
    contents: [
      'export { captureDeepScanExecutionSettings } from "./src/deep-scan/recovery-settings.ts";',
      'export { archiveDirectory } from "./src/deep-scan/artifacts.ts";',
      'export { DeepScanCoordinator } from "./src/deep-scan/coordinator.ts";',
      'export { WorkbenchDeepScanStore } from "./src/deep-scan/store.ts";',
      'export { createScanArtifactContext } from "./src/artifact-context.ts";',
      'export { getCodexSecurityCompletedScan, recordCodexSecurityWorkerScanDraft, recordCodexSecurityScanDraftViaWorkbench } from "./src/artifact-scan-draft.ts";',
    ].join("\n"),
    resolveDir: path.join(pluginRoot, "mcp-app"),
  },
  define: { "import.meta.url": JSON.stringify(bundledMcpServerUrl) },
})) as FixtureRuntime;
export async function writeReceipt(
  root: string,
  ref: string,
  contents: string,
) {
  const file = path.join(root, ref);
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, contents);
}

export async function fixtureExecutionSettings(
  root: string,
  executable = process.execPath,
) {
  const home = path.join(root, "codex-home");
  await mkdir(home, { recursive: true });
  return captureDeepScanExecutionSettings(
    {},
    { filesystemDenies: [] },
    {
      ...process.env,
      CODEX_CLI_PATH: executable,
      CODEX_HOME: home,
    },
  );
}

export function createWorkbenchRunner(
  root: string,
  interruptFinalization: boolean,
  signal?: AbortSignal,
) {
  return async (
    args: string[],
    input?: string | Buffer,
    {
      operation: option,
      signal: commandSignal = signal,
    }: WorkbenchOptions = {},
  ) => {
    const workbenchPath = path.join(pluginRoot, "scripts", "workbench_db.py");
    const interrupt = interruptFinalization && args[0] === "fail-scan";
    const command = interrupt
      ? [workbenchPath, ...args]
      : ["-c", WORKBENCH_PYTHON, workbenchPath, ...(option ? [option] : [])];
    if (interrupt) {
      command.unshift(
        "-c",
        `
import os, runpy, sys
sys.path.insert(0, os.path.dirname(sys.argv[1]))
import workbench_saved_results

def interrupt_publication(*args, **kwargs):
    raise OSError("Synthetic publication interruption.")

workbench_saved_results._write_prepared_scan_finalization = interrupt_publication
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
`,
      );
    }
    const execution = exec(fixturePython, command, {
      signal: commandSignal,
      env: {
        ...process.env,
        CODEX_HOME: path.join(root, "codex-home"),
        CODEX_SECURITY_STATE_DIR: path.join(root, "state"),
      },
    });
    if (!interrupt) execution.child.stdin!.write(JSON.stringify(args) + "\n");
    execution.child.stdin!.end(input);
    return JSON.parse((await execution).stdout);
  };
}

export async function publishCoverageFixture(
  t: TestContext,
  discovery: DiscoveryAttempt[][],
  {
    acceptedWorkers = 0,
    acceptedFindings = [],
    outcome = "completion",
  }: CoverageFixtureOptions = {},
) {
  const root = await temporaryDirectory("coverage-publication-", true);
  t.after(() => rm(root, { recursive: true, force: true, maxRetries: 10 }));
  const targetPath = path.join(root, "target");
  const codexHome = path.join(root, "codex-home");
  const scanRoot = path.join(root, "scans");
  const threadId = "coverage-fixture-owner";
  await mkdir(scanRoot, { mode: 0o700 });
  await mkdir(targetPath, { recursive: true });
  await mkdir(path.join(codexHome, "codex-security"), { recursive: true });
  await writeFile(path.join(targetPath, "source.py"), "# Synthetic source\n");
  await writeFile(
    path.join(codexHome, "codex-security", "config.toml"),
    `[deep_scan]\nworkers = 1\nsubagents = 0\nstop_after_no_new = ${discovery.length}\nmax_discovery_runs = ${discovery.length}\n`,
  );
  const workbenchAbort = new AbortController();
  const runWorkbench = createWorkbenchRunner(
    root,
    outcome === "frozen recovery",
    workbenchAbort.signal,
  );
  // Exercise the installed v1 workflow's recovery contract across upgrades.
  const store = new WorkbenchDeepScanStore((args, ...options) => {
    if (args[0] === "begin-deep-scan")
      args = args.map((value, index) =>
        args[index - 1] === "--workflow-version" ? "deep-scan-mcp/v1" : value,
      );
    return runWorkbench(args, ...options);
  });
  let run = await store.begin({
    executionSettings: await fixtureExecutionSettings(root),
    targetPath,
    scope: ".",
    threadId,
    scanRoot,
  });
  const context = await createScanArtifactContext(run.scanId, runWorkbench, {
    requireRunning: true,
  });
  const rawSources = new Map<string, string>();
  const attempts = discovery.map(() => 0);
  function archivePath(output: string, attempt: number) {
    return path.join(path.dirname(output), "attempts", `attempt-0${attempt}`);
  }
  async function writeAttempt(index: number, output: string, resumed = false) {
    const attempt = ++attempts[index];
    // A fresh thread starts with an empty output directory. A resumed thread
    // continues writing the current result and its existing checkpoints.
    if (attempt > 1 && !resumed) {
      const archive = archivePath(output, attempt - 1);
      for (const [file, bytes] of rawSources) {
        if (!file.startsWith(output + path.sep)) continue;
        rawSources.delete(file);
        rawSources.set(path.join(archive, path.relative(output, file)), bytes);
      }
    }
    await mkdir(output, { recursive: true });
    await discovery[index][attempt - 1]({
      resumed,
      output,
      scanDir: run.scanDir,
      async record(draft) {
        const saved = await recordCodexSecurityWorkerScanDraft(
          {
            root: output,
            layout: "worker",
            repoRoot: targetPath,
            scanId: run.scanId,
          },
          { scanId: run.scanId, findings: [], ...draft },
        );
        const files = (await readdir(path.join(output, "checkpoints"))).map(
          (name) => path.join("checkpoints", name),
        );
        for (const name of [...files, "result.json"]) {
          const destination = path.join(output, name);
          if (name === "result.json" || !rawSources.has(destination)) {
            rawSources.set(
              destination,
              await readFile(path.join(output, name), "utf8"),
            );
          }
        }
        return saved;
      },
    });
    return attempt < discovery[index].length
      ? archivePath(output, attempt)
      : undefined;
  }
  if (acceptedWorkers) {
    const workers = [];
    for (let index = 0; index < acceptedWorkers; index++) {
      const workerRoot = path.join(
        run.scanDir,
        "artifacts",
        "deep_discovery",
        "workers",
        `discovery-${String(index + 1).padStart(4, "0")}`,
      );
      const artifactDir = path.join(workerRoot, "output");
      const worker = {
        id: randomUUID(),
        scanId: run.scanId,
        kind: "discovery" as const,
        promptPath: path.join(workerRoot, "prompt.md"),
        artifactDir,
        attempt: discovery[index].length,
      };
      for (const _ of discovery[index]) {
        const archive = await writeAttempt(index, artifactDir);
        if (archive) await archiveDirectory(artifactDir, archive);
      }
      await writeFile(worker.promptPath, "Synthetic discovery prompt.\n");
      for (const status of ["queued", "running", "succeeded"] as const) {
        await store.updateWorker({
          ...worker,
          status,
          ...(status === "succeeded"
            ? { resultManifestPath: path.join(artifactDir, "result.json") }
            : {}),
        });
      }
      workers.push(worker);
    }
    const artifactDir = path.join(
      run.scanDir,
      "artifacts",
      "deep_discovery",
      "dedup",
      "dedup-0001",
      "output",
    );
    const promptPath = path.join(path.dirname(artifactDir), "prompt.md");
    await mkdir(artifactDir, { recursive: true });
    await writeFile(promptPath, "Synthetic reducer prompt.\n");
    const id = randomUUID();
    const resultManifestPath = path.join(artifactDir, "result.json");
    // Legacy accepted reducers omitted coverage entirely.
    const findings = acceptedFindings;
    await writeFile(
      resultManifestPath,
      JSON.stringify({ scanId: run.scanId, findings }),
    );
    rawSources.set(
      resultManifestPath,
      await readFile(resultManifestPath, "utf8"),
    );
    await store.recordIteration({
      id,
      scanId: run.scanId,
      workerIds: workers.map((w) => w.id),
      resultPath: resultManifestPath,
      noNewStreak: findings.length ? 0 : workers.length,
      consecutiveErrors: 0,
    });
    run = await store.get(run.scanId, threadId);
  }
  let modelCalls = 0;
  const executor = {
    async run(request: CodexWorkerRequest) {
      modelCalls++;
      assert.ok(request.artifactContext);
      const thread = request.resumeThreadId ?? randomUUID();
      await request.onThreadStarted?.(thread);
      if (request.kind === "discovery") {
        const index =
          Number(
            path
              .basename(path.dirname(request.artifactContext.root))
              .split("-")
              .at(-1),
          ) - 1;
        await writeAttempt(
          index,
          request.artifactContext.root,
          !!request.resumeThreadId,
        );
      }
      return { threadId: thread, finalResponse: "Audit finished." };
    },
  };
  run = (await store.claimCoordinator({ scanId: run.scanId, threadId })).run;
  const coordinator = new DeepScanCoordinator({
    run,
    store,
    executor,
    pluginRoot,
    threadId,
    retryDelaysMs: [1, 1],
    onComplete: async (draft, signal, publication) => {
      if (outcome === "no parent")
        throw new Error("Synthetic stop before parent draft.");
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
  // A loaded runner may take over 30 seconds to publish through the workbench.
  const terminal = await coordinator.wait(undefined, 120_000);
  if (!terminal) {
    coordinator.cancel("Coverage fixture timed out.");
    workbenchAbort.abort();
    await coordinator.wait(undefined, 5_000).catch(() => undefined);
    assert.fail("The coverage fixture did not finish within 120 seconds.");
  }
  assert.equal(
    terminal.status,
    outcome === "no parent" ? "failed" : "succeeded",
    terminal.error ?? "Unexpected Deep Scan terminal status.",
  );
  assert.deepEqual(
    attempts,
    discovery.map((worker) => worker.length),
  );
  if (acceptedWorkers === discovery.length)
    assert.equal(
      modelCalls,
      0,
      "accepted legacy sources should resume without new model work",
    );
  const accepted = await store.get(run.scanId, threadId);
  for (const worker of (accepted.persistedWorkers ?? []).filter(
    (worker) => worker.kind === "dedup",
  )) {
    assert.ok(worker.resultManifestPath);
    const result = JSON.parse(
      await readFile(worker.resultManifestPath, "utf8"),
    );
    assert.equal(
      Object.hasOwn(result, "sourceCoverage"),
      false,
      "v1 reducers remain readable by earlier binaries",
    );
  }
  const beforeCancellation =
    outcome === "cancellation"
      ? await readFixtureCoverage(run.scanDir)
      : undefined;
  if (outcome === "cancellation")
    await runWorkbench([
      "cancel-scan",
      "--scan-id",
      run.scanId,
      "--thread-id",
      threadId,
    ]);
  else if (outcome === "no parent") {
    const recovered = await runWorkbench([
      "recover-scan-results",
      "--scan-id",
      run.scanId,
    ]);
    assert.equal(recovered.scan.resultsRecoveryNeeded, false);
    const coveragePath = path.join(run.scanDir, "scan-manifest.json");
    const published = await readFile(coveragePath, "utf8");
    await runWorkbench(["recover-scan-results", "--scan-id", run.scanId]);
    assert.equal(await readFile(coveragePath, "utf8"), published);
  } else if (outcome !== "completion") {
    const stopped = await runWorkbench([
      "fail-scan",
      "--scan-id",
      run.scanId,
      "--message",
      "Synthetic stop after parent draft.",
    ]);
    assert.equal(
      stopped.scan.resultsRecoveryNeeded,
      outcome === "frozen recovery",
    );
    const recovered = await runWorkbench([
      "recover-scan-results",
      "--scan-id",
      run.scanId,
    ]);
    assert.equal(recovered.scan.resultsRecoveryNeeded, false);
  } else {
    await runWorkbench(["complete-scan", "--scan-id", run.scanId]);
    const completed = await getCodexSecurityCompletedScan(
      await createScanArtifactContext(run.scanId, runWorkbench),
      { scanId: run.scanId },
    );
    assert.deepEqual(
      completed.review,
      JSON.parse(
        await readFile(path.join(run.scanDir, "scan-manifest.json"), "utf8"),
      ).scan.review,
    );
  }
  for (const [file, bytes] of rawSources)
    assert.equal(await readFile(file, "utf8"), bytes);
  return {
    scanDir: run.scanDir,
    beforeCancellation,
    coverage: await readFixtureCoverage(run.scanDir),
    workers: accepted.persistedWorkers!.filter(
      (worker) => worker.kind === "discovery",
    ),
    terminal,
  };
}
