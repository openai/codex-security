import { jsonLineInputSource } from "./support/json-line-input-source.ts";
import { readFixtureCoverage } from "./deep_scan_coverage_fixture.ts";
import type { PersistedDeepScanWorker } from "../src/deep-scan/types.js";
import { readJson, readJsonLines } from "./support/json.ts";
import {
  assertConfigOverrides,
  assertNoError,
  assertFlagPair,
} from "./assertions.ts";
import { readOnlyParentSandboxState } from "./sandbox-state.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";
import assert from "node:assert/strict";
import { parse as parseToml } from "smol-toml";
import { execFile, fork } from "node:child_process";
import { once } from "node:events";
import { text } from "node:stream/consumers";
import { createHash, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import {
  chmod,
  cp,
  mkdir,
  readFile,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { pathToFileURL } from "node:url";

import { applicationRoot as mcpAppRoot, buildServer } from "./build-server.ts";
import { startRpcServer } from "./support/rpc-server.ts";

const execFileAsync = promisify(execFile);

const pluginRoot = await realpath(
  path.resolve(mcpAppRoot, "../../../sdk/typescript/_bundled_plugin"),
);
const workbenchPath = path.join(pluginRoot, "scripts", "workbench_db.py");
let parentSandboxState: unknown = readOnlyParentSandboxState(pluginRoot);
const startDeepScan = toolCall.bind(null, "start_codex_security_deep_scan");

if (process.platform === "win32") {
  console.log(
    "deep scan stdio lifecycle test skipped on Windows (POSIX fake Codex executable)",
  );
} else {
  await testDeepScanStdioLifecycle();
}

async function testDeepScanStdioLifecycle() {
  const fixtureRoot = await temporaryDirectory("codex-security-deep-stdio-");
  const targetPath = path.join(fixtureRoot, "target");
  const failedTargetPath = path.join(fixtureRoot, "failed-target");
  const expiredTargetPath = path.join(fixtureRoot, "expired-target");
  const stateDir = path.join(fixtureRoot, "state]");
  const scanRoot = path.join(await realpath(fixtureRoot), "scans ");
  const codexHome = path.join(fixtureRoot, "codex [home]");
  const installedPluginRoot = path.join(codexHome, "plugins", "installed");
  const runtimeConfigPath = path.join(fixtureRoot, "active-config.toml");
  const projectConfigPath = path.join(fixtureRoot, "selected.yaml");
  const expiredProjectConfigPath = path.join(fixtureRoot, "expired.yaml");
  const startLogPath = path.join(fixtureRoot, "fake-codex-started.jsonl");
  const exitLogPath = path.join(fixtureRoot, "fake-codex-exited.jsonl");
  const restartControlPath = path.join(
    fixtureRoot,
    "fake-codex-restart-control.txt",
  );
  const signalCheckpointControlPath = path.join(
    fixtureRoot,
    "fake-codex-signal-checkpoint-control.txt",
  );
  const fakeCodexPath = path.join(fixtureRoot, "fake-codex.mjs");
  const pythonWrapperPath = path.join(fixtureRoot, "python-wrapper ");
  const cancelFailureControlPath = path.join(
    fixtureRoot,
    "fail-next-cancel-scan",
  );
  const cancelLogPath = path.join(fixtureRoot, "cancel-scan-calls.jsonl");
  const completionFailureControlPath = path.join(
    fixtureRoot,
    "fail-next-complete-scan",
  );
  const workbenchLaunchLogPath = path.join(
    fixtureRoot,
    "workbench-launches.jsonl",
  );
  const serverBundlePath = path.join(
    installedPluginRoot,
    "mcp",
    `.deep-scan-stdio-test-${randomUUID()}.cjs`,
  );
  const threadId = "deep-scan-stdio-lifecycle-thread";

  await mkdir(targetPath, { recursive: true });
  await mkdir(failedTargetPath, { recursive: true });
  await mkdir(expiredTargetPath, { recursive: true });
  await mkdir(path.join(codexHome, "codex-security"), { recursive: true });
  for (const directory of [
    "scripts",
    "references",
    "schemas",
    "shared",
    ".codex-plugin",
  ]) {
    await cp(
      path.join(pluginRoot, directory),
      path.join(installedPluginRoot, directory),
      { recursive: true },
    );
  }
  const parentSandbox = readOnlyParentSandboxState(pluginRoot);
  parentSandboxState = {
    ...parentSandbox,
    permissionProfile: {
      ...parentSandbox.permissionProfile,
      file_system: {
        ...parentSandbox.permissionProfile.file_system,
        entries: [
          ...parentSandbox.permissionProfile.file_system.entries,
          { path: { type: "path", path: codexHome }, access: "deny" },
          {
            path: { type: "path", path: path.join(stateDir, "codex-home") },
            access: "deny",
          },
        ],
      },
    },
  };
  await writeFile(path.join(targetPath, "fixture.py"), "print('fixture')\n");
  await writeFile(
    path.join(failedTargetPath, "fixture.py"),
    "print('failure fixture')\n",
  );
  await writeFile(
    path.join(codexHome, "codex-security", "config.toml"),
    `[deep_scan]
workers = 1
subagents = 0
stop_after_no_new = 2
max_discovery_runs = 2
`,
  );
  await writeFile(
    path.join(codexHome, `${threadId}.jsonl`),
    [
      { type: "session_meta", payload: { id: threadId } },
      {
        type: "turn_context",
        payload: {
          turn_id: "active-parent-turn",
          cyber_access_program: "daybreak_red",
        },
      },
      {
        type: "turn_context",
        payload: {
          turn_id: "another-parent-turn",
          cyber_access_program: "standard",
        },
      },
    ]
      .map((record) => JSON.stringify(record))
      .join("\n") + "\n",
  );
  await writeFakeCodex(fakeCodexPath);
  await writeFile(projectConfigPath, "scan: {max_time_minutes: 30}\n");
  await writeFile(
    expiredProjectConfigPath,
    "scan: {mode: deep, max_time_minutes: 0.000001}\n",
  );
  await writeFile(
    runtimeConfigPath,
    `model_reasoning_summary = "detailed"
profile = "selected"
[profiles.selected]
model_reasoning_summary = "none"
service_tier = "ultrafast"
`,
  );
  await writePythonWrapper(`${pythonWrapperPath}.mjs`);
  await symlink(`${pythonWrapperPath}.mjs`, pythonWrapperPath);
  await buildServer(serverBundlePath, {
    target: "node20",
    alias: {
      "#validation-runtime": path.resolve(
        mcpAppRoot,
        "../../../sdk/typescript/src/plugin-validation.ts",
      ),
    },
  });

  const environment = {
    ...process.env,
    OPENAI_API_KEY: "synthetic-stdio-key",
    CODEX_API_KEY: "",
    CODEX_CLI_PATH: fakeCodexPath,
    CODEX_HOME: codexHome,
    CODEX_SECURITY_CONFIG_PATH: runtimeConfigPath,
    CODEX_SECURITY_PLUGIN_ROOT: pluginRoot,
    CODEX_SECURITY_SCAN_ROOT: scanRoot,
    CODEX_SECURITY_STATE_DIR: stateDir,
    PYTHON: pythonWrapperPath,
    CODEX_SECURITY_PYTHON_COMMAND: pythonWrapperPath,
    REAL_PYTHON: process.env.PYTHON?.trim() || "python3",
    FAKE_WORKBENCH_CANCEL_FAILURE_CONTROL: cancelFailureControlPath,
    FAKE_WORKBENCH_CANCEL_LOG: cancelLogPath,
    FAKE_WORKBENCH_COMPLETION_FAILURE_CONTROL: completionFailureControlPath,
    FAKE_WORKBENCH_LAUNCH_LOG: workbenchLaunchLogPath,
    FAKE_CODEX_EXIT_LOG: exitLogPath,
    FAKE_CODEX_RESTART_CONTROL: restartControlPath,
    FAKE_CODEX_SIGNAL_CHECKPOINT_CONTROL: signalCheckpointControlPath,
    FAKE_CODEX_START_LOG: startLogPath,
  };
  const server = startServer(serverBundlePath, environment);

  try {
    const initialized = await server.initialize("deep-scan-stdio-lifecycle", {
      elicitation: { form: {} },
    });
    assert.deepEqual(
      initialized.result.capabilities.experimental["codex/sandbox-state-meta"],
      {},
    );
    assert.deepEqual(
      initialized.result.capabilities.extensions["com.openai"],
      {},
    );
    assert.deepEqual(initialized.result.capabilities.logging, {});

    for (const [id, reason, sandboxState] of [
      [2, "missing", null],
      [
        3,
        "unsupported",
        {
          permissionProfile: { type: "disabled" },
          sandboxCwd: pathToFileURL(pluginRoot).href,
        },
      ],
    ] as const) {
      const response = await server.callTool(
        id,
        startDeepScan(
          {
            targetPath,
            scope: ".",
            userContext: `${reason} parent sandbox fixture`,
          },
          threadId,
          undefined,
          sandboxState,
        ),
      );
      assert.match(
        toolError(response),
        /parent.*sandbox|sandbox.*metadata|permission/i,
      );
    }
    assert.deepEqual(await readLogLines(startLogPath), []);

    const missingConfig = await server.callTool(
      4,
      startDeepScan(
        {
          targetPath,
          projectConfigPath: "missing.yaml",
        },
        threadId,
      ),
    );
    assert.equal(missingConfig.result.isError, true);
    assert.match(missingConfig.result.content[0].text, /ENOENT.*missing\.yaml/);
    assert.deepEqual(
      (await runWorkbench(environment, ["list-scans"])).scans,
      [],
    );

    const expired = await server.callTool(
      5,
      startDeepScan(
        {
          targetPath: expiredTargetPath,
          projectConfigPath: expiredProjectConfigPath,
        },
        threadId,
      ),
    );
    assertNoError(expired);
    const expiredScanId = expired.result.structuredContent.scanId;
    const expiredState = await getDeepScan({
      environment,
      scanId: expiredScanId,
      threadId,
    });
    assert.equal(expiredState.terminalReason, "capped");
    assert.equal(expiredState.dispatchedCount, 0);
    assert.equal(
      expired.result.structuredContent.completion.scan.reportAvailable,
      true,
    );
    const coverage = await readFixtureCoverage(expiredState.scanDir, stateDir);
    const limitation = coverage.deferred[0].reason;
    assert.match(limitation, /discovery time limit elapsed/);
    const manifest = await readJson(
      path.join(expiredState.scanDir, "scan-manifest.json"),
    );
    assert.ok(manifest.scan.scope.limitations?.includes(limitation));
    const report = await readFile(
      path.join(expiredState.scanDir, "report.md"),
      "utf8",
    );
    assert.ok(report.includes(limitation));
    assert.deepEqual(await readLogLines(startLogPath), []);

    const targetRequest = {
      targetPath,
      scope: ".",
      userContext: "stdio lifecycle fixture",
      projectConfigPath,
    };
    server.sendRequest(
      10,
      "tools/call",
      startDeepScan(targetRequest, threadId, {
        "x-codex-turn-metadata": {
          model: "gpt-5.5",
          reasoning_effort: "xhigh",
          thread_id: threadId,
          turn_id: "active-parent-turn",
          service_tier: "default",
        },
      }),
    );

    const scanId = await waitForScanId({
      server,
      excludedScanIds: [expiredScanId],
    });
    const competing = await server.request(
      9,
      "tools/call",
      toolCall(
        "start_codex_security_deep_scan",
        { targetPath },
        "competing-thread",
      ),
    );
    assertNoError(competing);
    assert.equal(competing.result.structuredContent.confirmationRequired, true);
    assert.deepEqual(
      competing.result.structuredContent.otherRunningDeepScans.map(
        (scan: { scanId: string }) => scan.scanId,
      ),
      [scanId],
    );
    const competingWorkspace = randomUUID();
    const appThread = "competing-app-thread";
    await runWorkbench(environment, [
      "create-workspace",
      "--workspace-id",
      competingWorkspace,
      "--thread-id",
      appThread,
    ]);
    const saveCompetingWorkspace = (mode = "deep") =>
      runWorkbench(environment, [
        "save-workspace",
        "--workspace-id",
        competingWorkspace,
        "--target-path",
        targetPath,
        "--scope",
        ".",
        "--mode",
        mode,
      ]);
    await saveCompetingWorkspace();
    const formIds = new Set<string>();
    for (const [requestId, choice, changeSetup] of [
      [6, "dismissed"],
      [7, "Cancel (Recommended)"],
      [108, "Continue", true],
      [8, "Continue"],
    ] as const) {
      server.sendRequest(
        requestId,
        "tools/call",
        toolCall(
          "start_codex_security_scan",
          { sessionId: competingWorkspace },
          appThread,
        ),
      );
      const form = await server.waitForMessage(
        (message) =>
          message.method === "elicitation/create" && !formIds.has(message.id),
      );
      formIds.add(form.id);
      assert.ok(form.params.message.includes(targetPath));
      if (changeSetup) await saveCompetingWorkspace("standard");
      server.sendResponse(
        form.id,
        choice === "dismissed"
          ? { action: "cancel" }
          : { action: "accept", content: { concurrent_deep_scan: choice } },
      );
      const answer = await server.waitForResponse(requestId);
      if (changeSetup) {
        assert.match(toolError(answer), /current workspace setup/);
        await saveCompetingWorkspace();
        continue;
      }
      assertNoError(answer);
      const result = answer.result.structuredContent;
      if (choice === "Continue") {
        await runWorkbench(environment, [
          "cancel-scan",
          "--scan-id",
          result.workspace.results.scanId,
        ]);
      } else if (choice === "dismissed") {
        assert.equal(result.confirmationRequired, true);
        assert.equal(typeof result.workspaceVersion, "string");
      } else {
        assert.equal(result.status, "cancelled");
      }
    }
    await waitForDeepScanWorker({ environment, scanId, threadId });
    const [startedWorker] = await waitForJsonLines(startLogPath, 1);
    assert.equal(startedWorker.hasExpectedApiKey, true);
    const workerContext = discoveryPromptContext(startedWorker.stdin);
    assert.match(startedWorker.stdin, /record_codex_security_scan_draft/);
    const startedState = await getDeepScan({ environment, scanId, threadId });
    assert.equal(startedState.config.maxTimeHours, 0.5);
    assert.ok(startedState.scanDir.startsWith(scanRoot + path.sep));
    await rm(projectConfigPath);
    const startedArtifactRoot = startedState.workers.find(
      (worker: PersistedDeepScanWorker) => worker.kind === "discovery",
    )?.artifactDir;
    assert.equal(typeof startedArtifactRoot, "string");
    // Another client can replace this shared install while the scan is active.
    await writeFile(
      path.join(installedPluginRoot, "scripts", "workbench_db.py"),
      'raise RuntimeError("Installed plugin helpers replaced during another scan")\n',
    );
    assert.equal(workerContext.pluginRoot, pluginRoot);
    assert.equal(startedWorker.readCoreScanReference, true);
    assert.equal(workerContext.targetPath, await realpath(targetPath));
    assert.deepEqual(workerContext.includePaths, ["."]);
    assert.equal(workerContext.scanId, scanId);
    for (const field of [
      "artifactDir",
      "threatModelPath",
      "inScopeFilesPath",
      "candidateLedgerPath",
    ]) {
      assert.equal(Object.hasOwn(workerContext, field), false);
    }
    await assert.rejects(
      readFile(
        path.join(
          startedArtifactRoot,
          "artifacts",
          "02_discovery",
          "in_scope_files.txt",
        ),
      ),
      { code: "ENOENT" },
    );
    assertFlagPair(startedWorker.argv, "--model", "gpt-5.5");
    assertConfigOverrides(startedWorker.argv, { service_tier: "ultrafast" });
    assertFlagPair(
      startedWorker.argv,
      "--cyber-access-program",
      "daybreak_red",
    );
    assert.equal(
      startedWorker.argv.includes('model_reasoning_effort="xhigh"'),
      true,
    );
    assert.equal(
      startedWorker.argv.includes('model_reasoning_summary="none"'),
      true,
    );
    assertReadOnlyWorkerInvocation(
      startedWorker.argv,
      codexHome,
      stateDir,
      scanId,
    );
    assertWorkerArtifactEnvironment(
      startedWorker.argv,
      pluginRoot,
      pythonWrapperPath,
    );

    await rm(path.join(installedPluginRoot, "references"), {
      recursive: true,
    });
    await rm(path.join(installedPluginRoot, "schemas"), { recursive: true });

    // Discovery progress is admitted once the first complete Standard worker is active.
    await server.callSuccessfulTool(
      15,
      toolCall(
        "update_codex_security_scan_progress",
        {
          scanId,
          phase: "discovery",
          reviewItemsTotal: 6,
          reviewItemsCompleted: 0,
        },
        threadId,
      ),
    );
    const discoveryScan = await getScan(environment, scanId);
    assert.equal(discoveryScan.progress.phase, "discovery");
    assert.equal(discoveryScan.progress.coverage.worklistRows, 6);

    // Stopping the original model response detaches only that long-poll waiter.
    server.notify("notifications/cancelled", {
      requestId: 10,
      reason: "detach the first Deep Scan waiter",
    });
    await delay(150);

    const stillRunning = await getDeepScan({ environment, scanId, threadId });
    assert.equal(stillRunning.status, "running");
    assert.equal(stillRunning.cancelRequested, false);
    assert.equal(stillRunning.workers.length, 1);
    assert.equal(stillRunning.workers[0].kind, "discovery");
    assert.equal(stillRunning.workers[0].status, "running");
    assertProcessAlive(startedWorker.pid);
    assert.equal((await readLogLines(startLogPath)).length, 1);

    // Both forms rejoin the same coordinator after the selected file is removed.
    server.sendRequest(
      11,
      "tools/call",
      startDeepScan(targetRequest, threadId),
    );
    server.sendRequest(12, "tools/call", startDeepScan({ scanId }, threadId));
    await waitFor(
      () =>
        server.stderrEvents().filter(scanEvent(scanId, "coordinator_joined"))
          .length >= 2,
      "both callers to join the coordinator",
    );
    assert.equal((await readLogLines(startLogPath)).length, 1);

    const rejectedWrongThreadCancel = await server.callTool(
      1312,
      toolCall("cancel_codex_security_scan", { scanId }, "another-thread"),
    );
    assert.match(
      toolError(rejectedWrongThreadCancel),
      /owned by another continuation|owning Codex thread/,
    );
    assertProcessAlive(startedWorker.pid);

    await writeFile(signalCheckpointControlPath, "write-on-signal\n");
    await writeFile(cancelFailureControlPath, "fail\n");
    const failedCancel = await server.callTool(
      1313,
      toolCall("cancel_codex_security_scan", { scanId }, threadId),
    );
    assert.match(toolError(failedCancel), /injected cancel-scan failure/);
    await delay(150);
    const [failedFirstJoin, failedSecondJoin] = await Promise.all([
      server.waitForResponse(11),
      server.waitForResponse(12),
    ]);
    for (const failedJoin of [failedFirstJoin, failedSecondJoin]) {
      const failureText = toolError(failedJoin);
      assert.equal(failedJoin.result?.structuredContent, undefined);
      assert.match(failureText, /injected cancel-scan failure/);
    }
    const stillDurablyRunning = await getScan(environment, scanId);
    assert.equal(stillDurablyRunning.progress.status, "running");
    assert.equal(
      (await getDeepScan({ environment, scanId, threadId })).cancelRequested,
      false,
    );

    await server.callSuccessfulTool(
      1314,
      toolCall("cancel_codex_security_scan", { scanId }, threadId),
    );
    assert.equal(
      (await readLogLines(cancelLogPath)).length,
      2,
      "each cancellation request must invoke the durable transition exactly once",
    );

    const [exitedWorker] = await waitForJsonLines(exitLogPath, 1);
    assert.equal(exitedWorker.pid, startedWorker.pid);
    assert.match(exitedWorker.signal, /^SIG(?:INT|TERM)$/);
    await waitFor(
      () =>
        server
          .stderrEvents()
          .some(scanEvent(scanId, "coordinator_unhandled_error")),
      "cancellation persistence failure to reach the coordinator",
    );
    const canceledManifest = await readJson(
      startedState.scanDir,
      "scan-manifest.json",
    );
    assert.equal(
      Object.keys(canceledManifest.scan.preservedSources ?? {}).some((source) =>
        source.endsWith(
          `deep_discovery/workers/discovery-0001/output/checkpoints/${"a".repeat(64)}.json`,
        ),
      ),
      true,
      "cancellation must retain a checkpoint committed while the worker exits",
    );
    await rm(signalCheckpointControlPath, { force: true });

    const canceledState = await getDeepScan({ environment, scanId, threadId });
    assert.equal(canceledState.status, "canceled");
    assert.equal(canceledState.cancelRequested, true);
    assert.equal(
      canceledState.workers.some(
        (worker: PersistedDeepScanWorker) => worker.kind === "setup",
      ),
      false,
    );
    assert.equal(
      canceledState.workers.every(
        (worker: PersistedDeepScanWorker) => worker.status === "canceled",
      ),
      true,
    );

    const lateJoin = await server.callTool(
      14,
      startDeepScan({ scanId }, threadId),
    );
    assertCanceled(lateJoin, scanId, startedState.scanDir);
    assert.equal((await readLogLines(startLogPath)).length, 1);

    const failureThreadId = "deep-scan-stdio-failure-thread";
    await writeFile(
      projectConfigPath,
      "scan: {validation: {provider: continuum, continuum: {environment_id: synthetic, include_local_validation: true}}}\n",
    );
    server.sendRequest(
      20,
      "tools/call",
      startDeepScan(
        {
          targetPath: failedTargetPath,
          scope: ".",
          userContext: "stdio failure fixture",
          projectConfigPath,
        },
        failureThreadId,
        {
          "x-codex-turn-metadata": {
            model: "gpt-5.6-sol",
            reasoning_effort: "high",
          },
        },
      ),
    );
    const failedScanId = await waitForScanId({
      server,
      requestId: 20,
      excludedScanIds: [expiredScanId, scanId],
    });
    const failedOwner = {
      environment,
      scanId: failedScanId,
      threadId: failureThreadId,
    };
    await waitForDeepScanWorker(failedOwner);
    const startedWorkers = await waitForJsonLines(startLogPath, 2);
    const failedWorker = startedWorkers[1];
    const failedWorkerContext = discoveryPromptContext(failedWorker.stdin);
    const activeFailureState = await getDeepScan(failedOwner);
    const failedArtifactRoot = activeFailureState.workers.find(
      (worker: PersistedDeepScanWorker) => worker.kind === "discovery",
    )?.artifactDir;
    assert.equal(typeof failedArtifactRoot, "string");
    assert.equal(failedWorkerContext.pluginRoot, pluginRoot);
    assert.equal(failedWorker.readCoreScanReference, true);
    assert.equal(
      failedWorkerContext.targetPath,
      await realpath(failedTargetPath),
    );
    assert.equal(failedWorkerContext.scanId, failedScanId);
    assert.equal(Object.hasOwn(failedWorkerContext, "inScopeFilesPath"), false);
    await assert.rejects(
      readFile(
        path.join(
          failedArtifactRoot,
          "artifacts",
          "02_discovery",
          "in_scope_files.txt",
        ),
      ),
      { code: "ENOENT" },
    );
    assertFlagPair(failedWorker.argv, "--model", "gpt-5.6-sol");
    assert.equal(
      failedWorker.argv.includes('model_reasoning_effort="high"'),
      true,
    );
    assertReadOnlyWorkerInvocation(
      failedWorker.argv,
      codexHome,
      stateDir,
      failedScanId,
    );
    assert.equal(activeFailureState.workers.length, 1);
    assert.equal(activeFailureState.workers[0].kind, "discovery");
    assert.equal(activeFailureState.workers[0].status, "running");
    // Withdrawing permission must notify the joining caller before local work finishes.
    await writeFile(projectConfigPath, "{}");
    const conflict = await server.callSuccessfulTool(
      201,
      startDeepScan(
        { targetPath: failedTargetPath, projectConfigPath },
        failureThreadId,
      ),
    );
    assert.equal(conflict.structuredContent.scanId, failedScanId);
    assert.match(
      JSON.stringify(conflict.content),
      /Automatic Continuum validation is disabled/,
    );
    assert.equal(server.response(20), undefined);
    assertProcessAlive(failedWorker.pid);

    const failureMessage = "fixture unrecoverable failure\0source";
    await server.callSuccessfulTool(
      21,
      toolCall(
        "fail_codex_security_scan",
        { scanId: failedScanId, message: failureMessage },
        failureThreadId,
      ),
    );

    const failedWaiter = await server.waitForResponse(20);
    const failureText = toolError(failedWaiter);
    assert.equal(failedWaiter.result?.structuredContent, undefined);
    assert.match(failureText, /fixture unrecoverable failure/);
    assert.match(failureText, /no successful discovery manifest was returned/);
    const failedContext = await server.callSuccessfulTool(
      211,
      toolCall(
        "get_codex_security_scan_context",
        { scanId: failedScanId },
        failureThreadId,
      ),
    );
    assert.equal(
      failedContext.structuredContent.scan.progress.status,
      "failed",
    );
    const exitedWorkers = await waitForJsonLines(exitLogPath, 2);
    assert.equal(exitedWorkers[1].pid, failedWorker.pid);
    assert.match(exitedWorkers[1].signal, /^SIG(?:INT|TERM)$/);
    await waitFor(
      () =>
        server
          .stderrEvents()
          .some(scanEvent(failedScanId, "coordinator_cleanup_settled")),
      "externally failed coordinator cleanup to settle",
    );

    const failedState = await getDeepScan(failedOwner);
    assert.equal(failedState.status, "failed");
    assert.equal(failedState.error, failureMessage);
    assert.equal(
      failedState.workers.some(
        (worker: PersistedDeepScanWorker) => worker.kind === "setup",
      ),
      false,
    );
    assert.equal(
      failedState.workers.every(
        (worker: PersistedDeepScanWorker) =>
          !["queued", "running"].includes(worker.status),
      ),
      true,
    );

    const failedLateJoin = await server.callTool(
      22,
      startDeepScan({ scanId: failedScanId }, failureThreadId),
    );
    const failedLateJoinText = toolError(failedLateJoin);
    assert.equal(failedLateJoin.result?.structuredContent, undefined);
    assert.match(failedLateJoinText, /fixture unrecoverable failure/);
    assert.match(
      failedLateJoinText,
      /Do not call complete_codex_security_scan/,
    );

    const toolList = await server.request(23, "tools/list");
    assertNoError(toolList);
    assert.equal(
      toolList.result.tools.some(
        (tool: { name: string }) =>
          tool.name === "start_codex_security_deep_scan",
      ),
      true,
      "the MCP server must remain responsive after canceling one scan",
    );

    const resumedThreadId = "deep-scan-stdio-resumed-thread";
    const opened = await server.callSuccessfulTool(
      24,
      toolCall(
        "open_codex_security_workspace",
        { targetPath, scope: ".", mode: "deep" },
        resumedThreadId,
      ),
    );
    const sessionId = opened.structuredContent.workspace.id;
    await server.callSuccessfulTool(
      25,
      toolCall(
        "submit_codex_security_setup",
        { sessionId, targetPath, scope: ".", mode: "deep" },
        resumedThreadId,
      ),
    );
    const started = await server.callSuccessfulTool(
      26,
      toolCall("start_codex_security_scan", { sessionId }, resumedThreadId),
    );
    const resumedScan = started.structuredContent.workspace.results;
    const resumedScanId = resumedScan.scanId;
    assert.ok(resumedScan.scanDir.startsWith(scanRoot + path.sep));
    await chmod(resumedScan.scanDir, 0o755);
    const handoffClaimToken = randomUUID();
    for (const [id, name, arguments_] of [
      [
        27,
        "claim_codex_security_scan_handoff_delivery",
        {
          scanId: resumedScanId,
          claimToken: handoffClaimToken,
        },
      ],
      [
        28,
        "attach_codex_security_scan_continuation_thread",
        {
          scanId: resumedScanId,
          claimToken: handoffClaimToken,
          threadId: resumedThreadId,
        },
      ],
    ] as const) {
      await server.callSuccessfulTool(
        id,
        toolCall(name, arguments_, resumedThreadId),
      );
    }

    const restartStartIndex = (await readLogLines(startLogPath)).length;
    const resumeDeepScan = (metadata: Record<string, unknown>) =>
      startDeepScan(
        { scanId: resumedScanId, handoffClaimToken },
        resumedThreadId,
        metadata,
      );
    const resumedOwner = {
      environment,
      scanId: resumedScanId,
      threadId: resumedThreadId,
    };
    await writeFile(restartControlPath, "before-restart");
    const holdClaimForMeasurement = (pid: number) =>
      writeFile(`${workbenchLaunchLogPath}.${pid}.hold-claim`, "");
    await holdClaimForMeasurement(server.pid!);
    server.sendRequest(
      29,
      "tools/call",
      resumeDeepScan({
        "x-codex-turn-metadata": {
          model: "gpt-5.6-sol",
          reasoning_effort: "high",
        },
        "codex/turn-service-tier": "default",
      }),
    );
    let partial;
    await waitFor(async () => {
      if (
        !server
          .stderrEvents()
          .some(scanEvent(resumedScanId, "coordinator_started"))
      )
        return false;
      partial = await getDeepScan(resumedOwner);
      return (
        partial.workers.some(
          (worker: PersistedDeepScanWorker) => worker.status === "succeeded",
        ) &&
        partial.workers.some(
          (worker: PersistedDeepScanWorker) => worker.status === "running",
        )
      );
    }, "one completed discovery and one interrupted discovery");
    const completedWorker = partial!.workers.find(
      (worker: PersistedDeepScanWorker) => worker.status === "succeeded",
    );
    const interruptedWorker = partial!.workers.find(
      (worker: PersistedDeepScanWorker) =>
        worker.kind === "discovery" && worker.status === "running",
    );
    assert.ok(interruptedWorker);
    const completedDraft = await readJson(completedWorker.resultManifestPath);
    assert.equal(completedDraft.scanId, resumedScanId);
    assert.deepEqual(completedDraft.findings, []);
    await server.stop();
    assert.throws(
      () => process.kill(server.pid!, 0),
      "the original MCP server must have exited",
    );
    const paused = await getScan(environment, resumedScanId);
    assert.deepEqual(
      [paused.progress.status, paused.progress.phase],
      ["running", "discovery"],
    );
    assert.deepEqual(paused.progress.independentReviews, {
      completed: 1,
      active: 0,
      maximum: 2,
      consolidating: false,
    });
    assert.deepEqual(
      [paused.reportAvailable, paused.findingCount, paused.artifacts],
      [false, 0, {}],
    );
    const manifestPath = path.join(resumedScan.scanDir, "scan-manifest.json");
    await assert.rejects(readFile(manifestPath), { code: "ENOENT" });
    await rm(
      path.join(
        resumedScan.scanDir,
        "artifacts",
        "deep_discovery",
        `coordinator-heartbeat-${partial!.coordinatorGeneration}.json`,
      ),
      { force: true },
    );
    await execFileAsync(process.env.PYTHON?.trim() || "python3", [
      "-c",
      "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('UPDATE deep_scan_runs SET updated_at = ? WHERE scan_id = ?', ('2000-01-01T00:00:00Z',sys.argv[2])); c.commit()",
      path.join(stateDir, "workbench.sqlite3"),
      resumedScanId,
    ]);
    await writeFile(restartControlPath, "after-restart");

    const resumedStartIndex = (await readJsonLines(startLogPath)).length;
    const restartedServer = startServer(serverBundlePath, environment);
    try {
      await restartedServer.initialize("deep-scan-restarted-artifacts");
      await holdClaimForMeasurement(restartedServer.pid!);
      restartedServer.sendRequest(
        2,
        "tools/call",
        resumeDeepScan({
          "x-codex-turn-metadata": {
            model: "gpt-6.1-sol",
            reasoning_effort: "max",
          },
          "codex/turn-service-tier": "fast",
        }),
      );
      await waitFor(
        () =>
          restartedServer
            .stderrEvents()
            .some(scanEvent(resumedScanId, "coordinator_started")),
        "the resumed coordinator to start before detaching its waiter",
      );
      restartedServer.notify("notifications/cancelled", {
        requestId: 2,
        reason: "the owning response ended before coordinator completion",
      });
      await waitFor(async () => {
        const run = await getDeepScan(resumedOwner);
        if (run.status === "failed") throw new Error(run.error);
        return run.status === "succeeded";
      }, "the detached coordinator to persist its successful aggregate");
      await waitFor(async () => {
        const scan = await getScan(environment, resumedScanId);
        return scan.progress.status === "complete";
      }, "the detached coordinator to finalize without another tool call");
      const sealedBeforeRejoin = await readFile(manifestPath, "utf8");
      const reportBeforeRejoin = await readFile(
        path.join(resumedScan.scanDir, "report.md"),
        "utf8",
      );
      const resumed = await restartedServer.callSuccessfulTool(
        3,
        resumeDeepScan({
          "x-codex-turn-metadata": {
            model: "gpt-6.1-sol",
            reasoning_effort: "max",
          },
        }),
      );
      const scanRows = await execFileAsync(
        process.env.PYTHON?.trim() || "python3",
        [
          "-c",
          `import json, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
scan = (sys.argv[2],)
parent = db.execute("SELECT model, reasoning_effort, instruction_digest FROM scans WHERE id = ?", scan).fetchone()
workers = db.execute("SELECT id, instruction_digest FROM deep_scan_workers WHERE scan_id = ? AND kind = 'discovery' AND started_at IS NOT NULL", scan)
print(json.dumps([*parent, list(workers)]))`,
          path.join(stateDir, "workbench.sqlite3"),
          resumedScanId,
        ],
      );
      const [model, effort, parentDigest, workerRows] = JSON.parse(
        scanRows.stdout,
      );
      assert.deepEqual([model, effort], ["gpt-6.1-sol", "max"]);
      assert.match(parentDigest, /^sha256:[a-f0-9]{64}$/);
      const instructions = resumed.structuredContent.instructions;
      assert.match(
        instructions,
        /Do not call complete_codex_security_scan again/,
      );
      const completion = resumed.structuredContent.completion;
      const sealed = await runWorkbench(environment, [
        "get-scan",
        "--scan-id",
        resumedScanId,
      ]);
      const { accountRateLimits: _limits, ...usage } = sealed.scan.usage;
      // The synthetic workers report their tokens; the parent has no usage receipt.
      assert.equal(usage.coverage, "partial");
      assert.ok(usage.inputTokens > 0);
      assert.ok(usage.warnings.length);
      assert.deepEqual(completion, {
        scan: {
          progress: { status: "complete" },
          reportAvailable: true,
          usage,
        },
      });
      assert.deepEqual(resumed.structuredContent, {
        scanId: resumedScanId,
        scanDir: resumedScan.scanDir,
        completedAudits: 2,
        terminalReason: "saturated",
        manifestPath,
        reportPath: path.join(resumedScan.scanDir, "report.md"),
        instructions,
        completion,
      });
      assert.deepEqual(resumed.content, [{ type: "text", text: instructions }]);
      assert.equal(
        resumed.content.some((item: { text: string }) =>
          item.text.includes(resumedScanId),
        ),
        true,
        "the successful tool response must expose the authoritative scan ID",
      );
      const finished = await getDeepScan(resumedOwner);
      assert.equal(finished.status, "succeeded");
      assert.equal((await stat(resumedScan.scanDir)).mode & 0o777, 0o755);
      assert.equal(
        finished.coordinatorGeneration,
        partial!.coordinatorGeneration + 1,
      );
      assert.equal(finished.dispatchedCount, 2);
      const successfulDiscoveries = finished.workers.filter(
        (worker: PersistedDeepScanWorker) =>
          worker.kind === "discovery" && worker.status === "succeeded",
      );
      assert.equal(successfulDiscoveries.length, 2);
      assert.equal(successfulDiscoveries[0].id, completedWorker.id);
      assert.equal(
        finished.workers.some(
          (worker: PersistedDeepScanWorker) =>
            worker.kind === "dedup" && worker.status === "succeeded",
        ),
        true,
      );
      await assert.rejects(
        readFile(
          path.join(
            resumedScan.scanDir,
            "artifacts",
            "02_discovery",
            "in_scope_files.txt",
          ),
        ),
        { code: "ENOENT" },
      );
      assert.deepEqual(
        (await readJson(resumedScan.scanDir, "findings.json")).findings,
        [],
      );
      const completedScan = resumed.structuredContent;
      const sealedManifest = await readJson(completedScan.manifestPath);
      assert.equal(sealedManifest.scan.status, "completed");
      const helperLaunches = await readLogLines(workbenchLaunchLogPath);
      assert.deepEqual(
        new Set(workerRows.map(([id]: [string, string]) => id)),
        new Set([
          interruptedWorker.id,
          ...successfulDiscoveries.map(
            (worker: PersistedDeepScanWorker) => worker.id,
          ),
        ]),
      );
      for (const [id, digest] of workerRows) {
        const firstRunning = helperLaunches.find(
          ({ workbenchArgs: args }) =>
            args[0] === "upsert-deep-scan-worker" &&
            args[args.indexOf("--worker-id") + 1] === id &&
            args[args.indexOf("--status") + 1] === "running",
        );
        assert.equal(firstRunning?.workerInstructionDigest, parentDigest, id);
        assert.equal(digest, parentDigest, id);
      }
      assert.deepEqual(sealedManifest.scan.producer.instructionDigests, [
        parentDigest,
      ]);
      assert.ok(sealedManifest.scan.artifacts.length);
      const report = await readFile(
        path.join(completedScan.scanDir, "report.md"),
        "utf8",
      );
      assert.ok(report.length > 0);
      assert.equal(await readFile(manifestPath, "utf8"), sealedBeforeRejoin);
      assert.equal(report, reportBeforeRejoin);
      for (const command of ["get-scan", "write-scan-draft", "complete-scan"]) {
        const launches = helperLaunches.filter(
          (launch) => launch.workbenchArgs[0] === command,
        );
        assert.ok(launches.length > 0);
        for (const launch of launches) {
          assert.deepEqual(launch.args.slice(0, 2), ["-B", "-c"]);
          assert.equal(launch.args.at(-1), workbenchPath);
          assert.equal(launch.args.length, 4);
          assert.equal(launch.cwd, pluginRoot);
        }
      }
      const executions = (await readLogLines(startLogPath)).slice(
        restartStartIndex,
      );
      for (const [index, execution] of executions.entries()) {
        const afterRestart = index + restartStartIndex >= resumedStartIndex;
        assertConfigOverrides(execution.argv, { service_tier: "default" });
        assertReadOnlyWorkerInvocation(
          execution.argv,
          codexHome,
          stateDir,
          resumedScanId,
        );
        assert.equal(execution.readCoreScanReference, true);
        const context = discoveryPromptContext(execution.stdin);
        if (context.workerLabel) {
          assert.equal(context.pluginRoot, pluginRoot);
          assert.deepEqual(context.includePaths, ["."]);
        }
        assertWorkerArtifactEnvironment(
          execution.argv,
          pluginRoot,
          pythonWrapperPath,
        );
        assertFlagPair(
          execution.argv,
          "--model",
          afterRestart ? "gpt-6.1-sol" : "gpt-5.6-sol",
        );
        assert.ok(
          execution.argv.includes(
            `model_reasoning_effort=${JSON.stringify(afterRestart ? "max" : "high")}`,
          ),
        );

        assert.equal(
          execution.argv.includes('model_reasoning_summary="none"'),
          true,
        );
      }
      assert.equal(
        executions.filter(
          (execution) =>
            discoveryPromptContext(execution.stdin).workerLabel ===
            "discovery-0001",
        ).length,
        1,
      );
      const retryTarget = path.join(fixtureRoot, "completion-retry-target");
      await mkdir(retryTarget);
      await writeFile(
        path.join(retryTarget, "source.py"),
        "# Synthetic completion retry\n",
      );
      await writeFile(completionFailureControlPath, "fail\n");
      const completionFailed = await restartedServer.callTool(
        4,
        startDeepScan({ targetPath: retryTarget }, resumedThreadId),
      );
      assert.equal(completionFailed.result?.isError, true);
      assert.match(
        JSON.stringify(completionFailed.result.content),
        /injected complete-scan failure/,
      );
      const retryScanId = completionFailed.result.structuredContent?.scanId;
      assert.ok(
        retryScanId,
        "the caller needs the scan ID to retry finalization",
      );
      assert.ok(completionFailed.result.content[0].text.includes(retryScanId));
      const retryRun = await getDeepScan({
        environment,
        scanId: retryScanId,
        threadId: resumedThreadId,
      });
      assert.equal(retryRun.status, "succeeded");
      const pending = await getScan(environment, retryScanId);
      assert.equal(pending.progress.status, "running");
      assert.equal(pending.reportAvailable, false);
      const workerCountBeforeRetry = (await readLogLines(startLogPath)).length;
      await writeFile(
        path.join(retryTarget, "source.py"),
        "# Target changed after the failed completion\n",
      );
      const retry = await restartedServer.callSuccessfulTool(
        5,
        startDeepScan({ scanId: retryScanId }, resumedThreadId),
      );
      assert.equal(retry.structuredContent.scanId, retryScanId);
      assert.equal(
        retry.structuredContent.completion.scan.progress.status,
        "complete",
      );
      assert.equal(
        retry.structuredContent.completion.scan.reportAvailable,
        true,
      );
      assert.equal(
        retry.structuredContent.reportPath,
        path.join(retry.structuredContent.scanDir, "report.md"),
      );
      assert.equal(
        (await readLogLines(startLogPath)).length,
        workerCountBeforeRetry,
      );
      const deadlineConfig = path.join(fixtureRoot, "deadline.yaml");
      await writeFile(deadlineConfig, "scan: {max_time_minutes: 0.000001}\n");
      const expired = await restartedServer.callTool(
        6,
        startDeepScan(
          { targetPath: retryTarget, projectConfigPath: deadlineConfig },
          "deadline-thread",
        ),
      );
      assertNoError(expired);
      assert.match(
        expired.result.structuredContent.instructions,
        /deadline expired before any Standard scan completed/,
      );
      assert.equal(
        (await readLogLines(startLogPath)).length,
        workerCountBeforeRetry,
      );
    } catch (error) {
      (error as Error).message +=
        `\nRestarted MCP stderr:\n${restartedServer.stderrText()}`;
      throw error;
    } finally {
      await restartedServer.stop();
    }
    await testDetachedTargetReplay(serverBundlePath, environment, targetPath);
    await testCliDeepScanEngine({
      fixtureRoot,
      environment,
      serverBundlePath,
      codexHome,
      restartControlPath,
    });
  } catch (error) {
    (error as Error).message += `\nMCP stderr:\n${server.stderrText()}`;
    throw error;
  } finally {
    await server.stop();
    await rm(serverBundlePath, { force: true });
    await rm(fixtureRoot, { recursive: true, force: true });
    parentSandboxState = readOnlyParentSandboxState(pluginRoot);
  }
}

async function testDetachedTargetReplay(
  serverBundlePath: string,
  environment: NodeJS.ProcessEnv,
  targetPath: string,
) {
  const threadId = "detached-headless-owner";
  const projectConfigPath = path.join(
    path.dirname(targetPath),
    "provider.yaml",
  );
  // The fixture returns no findings, so validation never contacts AWS.
  await writeFile(
    projectConfigPath,
    "scan: {validation: {provider: continuum, continuum: {environment_id: synthetic}}}\n",
  );
  const request = startDeepScan({ targetPath, projectConfigPath }, threadId);
  let server = startServer(serverBundlePath, environment);
  try {
    await server.initialize("detached-target");
    server.sendRequest(2, "tools/call", request);
    const scanId = await waitForScanId({ server, requestId: 2 });
    server.notify("notifications/cancelled", { requestId: 2 });
    await waitFor(async () => {
      const state = await getScan(environment, scanId);
      return state.progress.status === "complete";
    }, "the detached target request to finalize");
    assert.equal(server.response(2)?.result?.structuredContent, undefined);
    const { scanDir } = await getDeepScan({ environment, scanId, threadId });
    await waitFor(
      () => existsSync(path.join(scanDir, "validation.json")),
      "the detached coordinator to finish supplemental validation before rejoin",
    );
    const report = await readFile(path.join(scanDir, "report.md"), "utf8");
    const launches = await readLogLines(environment.FAKE_CODEX_START_LOG!);
    await server.stop();

    server = startServer(serverBundlePath, environment);
    await server.initialize("detached-target-retry");
    const replay = await server.callSuccessfulTool(2, request);
    const completed = replay.structuredContent;
    assert.equal(completed.scanId, scanId);
    assert.equal(completed.scanDir, scanDir);
    assert.equal(completed.completion.scan.reportAvailable, true);
    assert.equal(
      await readFile(path.join(completed.scanDir, "report.md"), "utf8"),
      report,
    );
    assert.equal(
      (await readLogLines(environment.FAKE_CODEX_START_LOG!)).length,
      launches.length,
    );

    server.sendRequest(3, "tools/call", request);
    const fresh = await server.waitForResponse(3, 60_000);
    assertNoError(fresh);
    assert.notEqual(fresh.result.structuredContent.scanId, scanId);
  } finally {
    await server.stop();
  }
}

async function testCliDeepScanEngine({
  fixtureRoot,
  environment,
  serverBundlePath,
  codexHome,
  restartControlPath,
}: {
  fixtureRoot: string;
  environment: NodeJS.ProcessEnv;
  serverBundlePath: string;
  codexHome: string;
  restartControlPath: string;
}) {
  const canonicalRoot = await realpath(fixtureRoot);
  const repository = path.join(canonicalRoot, "cli-engine-target");
  await mkdir(repository);
  await writeFile(
    path.join(repository, "fixture.py"),
    "print('engine fixture')\n",
  );
  const paths = ["api", "background jobs"];
  for (const directory of paths) {
    await mkdir(path.join(repository, directory));
    await writeFile(
      path.join(repository, directory, "source.py"),
      "# scoped fixture\n",
    );
  }
  const severityRubric = {
    markdown: "# Severity\nUse the supplied evidence.\n",
    revision: 7,
    sha256: createHash("sha256")
      .update("# Severity\nUse the supplied evidence.\n")
      .digest("hex"),
  };
  const userContext =
    "  Review café authentication.\r\nPreserve exact context.\t";
  const knowledgeBase = path.join(canonicalRoot, "knowledge-base");
  await mkdir(knowledgeBase);
  await writeFile(
    path.join(knowledgeBase, "context.txt"),
    "Synthetic deployment context.",
  );
  const threadId = "cli-engine-session";
  const register = async (name: string, scoped = false) => {
    const scanDir = path.join(canonicalRoot, name);
    await mkdir(scanDir, { mode: 0o775 });
    await chmod(scanDir, 0o775);
    const registration = await runWorkbench(
      environment,
      [
        "register-cli-scan",
        "--repository",
        repository,
        "--scan-dir",
        scanDir,
        "--registration-json-stdin",
      ],
      JSON.stringify({
        recipe: {
          repository,
          mode: "deep",
          maxCostUsd: 0.004,
          severityRubric,
          target: scoped
            ? { kind: "paths", paths }
            : { kind: "repository", paths: [] },
          config: { model: "gpt-6.1-sol", model_reasoning_effort: "max" },
        },
        userContext,
      }),
    );
    await runWorkbench(environment, [
      "set-scan-thread",
      "--scan-id",
      registration.scanId,
      "--thread-id",
      threadId,
    ]);
    return { scanId: registration.scanId as string, scanDir };
  };
  const request = (scanId: string) => ({
    scanId,
    threadId,
    model: "gpt-6.1-sol",
    reasoningEffort: "max",
    permissionProfile: (parentSandboxState as { permissionProfile: unknown })
      .permissionProfile,
  });
  const engineEnvironment = {
    ...environment,
    CODEX_SECURITY_KNOWLEDGE_BASE: knowledgeBase,
  };
  const launch = (scanId: string, overrides: NodeJS.ProcessEnv = {}) => {
    const execution = execFileAsync(
      process.execPath,
      [serverBundlePath, "--deep-scan-engine"],
      {
        env: { ...engineEnvironment, ...overrides },
        encoding: "utf8",
        timeout: 30_000,
      },
    );
    execution.child.stdin!.write(JSON.stringify(request(scanId)) + "\n");
    return execution;
  };
  const completed = await register("cli-engine-completed", true);
  const startIndex = (await readLogLines(environment.FAKE_CODEX_START_LOG!))
    .length;
  const helperStartIndex = (
    await readLogLines(environment.FAKE_WORKBENCH_LAUNCH_LOG!)
  ).length;
  const verbose = fork(serverBundlePath, ["--deep-scan-engine"], {
    env: engineEnvironment,
    execArgv: [],
    timeout: 30_000,
    silent: true,
  });
  const diagnosticEvents: unknown[] = [];
  verbose.on("message", (event) => diagnosticEvents.push(event));
  const output = Promise.all([
    text(verbose.stdout!),
    text(verbose.stderr!),
    once(verbose, "close"),
  ]);
  verbose.stdin!.write(
    JSON.stringify({ ...request(completed.scanId), diagnosticsVersion: 1 }) +
      "\n",
  );
  const [stdout, stderr, [code]] = await output;
  assert.equal(code, 0, stderr);
  assert.ok(
    diagnosticEvents.some(
      (entry) => (entry as { event: string }).event === "discovery_accepted",
    ),
  );
  assert.ok(
    diagnosticEvents.some(
      (entry) => (entry as { event: string }).event === "coordinator_terminal",
    ),
  );
  const helperLaunches = (
    await readLogLines(environment.FAKE_WORKBENCH_LAUNCH_LOG!)
  ).slice(helperStartIndex);
  assert.ok(helperLaunches.length > 0);
  for (const launch of helperLaunches) {
    assert.deepEqual(launch.args.slice(0, 5), ["-I", "-X", "utf8", "-B", "-c"]);
    assert.equal(launch.args.at(-1), workbenchPath);
    assert.equal(launch.args.length, 7);
    assert.equal(launch.cwd, pluginRoot);
  }
  assert.deepEqual(JSON.parse(stdout), {
    scanId: completed.scanId,
    manifestPath: path.join(completed.scanDir, "scan-manifest.json"),
  });
  const starts = (await readLogLines(environment.FAKE_CODEX_START_LOG!)).slice(
    startIndex,
  );
  assert.deepEqual(
    starts.map((entry) => discoveryPromptContext(entry.stdin).workerLabel),
    ["discovery-0001", "discovery-0002"],
  );
  for (const entry of starts) {
    assertReadOnlyWorkerInvocation(
      entry.argv,
      codexHome,
      environment.CODEX_SECURITY_STATE_DIR!,
      completed.scanId,
    );
    assertFlagPair(entry.argv, "--model", "gpt-6.1-sol");
    assert.ok(entry.argv.includes('model_reasoning_effort="max"'));
    assert.equal(entry.hasExpectedApiKey, true);
    assert.equal(entry.knowledgeBase, knowledgeBase);
    const context = discoveryPromptContext(entry.stdin);
    assert.deepEqual(context.severityRubric, severityRubric);
    assert.deepEqual(context.includePaths, paths);
    assert.equal(context.userContext, userContext);
  }
  const count = (await readLogLines(environment.FAKE_CODEX_START_LOG!)).length;
  const unsealed = await readJson(
    path.join(completed.scanDir, "scan-manifest.json"),
  );
  assert.equal(unsealed.scan.artifacts, undefined);
  await assert.rejects(readFile(path.join(completed.scanDir, "report.md")), {
    code: "ENOENT",
  });
  await launch(completed.scanId);
  assert.equal((await stat(completed.scanDir)).mode & 0o777, 0o775);
  assert.equal(
    (await readLogLines(environment.FAKE_CODEX_START_LOG!)).length,
    count,
  );
  // A resumed SDK scan rejoins through the parent MCP turn after discovery.
  const parent = startServer(serverBundlePath, environment);
  try {
    await parent.initialize("sdk-parent");
    const joined = await parent.callSuccessfulTool(
      2,
      startDeepScan({ scanId: completed.scanId }, threadId),
    );
    assert.equal(joined.structuredContent.scanId, completed.scanId);
    assert.equal(joined.structuredContent.completion, undefined);
    assert.equal(joined.structuredContent.reportPath, undefined);
    assert.match(joined.structuredContent.instructions, /SDK/);
  } finally {
    await parent.stop();
  }
  const warning = "The parent turn exceeded the scan cost limit.";
  const recovered = await runWorkbench(environment, [
    "complete-budget-exhausted-scan",
    "--scan-id",
    completed.scanId,
    "--cost-json",
    JSON.stringify({
      model: "gpt-6.1-sol",
      inputTokens: 1250,
      cachedInputTokens: 200,
      cacheWriteInputTokens: 0,
      outputTokens: 30,
      estimatedUsd: 0.00625,
    }),
    "--message",
    warning,
  ]);
  assert.ok(recovered.scan.warnings.includes(warning));
  const manifest = await readJson(
    path.join(completed.scanDir, "scan-manifest.json"),
  );
  assert.equal(manifest.scan.status, "completed");
  assert.ok(manifest.scan.artifacts.length);
  assert.deepEqual(manifest.scan.scope.includePaths, paths);
  assert.ok(
    (await readFile(path.join(completed.scanDir, "report.md"), "utf8")).length >
      0,
  );

  await rm(restartControlPath);
  const canceled = await register("cli-engine-canceled");
  const execution = launch(canceled.scanId);
  const outcome = execution.then(
    () => undefined,
    (error) => error,
  );
  try {
    await waitForJsonLines(environment.FAKE_CODEX_START_LOG!, count + 1);
    const canceledOwner = { environment, scanId: canceled.scanId, threadId };
    await waitForDeepScanWorker(canceledOwner);
    const running = (
      await readLogLines(environment.FAKE_CODEX_START_LOG!)
    ).slice(count);
    assert.ok(running.length > 0);
    const observerLog = path.join(
      canonicalRoot,
      "cli-observer-workbench.jsonl",
    );
    const observer = launch(canceled.scanId, {
      FAKE_WORKBENCH_LAUNCH_LOG: observerLog,
    });
    const observerOutcome = observer.then(
      () => undefined,
      (error) => error,
    );
    try {
      await waitFor(
        async () =>
          (await readLogLines(observerLog)).some(
            (entry) => entry.workbenchArgs[0] === "get-deep-scan",
          ),
        "second CLI engine to observe the active coordinator",
      );
      observer.child.stdin!.end();
      const error = await observerOutcome;
      assert.ok(error);
      assert.equal(error.killed, false);
      for (const worker of running) assertProcessAlive(worker.pid);
      assert.equal(
        (await readLogLines(environment.FAKE_CODEX_START_LOG!)).length,
        count + running.length,
      );
    } finally {
      if (
        observer.child.exitCode === null &&
        observer.child.signalCode === null
      )
        observer.child.kill("SIGKILL");
      await observerOutcome;
    }
    execution.child.stdin!.end();
    assert.ok(await outcome);
    for (const worker of running) {
      assert.throws(() => process.kill(worker.pid, 0), /ESRCH/);
    }
    const saved = await getDeepScan(canceledOwner);
    assert.notEqual(saved.status, "succeeded");
    assert.equal(
      saved.workers.filter(
        (worker: PersistedDeepScanWorker) => worker.status === "running",
      ).length,
      0,
    );
  } finally {
    if (
      execution.child.exitCode === null &&
      execution.child.signalCode === null
    )
      execution.child.kill("SIGKILL");
    await outcome;
  }
}

function startServer(serverPath: string, env: NodeJS.ProcessEnv) {
  return startRpcServer(
    {
      command: process.execPath,
      args: [serverPath, "--stdio"],
      cwd: pluginRoot,
      env: env,
      stderr: "pipe",
    },
    { component: "codex_security_deep_scan", timeoutMs: 15_000 },
  );
}

function scanEvent(scanId: string, event: string) {
  return (row: { event?: string; scanId?: string }) =>
    row.event === event && row.scanId === scanId;
}

function toolError(response: Parameters<typeof assertNoError>[0]) {
  assert.equal(response.result?.isError, true);
  return response.result?.content?.map((item) => item.text).join(" ") ?? "";
}

function toolCall(
  name: string,
  args: Record<string, unknown>,
  threadId: string,
  metadata: Record<string, unknown> = {},
  sandboxState: unknown = parentSandboxState,
) {
  return {
    name,
    arguments: args,
    _meta: {
      "openai/threadId": threadId,
      ...(sandboxState ? { "codex/sandbox-state-meta": sandboxState } : {}),
      ...metadata,
    },
  };
}

function assertWorkerArtifactEnvironment(
  args: string[],
  expectedPluginRoot: string,
  expectedPython: string,
) {
  const override = args.find((value) => value.startsWith("mcp_servers="));
  assert.ok(override);
  const env = JSON.parse(JSON.stringify(parseToml(override))).mcp_servers
    .cs_artifacts.env;
  assert.equal(env.CODEX_SECURITY_PLUGIN_ROOT, expectedPluginRoot);
  assert.equal(env.CODEX_SECURITY_PYTHON_COMMAND, expectedPython);
}

function assertReadOnlyWorkerInvocation(
  args: string[],
  deniedHome: string,
  stateDirectory: string,
  scanId: string,
) {
  assert.equal(args.includes("--sandbox"), false);
  assert.equal(args.includes("--add-dir"), false);
  assert.equal(
    args.includes("--dangerously-bypass-approvals-and-sandbox"),
    false,
  );
  assert.deepEqual(
    args.filter((arg) => arg.startsWith("approval_policy=")),
    ['approval_policy="never"'],
  );
  assert.equal(
    args.some((arg) =>
      /^sandbox_workspace_write\.network_access\s*=\s*true$/.test(arg),
    ),
    false,
  );
  assert.equal(
    args.includes('default_permissions="codex_security_deep_scan_worker"'),
    true,
  );
  const overrides = args.filter((arg) =>
    arg.startsWith("permissions.codex_security_deep_scan_worker="),
  );
  const credentialHome = path.join(stateDirectory, "codex-home");
  const workerUsageDirectory = path.join(
    credentialHome,
    "worker-usage",
    scanId,
  );
  const filesystem = {
    ":root": "read",
    [deniedHome]: { ".": "deny" },
    [credentialHome]: { ".": "deny" },
    ...(process.platform === "linux"
      ? {}
      : { [workerUsageDirectory]: { ".": "deny" } }),
  };
  assert.deepEqual(
    overrides.map((value) => JSON.parse(JSON.stringify(parseToml(value)))),
    [
      {
        permissions: {
          codex_security_deep_scan_worker: {
            extends: ":read-only",
            filesystem,
            network: { enabled: false },
          },
        },
      },
    ],
  );
}

async function waitForScanId({
  server,
  requestId = 10,
  excludedScanIds = [],
}: {
  server: ReturnType<typeof startServer>;
  requestId?: number;
  excludedScanIds?: string[];
}): Promise<string> {
  let scanId!: string;
  const excluded = new Set(excludedScanIds);
  await waitFor(async () => {
    const startResponse = server.response(requestId);
    if (startResponse) {
      throw new Error(
        `Target-based Deep Scan start returned early: ${JSON.stringify(startResponse)}`,
      );
    }
    const coordinatorStarted = server
      .stderrEvents()
      .find(
        (event) =>
          event.event === "coordinator_started" && !excluded.has(event.scanId),
      );
    scanId = coordinatorStarted?.scanId!;
    return typeof scanId === "string";
  }, "target-based Deep Scan bootstrap");
  return scanId;
}

async function getScan(environment: NodeJS.ProcessEnv, scanId: string) {
  const result = await runWorkbench(environment, [
    "get-scan",
    "--scan-id",
    scanId,
  ]);
  return result.scan;
}

async function getDeepScan({
  environment,
  scanId,
  threadId,
}: {
  environment: NodeJS.ProcessEnv;
  scanId: string;
  threadId: string;
}) {
  const result = await runWorkbench(environment, [
    "get-deep-scan",
    "--scan-id",
    scanId,
    "--thread-id",
    threadId,
  ]);
  return result.deepScan;
}

async function waitForDeepScanWorker(input: Parameters<typeof getDeepScan>[0]) {
  await waitFor(async () => {
    const deepScan = await getDeepScan(input);
    if (deepScan.status === "failed") throw new Error(deepScan.error);
    const worker = deepScan.workers.find(
      (candidate: PersistedDeepScanWorker) =>
        candidate.kind === "discovery" && candidate.status === "running",
    );
    return worker !== undefined;
  }, "active Standard scan worker");
}

function discoveryPromptContext(prompt: string) {
  const match = prompt.match(/```json\n([\s\S]*?)\n```/u);
  assert.ok(
    match,
    "the discovery worker must receive its typed Standard artifact context",
  );
  return JSON.parse(match[1]);
}

async function runWorkbench(
  environment: NodeJS.ProcessEnv,
  args: string[],
  input?: string,
) {
  const python = process.env.PYTHON?.trim() || "python3";
  const execution = execFileAsync(python, [workbenchPath, ...args], {
    cwd: pluginRoot,
    env: environment,
    maxBuffer: 4 * 1024 * 1024,
    timeout: 30_000,
  });
  execution.child.stdin!.end(input);
  const { stdout } = await execution;
  return JSON.parse(stdout);
}

async function writeFakeCodex(executablePath: string) {
  await writeFile(
    executablePath,
    `#!/usr/bin/env node
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
if (process.argv.includes('app-server')) {
const profileOverride = process.argv.find(arg => arg.startsWith('permissions.codex_security_deep_scan_worker='));
const workerProfile = (await import(${JSON.stringify(import.meta.resolve("smol-toml"))})).parse(profileOverride ?? '').permissions?.codex_security_deep_scan_worker;
${jsonLineInputSource(`      if (message.method === 'initialized') continue;
      let result;
      if (message.method === 'initialize') {
        result = { userAgent: 'fixture', codexHome: '/fixture', platformFamily: 'unix', platformOs: 'macos' };
      } else if (message.method === 'thread/read') {
        result = { thread: { id: message.params.threadId, path: path.join(process.env.CODEX_HOME, message.params.threadId + '.jsonl') } };
      } else if (message.method === 'config/read') {
        result = { config: { default_permissions: 'codex_security_deep_scan_worker', permissions: { codex_security_deep_scan_worker: workerProfile } }, origins: {}, layers: null };
      } else if (message.method === 'permissionProfile/list') {
        result = { data: [{ id: 'codex_security_deep_scan_worker', description: null, allowed: true }], nextCursor: null };
      } else if (message.method === 'account/read') {
        result = { account: null, requiresOpenaiAuth: true };
      } else {
        process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'Method not found' } }) + '\\n');
        continue;
      }
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: message.id, result }) + '\\n');`)}
  process.stdin.on('end', () => process.exit(0));
} else {
const stdin = (await process.stdin.toArray()).join('');
const context = JSON.parse(stdin.match(/\`\`\`json\\n([\\s\\S]*?)\\n\`\`\`/u)[1]);
const root = process.argv[process.argv.indexOf('--cd') + 1];
const readCoreScanReference = !context.workerLabel || readFileSync(path.join(context.pluginRoot, 'references', 'core-scan.md'), 'utf8').length > 0;
appendFileSync(process.env.FAKE_CODEX_START_LOG, JSON.stringify({ pid: process.pid, argv: process.argv.slice(2), stdin, readCoreScanReference, hasExpectedApiKey: process.env.CODEX_API_KEY === 'synthetic-stdio-key', knowledgeBase: process.env.CODEX_SECURITY_KNOWLEDGE_BASE }) + '\\n');
console.log(JSON.stringify({ type: 'thread.started', thread_id: \`stdio-fixture-\${process.pid}\` }));
if (existsSync(process.env.FAKE_CODEX_RESTART_CONTROL)) {
  const phase = readFileSync(process.env.FAKE_CODEX_RESTART_CONTROL, 'utf8');
  if (phase === 'after-restart' || context.workerLabel === 'discovery-0001') {
    const reviewState = { surfaces: [], explicitExclusions: [], deferred: [] };
    writeFileSync(path.join(root, 'result.json'), JSON.stringify({ scanId: context.scanId, findings: [], reviewState }));
    console.log(JSON.stringify({ type: 'item.completed', item: { id: 'message-1', type: 'agent_message', text: 'fixture completed' } }));
    console.log(JSON.stringify({ type: 'turn.completed', usage: { input_tokens: 1, cached_input_tokens: 0, output_tokens: 1 } }));
    process.exit(0);
  }
}
setInterval(() => {}, 1_000);
const stop = (signal) => {
  if (existsSync(process.env.FAKE_CODEX_SIGNAL_CHECKPOINT_CONTROL)) {
    const reviewState = { surfaces: [], explicitExclusions: [], deferred: [] };
    const checkpointDir = path.join(root, 'checkpoints');
    mkdirSync(checkpointDir, { recursive: true });
    writeFileSync(path.join(checkpointDir, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json'), JSON.stringify({ scanId: context.scanId, findings: [], reviewState }));
  }
  appendFileSync(process.env.FAKE_CODEX_EXIT_LOG, JSON.stringify({ pid: process.pid, signal }) + '\\n');
  process.exit(0);
};
process.once('SIGINT', () => stop('SIGINT'));
process.once('SIGTERM', () => stop('SIGTERM'));
}
`,
  );
  await chmod(executablePath, 0o755);
}

async function writePythonWrapper(executablePath: string) {
  await writeFile(
    executablePath,
    `#!/usr/bin/env node
import { appendFileSync, existsSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
const args = process.argv.slice(2);
const input = Buffer.concat(await process.stdin.toArray());
const workbenchArgs = args.at(-1).endsWith('workbench_db.py')
  ? JSON.parse(input.subarray(0, input.indexOf(10)).toString('utf8'))
  : [];
const launchLog = process.env.FAKE_WORKBENCH_LAUNCH_LOG;
const workerInstructionDigest = process.env._CODEX_SECURITY_WORKER_INSTRUCTION_DIGEST;
if (workbenchArgs.length) appendFileSync(launchLog, JSON.stringify({ args, workbenchArgs, cwd: process.cwd(), workerInstructionDigest }) + '\\n');
const gate = launchLog + '.' + process.ppid + '.hold-claim';
if (workbenchArgs[0] === 'claim-deep-scan-coordinator' && existsSync(gate)) {
  // Release the claim only after this host has reaped its measurement helper.
  const signal = AbortSignal.timeout(10_000);
  for (;;) {
    const measurementPid = readFileSync(gate, 'utf8');
    if (measurementPid) {
      try {
        process.kill(Number(measurementPid), 0);
      } catch (error) {
        if (error.code !== 'ESRCH') throw error;
        break;
      }
    }
    await delay(10, undefined, { signal });
  }
  unlinkSync(gate);
}
const control = process.env.FAKE_WORKBENCH_CANCEL_FAILURE_CONTROL;
if (workbenchArgs[0] === 'cancel-scan') {
  appendFileSync(process.env.FAKE_WORKBENCH_CANCEL_LOG, JSON.stringify(workbenchArgs) + '\\n');
}
if (workbenchArgs[0] === 'cancel-scan' && control && existsSync(control)) {
  unlinkSync(control);
  console.error('injected cancel-scan failure');
  process.exit(1);
}
const completionControl = process.env.FAKE_WORKBENCH_COMPLETION_FAILURE_CONTROL;
if (workbenchArgs[0] === 'complete-scan' && completionControl && existsSync(completionControl)) {
  unlinkSync(completionControl);
  console.error('injected complete-scan failure');
  process.exit(1);
}
const result = spawnSync(process.env.REAL_PYTHON || 'python3', args, { input, stdio: ['pipe', 'inherit', 'inherit'] });
if (result.error) throw result.error;
if (workbenchArgs[0] === 'measure-deep-scan-instructions' && result.status === 0 && existsSync(gate)) {
  writeFileSync(gate, String(process.pid));
}
process.exit(result.status ?? 1);
`,
  );
  await chmod(executablePath, 0o755);
}

function assertCanceled(
  response: Awaited<ReturnType<ReturnType<typeof startServer>["request"]>>,
  scanId: string,
  scanDir: string,
) {
  assertNoError(response);
  const instructions = response.result.structuredContent.instructions;
  assert.match(
    instructions,
    /Saved findings and pending candidates remain available/,
  );
  assert.match(
    instructions,
    /Do not start additional scan work or claim complete coverage/,
  );
  assert.deepEqual(response.result.structuredContent, {
    status: "canceled",
    scanId,
    scanDir,
    instructions,
  });
  assert.deepEqual(response.result.content, [
    { type: "text", text: instructions },
  ]);
}

function assertProcessAlive(pid: number) {
  assert.doesNotThrow(
    () => process.kill(pid, 0),
    `expected fake Codex process ${pid} to remain alive`,
  );
}

async function waitForJsonLines(filePath: string, count: number) {
  let lines: Awaited<ReturnType<typeof readLogLines>> = [];
  await waitFor(
    async () => {
      lines = await readLogLines(filePath);
      return lines.length >= count;
    },
    `${count} record(s) in ${path.basename(filePath)}`,
  );
  return lines;
}

function readLogLines(filePath: string) {
  return readJsonLines(filePath).catch((error) => {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return [];
    throw error;
  });
}

async function waitFor(
  predicate: () => boolean | Promise<boolean>,
  label: string,
) {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await delay(25);
  }
  throw new Error(`Timed out waiting for ${label}.`);
}
