import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { existsSync } from "node:fs";
import {
  appendFile,
  chmod,
  cp,
  mkdir,
  readFile,
  realpath,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { withDatabase } from "./support/workbench-database.ts";
import { text } from "node:stream/consumers";
import { test, type TestContext } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { pathToFileURL } from "node:url";
import type { PersistedDeepScanWorker } from "../src/deep-scan/types.js";
import {
  assertConfigOverrides,
  assertFlagPair,
  assertNoError,
} from "./assertions.ts";
import {
  assertReadOnlyWorkerPolicy,
  assertWorkerPermissionProfile,
} from "./deep_scan_executor_fixture.ts";
import { applicationRoot, buildServer } from "./build-server.ts";
import { importPluginSource } from "./import-module.ts";
import { readFixtureCoverage } from "./deep_scan_coverage_fixture.ts";
import { readOnlyParentSandboxState } from "./sandbox-state.ts";
import { finding } from "./scan-draft-fixture.ts";
import { jsonLineInputSource } from "./support/json-line-input-source.ts";
import { jsonLines, readJson } from "./support/json.ts";
import { startRpcServer } from "./support/rpc-server.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const sdk = path.resolve(applicationRoot, "../../../sdk/typescript");
const pluginRoot = await realpath(path.join(sdk, "_bundled_plugin"));
const workbenchPath = path.join(pluginRoot, "scripts", "workbench_db.mjs");
const serverBundle =
  process.platform === "win32"
    ? undefined
    : (
        await buildServer("stdio.cjs", {
          write: false,
          target: "node20",
          alias: {
            "#validation-runtime": path.join(sdk, "src/plugin-validation.ts"),
          },
        })
      ).outputFiles![0].contents;
const { dispatchWorkbench } = await importPluginSource(
  "src/workbench/commands.ts",
);
const exec = promisify(execFile);
const threadId = "stdio-owner";
// One lifecycle step can include several helper subprocesses.
const lifecycleTimeoutMs = 60_000;
const startTool = "start_codex_security_deep_scan";
const contextTool = "get_codex_security_scan_context";
const cancelTool = "cancel_codex_security_scan";
const turnMetadata = "x-codex-turn-metadata";
const sandboxMetadata = "codex/sandbox-state-meta";
const workerConfig = `[deep_scan]
workers = 1
subagents = 0
stop_after_no_new = 2
max_discovery_runs = 2
`;
const runtimeConfig = `model_reasoning_summary = "detailed"
profile = "selected"
[profiles.selected]
model_reasoning_summary = "none"
service_tier = "ultrafast"
`;
const continuumConfig =
  "scan: {validation: {provider: continuum, continuum: {environment_id: synthetic, include_local_validation: true}}}\n";
const earlyFinding = finding("early", "fixture.py");
const signalFinding = finding("on-exit", "fixture.py");
type Fixture = Awaited<ReturnType<typeof createFixture>>;
type ToolMessage = [
  name: string,
  args: Record<string, unknown>,
  metadata?: Record<string, unknown>,
];
type WorkerMode =
  "quota" | "complete" | "complete-first" | "wait" | "checkpoint-on-exit";

function lifecycle(name: string, body: (fixture: Fixture) => Promise<void>) {
  test(
    name,
    { skip: process.platform === "win32" && "POSIX fake Codex executable" },
    async (t) => {
      const fixture = await createFixture(t);
      try {
        await body(fixture);
      } catch (error) {
        if (error instanceof Error)
          error.message +=
            "\nMCP stderr:\n" +
            fixture.servers.map((server) => server.stderrText()).join("\n");
        throw error;
      }
    },
  );
}

async function expireCoordinator(fixture: Fixture, scanId: string) {
  const { scanDir, coordinatorGeneration } = await fixture.deep(scanId);
  const heartbeat = "coordinator-heartbeat-" + coordinatorGeneration + ".json";
  await rm(path.join(scanDir, "artifacts/deep_discovery", heartbeat), {
    force: true,
  });
  fixture.query(
    "UPDATE deep_scan_runs SET updated_at='2000-01-01T00:00:00Z' WHERE scan_id=?",
    scanId,
  );
}

const refusal = "The input was rejected by the content policy.";
function refusalEvent(turnId: string) {
  return {
    type: "event_msg",
    payload: {
      type: "task_complete",
      turn_id: turnId,
      error: { message: refusal, codex_error_info: "invalid_prompt" },
    },
  };
}

async function interruptDiscovery(fixture: Fixture) {
  const first = await fixture.connect();
  const { scanId } = await first.start({ targetPath: fixture.targetPath });
  const [worker] = await fixture.workers(1);
  await first.rpc.stop();
  assert.throws(() => process.kill(worker.pid, 0), { code: "ESRCH" });
  assert.equal(
    (await fixture.scan(scanId)).progress.independentReviews.active,
    0,
  );
  await expireCoordinator(fixture, scanId);
  return scanId;
}

for (const restart of [false, true])
  lifecycle(
    `a terminal refusal in the ${restart ? "resuming" : "initiating"} native turn stops the pending worker`,
    async (fixture) => {
      const rollout = path.join(fixture.codexHome, threadId + ".jsonl");
      const terminal = jsonLines([refusalEvent("active")]);
      // The native writer can append a terminal record across multiple reads.
      await writeFile(
        rollout,
        jsonLines([
          { type: "turn_context", payload: { turn_id: "active" } },
          refusalEvent("older"),
        ]) + terminal.slice(0, 32),
      );
      await fixture.workerMode("wait");
      const request = restart
        ? { scanId: await interruptDiscovery(fixture) }
        : { targetPath: fixture.targetPath };
      const server = await fixture.connect();
      const { id, scanId } = await server.start(request, {
        [turnMetadata]: { thread_id: threadId, turn_id: "active" },
      });
      const worker = (await fixture.workers(restart ? 2 : 1)).at(-1)!;
      await appendFile(rollout, terminal.slice(32));
      const answer = await server.rpc.waitForResponse(id);
      assert.ok(toolError(answer).includes(refusal));
      assert.ok(toolError(answer).includes(scanId));
      const joined = await server.call(startTool, { scanId });
      assert.ok(toolError(joined).includes(refusal));
      assert.ok(toolError(joined).includes(scanId));
      const state = await fixture.deep(scanId);
      assert.equal(state.status, "failed");
      assert.equal(state.error, refusal);
      await server.checkDiscoveryContext({ scanId }, "failed");
      assert.ok(
        state.workers.every(
          (w: PersistedDeepScanWorker) =>
            !["queued", "running"].includes(w.status),
        ),
      );
      assert.throws(() => process.kill(worker.pid, 0), { code: "ESRCH" });
    },
  );

lifecycle(
  "a resuming native turn is checked when the deadline prevents another worker",
  async (fixture) => {
    await fixture.workerMode("wait");
    const scanId = await interruptDiscovery(fixture);
    fixture.query(
      "UPDATE deep_scan_runs SET created_at='2000-01-01T00:00:00Z' WHERE scan_id=?",
      scanId,
    );

    await writeFile(
      path.join(fixture.codexHome, threadId + ".jsonl"),
      jsonLines([
        { type: "turn_context", payload: { turn_id: "resume" } },
        refusalEvent("resume"),
      ]),
    );
    const next = await fixture.connect();
    const answer = await next.call(
      startTool,
      { scanId },
      { [turnMetadata]: { thread_id: threadId, turn_id: "resume" } },
    );
    assert.ok(toolError(answer).includes(refusal));
    const state = await fixture.deep(scanId);
    assert.equal(state.status, "failed");
    assert.equal(state.error, refusal);
    assert.equal((await fixture.starts()).length, 1);
  },
);

async function handoff(
  fixture: Fixture,
  first: Awaited<ReturnType<Fixture["connect"]>>,
) {
  const setup = { targetPath: fixture.targetPath, scope: ".", mode: "deep" };
  const { workspace } = await first.success(
    "open_codex_security_workspace",
    setup,
  );
  const sessionId = workspace.id;
  await first.success("submit_codex_security_setup", { sessionId, ...setup });
  const started = await first.success("start_codex_security_scan", {
    sessionId,
    reasoningEffort: "future_reasoning_effort_exampleAB",
  });
  const { scanId, scanDir } = started.workspace.results;
  assert.ok(scanDir.startsWith(fixture.scanRoot + path.sep));
  await chmod(scanDir, 0o755);
  const handoffClaimToken = randomUUID();
  const claim = { scanId, claimToken: handoffClaimToken };
  await first.success("claim_codex_security_scan_handoff_delivery", claim);
  await first.success("attach_codex_security_scan_continuation_thread", {
    ...claim,
    threadId,
  });
  const resume = { scanId, handoffClaimToken };
  return { scanId, scanDir, handoffClaimToken, resume };
}

for (const expired of [false, true]) {
  lifecycle(
    `subscription pause resumes ${expired ? "after" : "before"} the original deadline`,
    async (fixture) => {
      await fixture.workerMode("quota");
      const first = await fixture.connect();
      const before = { model: "gpt-5.6-sol", reasoning_effort: "high" };
      const after = { model: "gpt-6.1-sol", reasoning_effort: "low" };
      const git = (...args: string[]) =>
        exec("git", ["-C", fixture.targetPath, ...args]);
      const marker = path.join(fixture.targetPath, ".git", "filter-ran");
      const sparse = path.join(fixture.targetPath, "sparse.py");
      if (!expired) {
        await git("init", "-q");
        const dirty = path.join(fixture.targetPath, "other.py");
        await writeFile(dirty, "# clean");
        await writeFile(
          path.join(fixture.targetPath, ".gitattributes"),
          "fixture.py filter=check\n",
        );
        await writeFile(sparse, "# omitted");
        await git("add", ".");
        await git(
          "-c",
          "user.name=Fixture",
          "-c",
          "user.email=fixture@example.org",
          "commit",
          "--no-gpg-sign",
          "-qm",
          "baseline",
        );
        await git("update-index", "--skip-worktree", "sparse.py");
        await rm(sparse);
        await writeFile(dirty, "# pre-existing edit");
      }
      const claimed = expired
        ? undefined
        : (await handoff(fixture, first)).resume;
      const paused = await first.success(
        startTool,
        claimed ?? { targetPath: fixture.targetPath },
        { [turnMetadata]: before },
      );
      const { scanId, resumeGeneration } = paused;
      assert.equal(paused.status, "interrupted");
      assert.equal(paused.completedAudits, 1);
      assert.equal((await fixture.scan(scanId)).reportAvailable, false);
      await first.rpc.stop();

      await fixture.workerMode("complete");
      const next = await fixture.connect();
      const identity = claimed ?? { scanId };
      const settings = () =>
        fixture.query(
          "SELECT model, reasoning_effort FROM scans WHERE id=?",
          scanId,
        );
      assert.equal(
        (await next.success(startTool, identity)).resumeGeneration,
        resumeGeneration,
      );
      const snapshot = await next.checkDiscoveryContext(identity, "running");
      assert.match(snapshot.content[0].text, /paused/);
      const resume = { ...identity, resumeGeneration };
      if (expired) {
        fixture.query(
          "UPDATE deep_scan_runs SET created_at='2000-01-01T00:00:00Z' WHERE scan_id=?",
          scanId,
        );
      } else {
        toolError(await next.call(startTool, { scanId, resumeGeneration }));
        toolError(
          await next.call(startTool, resume, { "openai/threadId": "other" }),
        );
        assert.match(
          toolError(
            await next.call(startTool, {
              ...resume,
              resumeGeneration: resumeGeneration - 1,
            }),
          ),
          /no longer current/,
        );
        // Neither a new file nor materializing an omitted tracked file is safe.
        for (const extra of [
          path.join(fixture.targetPath, "changed.py"),
          sparse,
        ]) {
          await writeFile(extra, "# omitted");
          assert.match(
            toolError(await next.call(startTool, resume)),
            /checkout/i,
          );
          await rm(extra);
        }
        const file = path.join(fixture.targetPath, "fixture.py");
        const original = await readFile(file);
        await git("update-index", "--assume-unchanged", "fixture.py");
        await writeFile(file, "# changed");
        assert.equal(
          (await git("status", "--porcelain", "--", "fixture.py")).stdout,
          "",
        );
        await git(
          "config",
          "filter.check.clean",
          "echo invoked > .git/filter-ran && cat",
        );
        // Positive control. Plain Git would invoke the checkout's filter.
        await git("hash-object", "fixture.py");
        assert.ok(existsSync(marker));
        await rm(marker);
        assert.match(
          toolError(
            await next.call(startTool, resume, { [turnMetadata]: after }),
          ),
          /checkout/i,
        );
        assert.deepEqual(settings(), before);
        assert.equal(existsSync(marker), false);
        await writeFile(file, original);
      }
      assert.equal((await fixture.starts()).length, 2);
      await writeFile(
        path.join(fixture.codexHome, threadId + ".jsonl"),
        jsonLines([{ type: "turn_context", payload: { turn_id: "resumed" } }]),
      );
      const finished = await next.success(startTool, resume, {
        [turnMetadata]: {
          thread_id: threadId,
          ...after,
          thread_source: "security_scan",
          turn_id: "resumed",
        },
      });
      assert.equal(existsSync(marker), false);
      assert.equal(finished.scanId, scanId);
      if (expired) assert.match(finished.instructions, /deadline expired/);
      assert.equal(finished.completedAudits, expired ? 1 : 2);
      const workers = await fixture.starts();
      assert.equal(workers.length, expired ? 2 : 3);
      // Scan history reflects the coordinating turn, even if no new audit can run.
      assert.deepEqual(settings(), after);
      if (!expired) {
        assert.equal(
          (await git("ls-files", "-v", "--", "fixture.py")).stdout,
          "h fixture.py\n",
        );
        checkWorker(
          fixture,
          workers[2],
          scanId,
          after.model,
          after.reasoning_effort,
        );
      }
      const sealed = await fixture.scan(scanId);
      assert.equal(sealed.reportAvailable, true);
      assert.ok(
        sealed.findings.some(
          (entry: { title: string }) => entry.title === earlyFinding.title,
        ),
      );
      assert.ok(sealed.quotaPausedAt);
      assert.equal(sealed.usage.completion, undefined);
      assert.ok(sealed.usage.warnings.includes("shared_thread_usage_excluded"));
    },
  );
}

lifecycle(
  "a subscription pause can be canceled without restarting discovery",
  async (fixture) => {
    await fixture.workerMode("quota");
    const server = await fixture.connect();
    const { scanId, resumeGeneration } = await server.success(startTool, {
      targetPath: fixture.targetPath,
    });
    await server.success(cancelTool, { scanId });
    assert.equal((await fixture.deep(scanId)).status, "canceled");
    toolError(await server.call(startTool, { scanId, resumeGeneration }));
    assert.equal((await fixture.starts()).length, 2);
  },
);

lifecycle(
  "an expired deadline produces a report before discovery starts",
  async (fixture) => {
    const server = await fixture.connect();
    const { targetPath, projectConfigPath } = fixture;
    for (const policy of [
      undefined,
      {
        permissionProfile: { type: "disabled" },
        sandboxCwd: pathToFileURL(pluginRoot).href,
      },
    ]) {
      const answer = await server.call(
        startTool,
        { targetPath },
        { [sandboxMetadata]: policy },
      );
      assert.match(
        toolError(answer),
        /parent.*sandbox|sandbox.*metadata|permission/i,
      );
    }
    const missing = await server.call(startTool, {
      targetPath,
      projectConfigPath: "missing.yaml",
    });
    assert.match(toolError(missing), /ENOENT.*missing\.yaml/);
    assert.deepEqual((await fixture.workbench(["list-scans"])).scans, []);
    await writeFile(projectConfigPath, "scan: {max_time_minutes: 0.000001}\n");
    await rm(path.join(targetPath, "fixture.py"));
    const result = await server.success(startTool, {
      targetPath,
      projectConfigPath,
    });
    assert.match(
      result.instructions,
      /deadline expired before any Standard scan completed/,
    );
    assert.equal(result.completion.scan.reportAvailable, true);
    const { scanDir, terminalReason, dispatchedCount } = await fixture.deep(
      result.scanId,
    );
    assert.equal(terminalReason, "capped");
    assert.equal(dispatchedCount, 0);
    assert.deepEqual(await fixture.starts(), []);
    const { deferred } = await readFixtureCoverage(scanDir, fixture.stateDir);
    const reason = deferred[0].reason;
    assert.match(reason, /discovery time limit elapsed/);
    const manifest = await readJson(scanDir, "scan-manifest.json");
    assert.ok(manifest.scan.scope.limitations.includes(reason));
    assert.ok((await readFile(result.reportPath, "utf8")).includes(reason));
  },
);

lifecycle(
  "confirmed concurrent scans cancel independently and retain findings written during shutdown",
  async (fixture) => {
    const server = await fixture.connect();
    const { targetPath } = fixture;
    await fixture.workerMode("checkpoint-on-exit");
    const { scanId } = await server.start({ targetPath });
    const [worker] = await fixture.workers(1);
    const other = { "openai/threadId": "competing-thread" };
    const prompt = await server.success(startTool, { targetPath }, other);
    assert.equal(prompt.confirmationRequired, true);
    assert.deepEqual(
      prompt.otherRunningDeepScans.map((v: { scanId: string }) => v.scanId),
      [scanId],
    );
    const open = await server.success(
      "open_codex_security_workspace",
      { targetPath, scope: ".", mode: "deep" },
      other,
    );
    const sessionId = open.workspace.id;
    const save = (mode: string) =>
      server.success(
        "submit_codex_security_setup",
        { sessionId, targetPath, scope: ".", mode },
        other,
      );
    await save("deep");
    const ids = new Set<string>();
    async function answer(choice?: string, changeSetup = false) {
      const id = server.send("start_codex_security_scan", { sessionId }, other);
      const form = await server.rpc.waitForMessage(
        (m) => m.method === "elicitation/create" && !ids.has(m.id),
      );
      ids.add(form.id);
      assert.ok(form.params.message.includes(targetPath));
      if (changeSetup) await save("standard");
      server.rpc.sendResponse(
        form.id,
        choice
          ? { action: "accept", content: { concurrent_deep_scan: choice } }
          : { action: "cancel" },
      );
      return server.rpc.waitForResponse(id);
    }
    const dismissed = await answer();
    assertNoError(dismissed);
    assert.equal(dismissed.result.structuredContent.confirmationRequired, true);
    assert.ok(dismissed.result.structuredContent.workspaceVersion);
    const cancel = await answer("Cancel (Recommended)");
    assertNoError(cancel);
    assert.equal(cancel.result.structuredContent.status, "cancelled");
    assert.match(
      toolError(await answer("Continue", true)),
      /current workspace setup/,
    );
    await save("deep");
    const confirm = await answer("Continue");
    assertNoError(confirm);
    const id = confirm.result.structuredContent.workspace.results.scanId;
    assert.notEqual(id, scanId);
    process.kill(worker.pid, 0);
    await server.success(cancelTool, { scanId });
    await assertExitFindings(fixture, scanId);
    assert.equal((await fixture.scan(id)).progress.status, "running");
  },
);

lifecycle(
  "joined waiters receive cancellation errors and a retry preserves the worker's findings",
  async (fixture) => {
    const { targetPath, projectConfigPath } = fixture;
    await fixture.workerMode("checkpoint-on-exit");
    await writeFile(projectConfigPath, "scan: {max_time_minutes: 30}\n");
    await writeFile(
      path.join(fixture.codexHome, threadId + ".jsonl"),
      jsonLines([
        { type: "session_meta", payload: { id: threadId } },
        {
          type: "turn_context",
          payload: { turn_id: "active", cyber_access_program: "daybreak_red" },
        },
        {
          type: "turn_context",
          payload: { turn_id: "later", cyber_access_program: "standard" },
        },
      ]),
    );
    const server = await fixture.connect();
    const request = {
      targetPath,
      projectConfigPath,
      scope: ".",
      userContext: "Review café authentication.",
    };
    const { id, scanId } = await server.start(request, {
      [turnMetadata]: {
        model: "gpt-5.5",
        reasoning_effort: "xhigh",
        thread_id: threadId,
        turn_id: "active",
        service_tier: "default",
      },
    });
    const [worker] = await fixture.workers(1);
    const { scanDir, config, workers } = await fixture.deep(scanId);
    assert.equal(config.maxTimeHours, 0.5);
    assert.ok(scanDir.startsWith(fixture.scanRoot + path.sep));
    await rm(projectConfigPath);
    checkWorker(fixture, worker, scanId, "gpt-5.5", "xhigh");
    assertConfigOverrides(worker.argv, { service_tier: "ultrafast" });
    assertFlagPair(worker.argv, "--cyber-access-program", "daybreak_red");
    assert.equal(worker.draftTool, true);
    assert.equal(worker.context.targetPath, targetPath);
    assert.deepEqual(worker.context.includePaths, ["."]);
    assert.equal(worker.context.scanId, scanId);
    assert.equal(worker.context.userContext, request.userContext);
    for (const key of [
      "artifactDir",
      "threatModelPath",
      "inScopeFilesPath",
      "candidateLedgerPath",
    ])
      assert.ok(!Object.hasOwn(worker.context, key));
    await assert.rejects(
      readFile(
        path.join(
          workers[0].artifactDir,
          "artifacts/02_discovery/in_scope_files.txt",
        ),
      ),
      { code: "ENOENT" },
    );
    await server.success("update_codex_security_scan_progress", {
      scanId: scanId.toUpperCase(),
      phase: "discovery",
      reviewItemsTotal: 6,
      reviewItemsCompleted: 0,
    });
    const { progress } = await fixture.scan(scanId);
    assert.equal(progress.phase, "discovery");
    assert.equal(progress.coverage.worklistRows, 6);

    server.detach(id);
    const waiters = [
      server.send(startTool, request),
      server.send(startTool, { scanId: scanId.toUpperCase() }),
    ];
    await waitFor(
      "both callers to rejoin after removing their config",
      () =>
        server.events("coordinator_joined").filter((e) => e.scanId === scanId)
          .length === 2,
    );
    const wrong = await server.call(
      cancelTool,
      { scanId },
      { "openai/threadId": "another-thread" },
    );
    assert.match(
      toolError(wrong),
      /owned by another continuation|owning Codex thread/,
    );
    process.kill(worker.pid, 0);
    await fixture.failNext("cancel-scan");
    const failed = await server.call(cancelTool, { scanId });
    assert.match(toolError(failed), /injected cancel-scan failure/);
    for (const waiter of waiters) {
      const response = await server.rpc.waitForResponse(waiter);
      assert.equal(response.result.structuredContent.scanId, scanId);
      assert.match(toolError(response), /injected cancel-scan failure/);
      assert.ok(toolError(response).includes(scanId));
    }
    assert.equal((await fixture.scan(scanId)).progress.status, "running");
    assert.equal((await fixture.deep(scanId)).cancelRequested, false);
    await server.success(cancelTool, { scanId });
    const calls = await fixture.helpers();
    assert.equal(calls.filter((c) => c.command === "cancel-scan").length, 2);
    await fixture.exited(worker.pid);
    await waitFor("coordinator cancellation failure", () =>
      server
        .events("coordinator_unhandled_error")
        .some((e) => e.scanId === scanId),
    );
    const stopped = await fixture.deep(scanId);
    assert.equal(stopped.status, "canceled");
    await server.checkDiscoveryContext({ scanId }, "canceled");
    assert.equal(stopped.cancelRequested, true);
    assert.deepEqual(
      stopped.workers.map((w: PersistedDeepScanWorker) => [w.kind, w.status]),
      [["discovery", "canceled"]],
    );
    await assertExitFindings(fixture, scanId);
    const replay = await server.call(startTool, { scanId });
    assertNoError(replay);
    const { instructions } = replay.result.structuredContent;
    assert.match(
      instructions,
      /Saved findings and pending candidates remain available/,
    );
    assert.match(
      instructions,
      /Do not start additional scan work or claim complete coverage/,
    );
    assert.deepEqual(replay.result.structuredContent, {
      scanId,
      scanDir,
      status: "canceled",
      instructions,
    });
    assert.deepEqual(replay.result.content, [
      { type: "text", text: instructions },
    ]);
    assert.equal((await fixture.starts()).length, 1);
  },
);

lifecycle(
  "a validation withdrawal leaves the local worker running until an external failure",
  async (fixture) => {
    await fixture.workerMode("wait");
    await writeFile(fixture.projectConfigPath, continuumConfig);
    const request = {
      targetPath: fixture.targetPath,
      projectConfigPath: fixture.projectConfigPath,
    };
    const server = await fixture.connect();
    const { scanId, id } = await server.start(request);
    const [worker] = await fixture.workers(1);
    await writeFile(fixture.projectConfigPath, "{}");
    const withdrawal = await server.call(startTool, request);
    assertNoError(withdrawal);
    assert.equal(withdrawal.result.structuredContent.scanId, scanId);
    assert.match(
      withdrawal.result.content[0].text,
      /Automatic Continuum validation is disabled/,
    );
    assert.equal(server.rpc.response(id), undefined);
    process.kill(worker.pid, 0);
    const message = "fixture unrecoverable failure\0source";
    await server.success("fail_codex_security_scan", {
      scanId: scanId.toUpperCase(),
      message,
    });
    const response = await server.rpc.waitForResponse(id);
    assert.equal(response.result?.structuredContent, undefined);
    assert.match(toolError(response), /fixture unrecoverable failure/);
    assert.match(
      toolError(response),
      /no successful discovery manifest was returned/,
    );
    await server.checkDiscoveryContext({ scanId }, "failed");
    await fixture.exited(worker.pid);
    await waitFor("failure cleanup", () =>
      server
        .events("coordinator_cleanup_settled")
        .some((e) => e.scanId === scanId),
    );
    const failed = await fixture.deep(scanId);
    assert.equal(failed.status, "failed");
    assert.equal(failed.error, message);
    assert.deepEqual(
      failed.workers.map((w: PersistedDeepScanWorker) => w.status),
      ["canceled"],
    );
    const late = await server.call(startTool, { scanId });
    assert.equal(late.result.structuredContent, undefined);
    assert.match(toolError(late), /fixture unrecoverable failure/);
    assert.match(toolError(late), /Do not call complete_codex_security_scan/);
  },
);

lifecycle(
  "a host restarted after SIGTERM reuses the completed review and seals after its caller detaches",
  async (fixture) => {
    for (const dir of ["scripts", "references", "schemas", ".codex-plugin"])
      await cp(path.join(pluginRoot, dir), path.join(fixture.installed, dir), {
        recursive: true,
      });
    const first = await fixture.connect();
    const { scanId, scanDir, handoffClaimToken, resume } = await handoff(
      fixture,
      first,
    );
    const before = { model: "gpt-5.6-sol", reasoning_effort: "high" };
    const after = {
      model: "gpt-6.1-sol",
      reasoning_effort: "future_reasoning_effort_exampleAB-resumed",
    };
    await fixture.workerMode("complete-first");
    const pending = await first.start(resume, {
      [turnMetadata]: before,
      "codex/turn-service-tier": "default",
    });
    const launches = await fixture.workers(2);
    const partial = await fixture.deep(scanId);
    assert.ok(
      partial.workers.some(
        (worker: PersistedDeepScanWorker) => worker.status === "running",
      ),
    );
    const completed = partial.workers.find(
      (w: PersistedDeepScanWorker) =>
        w.kind === "discovery" && w.status === "succeeded",
    );
    const draft = await readJson(completed.resultManifestPath);
    assert.equal(draft.scanId, scanId);
    assert.deepEqual(draft.findings, []);

    first.detach(pending.id);
    const snapshot = await first.checkDiscoveryContext(resume, "running");
    assert.match(snapshot.content[0].text, /handoffClaimToken/);
    assert.ok(!JSON.stringify(snapshot).includes(handoffClaimToken));
    const rejoined = first.send(startTool, resume, { [turnMetadata]: before });
    await waitFor("rejoin with the original handoff", () =>
      first.events("coordinator_joined").some((e) => e.scanId === scanId),
    );
    assert.equal(first.rpc.response(rejoined), undefined);
    assert.equal((await fixture.starts()).length, launches.length);

    // Another client replaces the shared install during discovery.
    await writeFile(
      path.join(fixture.installed, "scripts/workbench_db.mjs"),
      'throw new Error("helper replaced during scan")\n',
    );
    for (const dir of ["references", "schemas"])
      await rm(path.join(fixture.installed, dir), { recursive: true });
    const { pid } = launches[1];
    process.kill(first.rpc.pid!, "SIGTERM");
    await fixture.exited(pid);
    await waitFor("SIGTERM exit", () => first.rpc.exitCode() !== null);
    assert.equal(first.rpc.exitCode(), 143);
    assert.throws(() => process.kill(pid, 0), { code: "ESRCH" });
    const paused = await fixture.scan(scanId);
    assert.equal(paused.progress.status, "running");
    assert.equal(paused.progress.phase, "discovery");
    assert.deepEqual(paused.progress.independentReviews, {
      completed: 1,
      active: 0,
      maximum: 2,
      consolidating: false,
    });
    assert.equal(paused.reportAvailable, false);
    assert.equal(paused.findingCount, 0);
    assert.deepEqual(paused.artifacts, {});
    const manifestPath = path.join(scanDir, "scan-manifest.json");
    const reportPath = path.join(scanDir, "report.md");
    assert.ok(!existsSync(manifestPath));

    await expireCoordinator(fixture, scanId);
    await fixture.workerMode("complete");
    const next = await fixture.connect();
    const request = await next.start(resume, {
      [turnMetadata]: after,
      "codex/turn-service-tier": "fast",
    });
    next.detach(request.id);
    const sealed = await waitFor("completion after detaching", async () => {
      const scan = await fixture.scan(scanId);
      if (scan.progress.status === "complete") return scan;
    });
    const bytes = () =>
      Promise.all([manifestPath, reportPath].map((p) => readFile(p, "utf8")));
    const [manifest, report] = await bytes();
    assert.ok(report);
    assert.equal(JSON.parse(manifest).scan.status, "completed");
    assert.ok(JSON.parse(manifest).scan.artifacts.length);
    const replay = await next.call(startTool, resume, {
      [turnMetadata]: after,
    });
    assertNoError(replay);
    assert.deepEqual(await bytes(), [manifest, report]);
    assert.deepEqual(
      fixture.query(
        "SELECT model, reasoning_effort FROM scans WHERE id=?",
        scanId,
      ),
      after,
    );
    const { instructions } = replay.result.structuredContent;
    assert.match(
      instructions,
      /Do not call complete_codex_security_scan again/,
    );
    assert.ok(instructions.includes(scanId));
    const { accountRateLimits: _limits, ...usage } = sealed.usage;
    // Two completed workers each reported 7 input, 3 cached and 2 output tokens.
    assert.equal(usage.inputTokens, 14);
    assert.equal(usage.cachedInputTokens, 6);
    assert.equal(usage.outputTokens, 4);
    assert.equal(usage.coverage, "partial");
    assert.ok(usage.warnings.length);
    assert.deepEqual(replay.result.structuredContent, {
      scanId,
      scanDir,
      completedAudits: 2,
      terminalReason: "saturated",
      manifestPath,
      reportPath,
      instructions,
      completion: {
        scan: {
          progress: { status: "complete" },
          reportAvailable: true,
          usage,
        },
      },
    });
    assert.deepEqual(replay.result.content, [
      { type: "text", text: instructions },
    ]);
    assert.equal((await stat(scanDir)).mode & 0o777, 0o755);
    const finished = await fixture.deep(scanId);
    assert.equal(finished.status, "succeeded");
    assert.equal(
      finished.coordinatorGeneration,
      partial.coordinatorGeneration + 1,
    );
    assert.equal(finished.dispatchedCount, 2);
    const successes: PersistedDeepScanWorker[] = finished.workers.filter(
      (w: PersistedDeepScanWorker) => w.status === "succeeded",
    );
    assert.equal(successes.filter((w) => w.kind === "discovery").length, 2);
    assert.equal(successes[0].id, completed.id);
    assert.ok(successes.some((w) => w.kind === "dedup"));
    assert.deepEqual((await readJson(scanDir, "findings.json")).findings, []);
    const calls = await fixture.helpers();
    for (const name of ["get-scan", "write-scan-draft", "complete-scan"])
      assert.ok(calls.some((c) => c.command === name));
    assertHelperLaunches(calls);
    const workers = await fixture.starts();
    assert.equal(workers.length, 3);
    assert.equal(
      new Set(workers.map((worker) => worker.context.workerLabel)).size,
      3,
    );
    for (const [index, worker] of workers.entries()) {
      const { model, reasoning_effort } =
        index < launches.length ? before : after;
      checkWorker(fixture, worker, scanId, model, reasoning_effort);
      assert.deepEqual(worker.context.includePaths, ["."]);
      assertConfigOverrides(worker.argv, { service_tier: "default" });
    }
  },
);

lifecycle(
  "an early receipt lets the owning thread rejoin by ID without repeating discovery",
  async (fixture) => {
    const { targetPath, projectConfigPath } = fixture;
    await writeFile(
      projectConfigPath,
      "scan: {deep: {max_discovery_runs: 1, stop_after_no_new: 1}}\n",
    );
    const server = await fixture.connect();
    const receipt = await server.call(startTool, {
      targetPath,
      projectConfigPath,
      returnScanIdEarly: true,
    });
    assertNoError(receipt);
    const { scanId, instructions, completion } =
      receipt.result.structuredContent;
    assert.ok(scanId);
    assert.ok(receipt.result.content[0].text.includes(scanId));
    assert.match(
      instructions,
      /start_codex_security_deep_scan with only scanId/,
    );
    assert.equal(completion, undefined);

    const invalid = await server.call(startTool, {
      scanId,
      returnScanIdEarly: true,
    });
    assert.match(toolError(invalid), /omit .*returnScanIdEarly/);
    const wrong = await server.call(
      startTool,
      { scanId },
      { "openai/threadId": "another-thread" },
    );
    assert.match(
      toolError(wrong),
      /owned by another continuation|owning Codex thread/,
    );
    assert.equal(wrong.result.structuredContent, undefined);
    await waitFor(
      "publication without a waiter",
      async () => (await fixture.scan(scanId)).reportAvailable,
    );
    assert.ok(
      !(await fixture.helpers()).some(
        (call) => call.command === "acknowledge-deep-scan-result",
      ),
    );
    const result = await server.success(startTool, { scanId });
    assert.equal(result.scanId, scanId);
    assert.equal(result.completion.scan.reportAvailable, true);
    assert.equal((await fixture.starts()).length, 1);
  },
);

lifecycle(
  "detached validation replays once and a later failed completion retries by ID",
  async (fixture) => {
    const { targetPath, projectConfigPath } = fixture;
    // One empty discovery run reaches validation without contacting AWS.
    await writeFile(
      projectConfigPath,
      "scan:\n  deep: {max_discovery_runs: 1, stop_after_no_new: 1}\n  validation: {provider: continuum, continuum: {environment_id: synthetic}}\n",
    );
    const request = { targetPath, projectConfigPath };
    const first = await fixture.connect();
    const { id, scanId } = await first.start(request);
    first.detach(id);
    const { scanDir } = await fixture.deep(scanId);
    await waitFor("detached discovery", () =>
      first.events("coordinator_terminal").find((e) => e.scanId === scanId),
    );
    await waitFor("detached validation", () =>
      existsSync(path.join(scanDir, "validation.json")),
    );
    assert.equal((await fixture.scan(scanId)).progress.status, "complete");
    assert.equal(first.rpc.response(id)?.result?.structuredContent, undefined);
    const report = await readFile(path.join(scanDir, "report.md"), "utf8");
    assert.equal((await fixture.starts()).length, 1);
    await first.rpc.stop();
    const next = await fixture.connect();
    const replay = await next.success(startTool, request);
    assert.equal(replay.completion.validation.status, "complete");
    assert.equal(replay.scanId, scanId);
    assert.equal(replay.scanDir, scanDir);
    assert.equal(replay.completion.scan.reportAvailable, true);
    assert.equal(await readFile(replay.reportPath, "utf8"), report);
    assert.equal((await fixture.starts()).length, 1);

    await fixture.failNext("complete-scan");
    const failedId = next.send(startTool, request);
    const fresh = await waitFor("fresh discovery", () =>
      next.events("coordinator_terminal").find((e) => e.scanId !== scanId),
    );
    const failed = await next.rpc.waitForResponse(failedId);
    assert.match(toolError(failed), /injected complete-scan failure/);
    const retryId = failed.result.structuredContent.scanId;
    assert.ok(retryId);
    assert.equal(retryId, fresh.scanId);
    assert.notEqual(
      retryId,
      scanId,
      "a delivered target request must start fresh",
    );
    assert.ok(toolError(failed).includes(retryId));
    assert.equal((await fixture.deep(retryId)).status, "succeeded");
    const pending = await fixture.scan(retryId);
    assert.equal(pending.progress.status, "running");
    assert.equal(pending.reportAvailable, false);
    assert.equal((await fixture.starts()).length, 2);
    await writeFile(
      path.join(targetPath, "fixture.py"),
      "# target changed after failure\n",
    );
    const retry = await next.success(startTool, { scanId: retryId });
    assert.equal(retry.scanId, retryId);
    assert.equal(retry.completion.scan.progress.status, "complete");
    assert.equal(retry.completion.scan.reportAvailable, true);
    assert.equal(retry.reportPath, path.join(retry.scanDir, "report.md"));
    assert.equal((await fixture.starts()).length, 2);
  },
);

const rubric = "# Severity\nUse the supplied evidence.\n";
const severityRubric = {
  markdown: rubric,
  revision: 7,
  sha256: createHash("sha256").update(rubric).digest("hex"),
};
const userContext =
  "  Review café authentication.\r\nPreserve exact context.\t";

lifecycle(
  "a managed writer denial stops discovery before the first worker turn",
  async (fixture) => {
    const { scanId, launch } = await registerCli(fixture);
    const engine = launch(true, { FAKE_WRITER_DISABLED: "1" });
    const { code, stderr } = await engine.result;
    assert.notEqual(code, 0);
    assert.match(stderr, /cs_artifacts\.record_codex_security_scan_draft/);
    assert.match(stderr, /requirements \(fixture\)/);
    assert.match(stderr, /--artifact-writer/);
    assert.doesNotMatch(stderr, /CODEX_SECURITY_ARTIFACT_ROOT/);
    assert.deepEqual(await fixture.starts(), []);
    assert.ok(!engine.events.includes("worker_retry_scheduled"));
    const saved = await fixture.deep(scanId);
    assert.equal(saved.status, "failed");
    assert.equal(saved.workers.length, 1);
    assert.equal(saved.workers[0].attempt, 1);
  },
);

lifecycle(
  "CLI discovery sends diagnostics and leaves its scoped draft for the SDK to seal",
  async (fixture) => {
    const paths = ["api", "background jobs"];
    const { scanId, scanDir, launch } = await registerCli(fixture, paths);
    const knowledgeBase = fixture.at("knowledge-base");
    await mkdir(knowledgeBase);
    await writeFile(
      path.join(knowledgeBase, "context.txt"),
      "Synthetic deployment context.",
    );
    const verbose = launch(true, {
      CODEX_SECURITY_KNOWLEDGE_BASE: knowledgeBase,
    });
    const { code, stdout, stderr } = await verbose.result;
    assert.equal(code, 0, stderr);
    assert.ok(verbose.events.includes("discovery_accepted"));
    assert.ok(verbose.events.includes("coordinator_terminal"));
    assertHelperLaunches(await fixture.helpers());
    const manifestPath = path.join(scanDir, "scan-manifest.json");
    assert.deepEqual(JSON.parse(stdout), { scanId, manifestPath });
    const workers = await fixture.starts();
    assert.deepEqual(
      workers.map((w) => w.context.workerLabel),
      ["discovery-0001", "discovery-0002"],
    );
    for (const worker of workers) {
      checkWorker(fixture, worker, scanId, "gpt-6.1-sol", "max");
      assert.equal(worker.knowledgeBase, knowledgeBase);
      assert.deepEqual(worker.context.severityRubric, severityRubric);
      assert.deepEqual(worker.context.includePaths, paths);
      assert.equal(worker.context.userContext, userContext);
    }
    const replay = await launch().result;
    assert.equal(replay.code, 0, replay.stderr);
    assert.deepEqual(JSON.parse(replay.stdout), { scanId, manifestPath });
    assert.equal((await stat(scanDir)).mode & 0o777, 0o775);
    const parent = await fixture.connect();
    const joined = await parent.success(startTool, { scanId });
    assert.equal(joined.scanId, scanId);
    assert.equal(joined.completion, undefined);
    assert.equal(joined.reportPath, undefined);
    assert.match(joined.instructions, /SDK/);
    assert.equal((await readJson(manifestPath)).scan.artifacts, undefined);
    const report = path.join(scanDir, "report.md");
    assert.ok(!existsSync(report));
    assert.equal((await fixture.starts()).length, 2);

    const warning = "The parent turn exceeded the scan cost limit.";
    const cost = {
      model: "gpt-6.1-sol",
      inputTokens: 1250,
      cachedInputTokens: 200,
      cacheWriteInputTokens: 0,
      outputTokens: 30,
      estimatedUsd: 0.00625,
    };
    const recovered = await fixture.workbench([
      "complete-budget-exhausted-scan",
      "--scan-id",
      scanId,
      "--cost-json",
      JSON.stringify(cost),
      "--message",
      warning,
    ]);
    assert.ok(recovered.scan.warnings.includes(warning));
    const { scan } = await readJson(manifestPath);
    assert.equal(scan.status, "failed");
    assert.ok(
      scan.scope.limitations.some((s: string) => s.includes("cost limit")),
    );
    const sarif = await readJson(path.join(scanDir, "exports/results.sarif"));
    assert.equal(sarif.runs[0].invocations[0].executionSuccessful, false);
    assert.ok(scan.artifacts.length);
    assert.deepEqual(scan.scope.includePaths, paths);
    assert.ok(await readFile(report, "utf8"));
  },
);

lifecycle(
  "closing CLI stdin only stops discovery owned by that engine",
  async (fixture) => {
    await fixture.workerMode("wait");
    const { scanId, launch } = await registerCli(fixture);
    const owner = launch();
    const [worker] = await fixture.workers(1);
    const log = fixture.at("observer-helpers.jsonl");
    const observer = launch(false, { FAKE_WORKBENCH_LAUNCH_LOG: log });
    await waitFor("second engine to observe the owner", async () =>
      (await readLogLines(log)).some((c) => c.command === "get-deep-scan"),
    );
    const interrupt = async (engine: typeof owner) => {
      engine.close();
      const { code, signal, stderr } = await engine.result;

      assert.equal(signal, null, stderr);
      assert.notEqual(code, 0);
    };
    await interrupt(observer);
    process.kill(worker.pid, 0);
    assert.equal((await fixture.starts()).length, 1);
    await interrupt(owner);
    assert.throws(() => process.kill(worker.pid, 0), /ESRCH/);
    const saved = await fixture.deep(scanId);
    assert.equal(saved.status, "running");
    assert.deepEqual(
      saved.workers.map((w: PersistedDeepScanWorker) => w.status),
      ["canceled"],
    );
  },
);

async function createFixture(t: TestContext) {
  const root = await temporaryDirectory("deep-scan-stdio-", true);
  const servers: ReturnType<typeof startRpcServer>[] = [];
  const cleanupEngines: (() => Promise<void>)[] = [];
  t.after(async () => {
    await Promise.all(servers.map((server) => server.stop()));
    await Promise.all(cleanupEngines.map((fn) => fn()));
    await rm(root, { recursive: true, force: true });
  });
  const at = (...parts: string[]) => path.join(root, ...parts);
  const targetPath = at("target");
  const projectConfigPath = at("selected.yaml");
  const codexHome = at("codex [home]");
  const stateDir = at("state]");
  const scanRoot = at("scans ");
  const preload = at("observe-helper.mjs");
  const codex = at("codex.mjs");
  const installed = path.join(codexHome, "plugins", "installed");
  const serverPath = path.join(installed, "mcp", "server.cjs");
  const sandbox = readOnlyParentSandboxState(pluginRoot);
  const credentialHome = path.join(stateDir, "codex-home");
  const entries: unknown[] = sandbox.permissionProfile.file_system.entries;
  for (const dir of [codexHome, credentialHome])
    entries.push({ path: { type: "path", path: dir }, access: "deny" });
  const env = {
    ...process.env,
    OPENAI_API_KEY: "synthetic-stdio-key",
    CODEX_API_KEY: "",
    CODEX_CLI_PATH: codex,
    CODEX_HOME: codexHome,
    CODEX_SECURITY_CONFIG_PATH: at("config.toml"),
    CODEX_SECURITY_PLUGIN_ROOT: pluginRoot,
    CODEX_SECURITY_SCAN_ROOT: scanRoot,
    CODEX_SECURITY_STATE_DIR: stateDir,
    NODE_OPTIONS: "--import=" + pathToFileURL(preload).href,
    FAKE_CODEX_CONTROL: at("worker-mode"),
    FAKE_CODEX_START_LOG: at("workers.jsonl"),
    FAKE_CODEX_EXIT_LOG: at("exits.jsonl"),
    FAKE_WORKBENCH_LAUNCH_LOG: at("helpers.jsonl"),
    FAKE_WORKBENCH_FAILURE: at("failure"),
  };
  const workerMode = (mode: WorkerMode) =>
    writeFile(env.FAKE_CODEX_CONTROL, mode);
  const starts = () => readLogLines(env.FAKE_CODEX_START_LOG);
  const helpers = () => readLogLines(env.FAKE_WORKBENCH_LAUNCH_LOG);
  const failNext = (op: string) => writeFile(env.FAKE_WORKBENCH_FAILURE, op);
  await mkdir(targetPath);
  await writeFile(at("target", "fixture.py"), "console.log('fixture');\n");
  await mkdir(path.join(codexHome, "codex-security"), { recursive: true });
  await writeFile(
    path.join(codexHome, "codex-security/config.toml"),
    workerConfig,
  );
  await writeFile(env.CODEX_SECURITY_CONFIG_PATH, runtimeConfig);
  await writeFakeCodex(codex);
  await writeHelperObserver(preload);
  await workerMode("complete");
  await mkdir(path.dirname(serverPath), { recursive: true });
  await writeFile(serverPath, serverBundle!);

  async function connect() {
    const rpc = startRpcServer(
      {
        command: process.execPath,
        args: [serverPath, "--stdio"],
        cwd: pluginRoot,
        env,
      },
      { component: "codex_security_deep_scan", timeoutMs: lifecycleTimeoutMs },
    );
    servers.push(rpc);
    return initializeServer(rpc, sandbox);
  }

  async function workbench(args: string[], input?: object) {
    const command = exec(process.execPath, [workbenchPath, ...args], {
      cwd: pluginRoot,
      env,
      timeout: 30_000,
      maxBuffer: 4 * 1024 * 1024,
    });
    command.child.stdin!.end(JSON.stringify(input));
    return JSON.parse((await command).stdout);
  }
  const scan = async (scanId: string) =>
    (await dispatchWorkbench("get-scan", stateDir, { scanId })).scan;
  const deep = async (scanId: string) =>
    (await dispatchWorkbench("get-deep-scan", stateDir, { scanId, threadId }))
      .deepScan;
  const workers = (count: number) =>
    waitFor("worker launches", async () => {
      const records = await starts();
      return records.length >= count ? records : undefined;
    });
  async function exited(pid: number) {
    const record = await waitFor("worker exit", async () =>
      (await readLogLines(env.FAKE_CODEX_EXIT_LOG)).find((w) => w.pid === pid),
    );
    assert.match(record.signal, /^SIG(?:INT|TERM)$/);
  }
  function query(sql: string, id: string) {
    return withDatabase(stateDir, (db) => ({ ...db.prepare(sql).get(id) }));
  }
  return {
    env,
    at,
    serverPath,
    installed,
    servers,
    cleanupEngines,
    connect,
    workerMode,
    starts,
    helpers,
    workers,
    exited,
    workbench,
    scan,
    deep,
    query,
    failNext,
    scanRoot,
    stateDir,
    codexHome,
    credentialHome,
    sandbox,
    projectConfigPath,
    targetPath,
  };
}

async function initializeServer(
  rpc: ReturnType<typeof startRpcServer>,
  sandbox: unknown,
) {
  await rpc.initialize("deep-scan-stdio", {
    elicitation: { form: {} },
  });
  let nextId = 2;
  function send(...[name, args, metadata]: ToolMessage) {
    const id = nextId++;
    rpc.sendRequest(id, "tools/call", {
      name,
      arguments: args,
      _meta: {
        "openai/threadId": threadId,
        [sandboxMetadata]: sandbox,
        ...metadata,
      },
    });
    return id;
  }
  const call = (...message: ToolMessage) =>
    rpc.waitForResponse(send(...message));
  async function success(...message: ToolMessage) {
    const answer = await call(...message);
    assertNoError(answer);
    return answer.result.structuredContent;
  }
  async function checkDiscoveryContext(
    identity: { scanId: string; handoffClaimToken?: string },
    status: string,
  ) {
    const reply = await call(contextTool, identity);
    assertNoError(reply);
    const { content, structuredContent } = reply.result;
    assert.equal(structuredContent.scan.progress.status, status);
    assert.equal(content[0].text.includes(startTool), status === "running");
    return reply.result;
  }
  const detach = (requestId: number) =>
    rpc.notify("notifications/cancelled", { requestId });
  const events = (name: string) =>
    rpc.stderrEvents().filter((e) => e.event === name);
  async function start(
    args: Record<string, unknown>,
    metadata?: Record<string, unknown>,
  ) {
    const id = send(startTool, args, metadata);
    const event = await waitFor("first coordinator", () => {
      assert.equal(
        rpc.response(id),
        undefined,
        "scan returned before coordinator started",
      );
      return events("coordinator_started")[0];
    });
    return { id, scanId: event.scanId as string };
  }
  return {
    rpc,
    send,
    call,
    success,
    checkDiscoveryContext,
    detach,
    events,
    start,
  };
}

async function registerCli(fixture: Fixture, paths: string[] = []) {
  const repository = fixture.targetPath;
  const scanDir = fixture.at("cli-scan");
  await mkdir(scanDir);
  await chmod(scanDir, 0o775);
  for (const dir of paths) {
    await mkdir(path.join(repository, dir));
    await writeFile(
      path.join(repository, dir, "source.py"),
      "# scoped fixture\n",
    );
  }
  const model = "gpt-6.1-sol";
  const reasoningEffort = "max";
  const { scanId } = await fixture.workbench(
    [
      "register-cli-scan",
      "--repository",
      repository,
      "--scan-dir",
      scanDir,
      "--registration-json-stdin",
    ],
    {
      recipe: {
        repository,
        mode: "deep",
        maxCostUsd: 0.004,
        severityRubric,
        target: { kind: paths.length ? "paths" : "repository", paths },
        config: { model, model_reasoning_effort: reasoningEffort },
      },
      userContext,
    },
  );
  await fixture.workbench([
    "set-scan-thread",
    "--scan-id",
    scanId,
    "--thread-id",
    threadId,
  ]);
  const request = {
    scanId,
    threadId,
    model,
    reasoningEffort,
    permissionProfile: fixture.sandbox.permissionProfile,
  };
  function launch(diagnostics = false, environment: NodeJS.ProcessEnv = {}) {
    const child = spawn(
      process.execPath,
      [fixture.serverPath, "--deep-scan-engine"],
      {
        env: { ...fixture.env, ...environment },
        timeout: lifecycleTimeoutMs,
        stdio: diagnostics ? ["pipe", "pipe", "pipe", "ipc"] : "pipe",
      },
    );
    const events: string[] = [];
    child.on("message", (e) => events.push((e as { event: string }).event));
    const result = Promise.all([
      text(child.stdout!),
      text(child.stderr!),
      once(child, "close"),
    ]).then(([stdout, stderr, [code, signal]]) => ({
      code,
      signal,
      stdout,
      stderr,
    }));
    fixture.cleanupEngines.push(async () => {
      if (child.exitCode === null && child.signalCode === null)
        child.kill("SIGKILL");
      await result;
    });
    child.stdin!.write(
      jsonLines([
        { ...request, diagnosticsVersion: diagnostics ? 1 : undefined },
      ]),
    );
    return { events, close: () => child.stdin!.end(), result };
  }
  return { scanId, scanDir, launch };
}

function assertHelperLaunches(
  calls: { flags: string[]; script: string; cwd: string }[],
) {
  assert.ok(calls.length);
  for (const call of calls) {
    assert.deepEqual(call.flags, ["--disable-warning=ExperimentalWarning"]);
    assert.equal(call.script, path.join(pluginRoot, "mcp", "helpers.mjs"));
    assert.equal(call.cwd, pluginRoot);
  }
}

async function assertExitFindings(fixture: Fixture, scanId: string) {
  const { findings } = await fixture.scan(scanId);
  assert.deepEqual(
    findings.map((item: { title: string }) => item.title).sort(),
    [earlyFinding.title, signalFinding.title],
  );
}

function checkWorker(
  fixture: Fixture,
  worker: {
    argv: string[];
    context: Record<string, unknown>;
    authenticated: boolean;
    readReference: boolean;
  },
  scanId: string,
  model: string,
  effort: string,
) {
  const { argv, context } = worker;
  assert.ok(worker.authenticated);
  assert.ok(worker.readReference);
  assertFlagPair(argv, "--model", model);
  assertConfigOverrides(argv, {
    model_reasoning_effort: effort,
    model_reasoning_summary: "none",
    "mcp_servers.cs_artifacts.env.CODEX_SECURITY_PLUGIN_ROOT": pluginRoot,
  });
  assert.ok(context.workerLabel);
  assert.equal(context.pluginRoot, pluginRoot);
  assertReadOnlyWorkerPolicy(argv);
  assert.ok(!argv.includes("--dangerously-bypass-approvals-and-sandbox"));
  const usage = path.join(fixture.credentialHome, "worker-usage", scanId);
  assertWorkerPermissionProfile(argv, {
    extends: ":read-only",
    filesystem: {
      ":root": "read",
      [fixture.codexHome]: { ".": "deny" },
      [fixture.credentialHome]: { ".": "deny" },
      ...(process.platform === "linux" ? {} : { [usage]: { ".": "deny" } }),
    },
    network: { enabled: false },
  });
}
function toolError(response: Parameters<typeof assertNoError>[0]) {
  assert.equal(response.result?.isError, true);
  return response.result?.content?.map((item) => item.text).join(" ") ?? "";
}

async function waitFor<T>(
  label: string,
  check: () => T | Promise<T>,
): Promise<NonNullable<T>> {
  const deadline = Date.now() + lifecycleTimeoutMs;
  while (Date.now() < deadline) {
    const result = await check();
    if (result) return result;
    await delay(25);
  }
  throw new Error("Timed out waiting for " + label);
}
async function readLogLines(filePath: string) {
  const bytes = await readFile(filePath, "utf8").catch((error) => {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return "";
    throw error;
  });
  // The fake CLI appends each record with a newline. A concurrent read may
  // end partway through a large record containing the worker's prompt.
  return bytes
    .split("\n")
    .slice(0, -1)
    .map((line) => JSON.parse(line));
}

async function writeFakeCodex(executablePath: string) {
  await writeFile(
    executablePath,
    `#!/usr/bin/env node
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import path from "node:path";
if (process.argv.includes('mcp') && process.argv.includes('get')) {
  const writer = process.argv.find(arg => arg.startsWith('mcp_servers='));
  if (!writer?.includes('cs_artifacts') || !writer.includes('--artifact-writer')) process.exit(2);
  console.log(JSON.stringify({ enabled: false, disabled_reason: 'requirements (fixture)' }));
} else if (process.argv.includes('app-server')) {
const profileOverride = process.argv.find(arg => arg.startsWith('permissions.codex_security_deep_scan_worker='));
const workerProfile = (await import(${JSON.stringify(import.meta.resolve("smol-toml"))})).parse(profileOverride ?? '').permissions?.codex_security_deep_scan_worker;
${jsonLineInputSource(`      if (message.method === 'initialized') return;
      let result;
      if (message.method === 'initialize') {
        result = { userAgent: 'fixture', codexHome: '/fixture', platformFamily: 'unix', platformOs: 'macos' };
      } else if (message.method === 'thread/read') {
        result = { thread: { id: message.params.threadId, path: path.join(process.env.CODEX_HOME, message.params.threadId + '.jsonl') } };
      } else if (message.method === 'config/read') {
        result = { config: { default_permissions: 'codex_security_deep_scan_worker', permissions: { codex_security_deep_scan_worker: workerProfile } }, origins: {}, layers: null };
      } else if (message.method === 'configRequirements/read') {
        result = { requirements: null };
      } else if (message.method === 'permissionProfile/list') {
        result = { data: [{ id: 'codex_security_deep_scan_worker', description: null, allowed: true }], nextCursor: null };
      } else if (message.method === 'mcpServerStatus/list') {
        const tools = process.env.FAKE_WRITER_DISABLED ? {} : { record_codex_security_scan_draft: {} };
        result = { data: [{ name: 'cs_artifacts', tools, toolsError: null }] };
      } else if (message.method === 'account/read') {
        result = { account: null, requiresOpenaiAuth: true };
      } else {
        process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'Method not found' } }) + '\\n');
        return;
      }
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: message.id, result }) + '\\n');`)}
  process.stdin.on('end', () => process.exit(0));
} else {
const stdin = (await process.stdin.toArray()).join('');
const context = JSON.parse(stdin.match(/\`\`\`json\\n([\\s\\S]*?)\\n\`\`\`/u)[1]);
const root = process.argv[process.argv.indexOf('--cd') + 1];
const mode = readFileSync(process.env.FAKE_CODEX_CONTROL, 'utf8');
const event = data => console.log(JSON.stringify(data));
const log = (file, record) => {
  appendFileSync(file, JSON.stringify({ pid: process.pid, ...record }) + '\\n');
};
const review = {
  scanId: context.scanId,
  findings: [],
  reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
};

function checkpoint(finding) {
  const checkpoints = path.join(root, 'checkpoints');
  mkdirSync(checkpoints, { recursive: true });
  const bytes = JSON.stringify({ ...review, findings: [finding] });
  const name = createHash('sha256').update(bytes).digest('hex') + '.json';
  writeFileSync(path.join(checkpoints, name), bytes);
}
function stop(signal) {
  if (mode === 'checkpoint-on-exit') checkpoint(${JSON.stringify(signalFinding)});
  log(process.env.FAKE_CODEX_EXIT_LOG, { signal });
  process.exit(0);
}
process.once('SIGINT', () => stop('SIGINT'));
process.once('SIGTERM', () => stop('SIGTERM'));
if (mode === 'checkpoint-on-exit') checkpoint(${JSON.stringify(earlyFinding)});
event({ type: 'thread.started', thread_id: 'stdio-fixture-' + process.pid });
log(process.env.FAKE_CODEX_START_LOG, {
  argv: process.argv.slice(2),
  context,
  authenticated: process.env.CODEX_API_KEY === 'synthetic-stdio-key',
  knowledgeBase: process.env.CODEX_SECURITY_KNOWLEDGE_BASE,
  draftTool: stdin.includes('record_codex_security_scan_draft'),
  readReference: readFileSync(path.join(context.pluginRoot, 'references/core-scan.md')).length > 0,
});
if (mode === 'quota' && context.workerLabel !== 'discovery-0001') {
  checkpoint(${JSON.stringify(signalFinding)});
  event({type:'turn.failed',error:{message:'You’ve hit your usage limit. Try again later.'}});
  process.exit(1);
}
if (mode === 'complete' || mode === 'quota' || (mode === 'complete-first' && context.workerLabel === 'discovery-0001')) {
  if (mode === 'quota') review.findings.push(${JSON.stringify(earlyFinding)});
  writeFileSync(path.join(root, 'result.json'), JSON.stringify(review));
  event({ type: 'item.completed', item: { id: 'message-1', type: 'agent_message', text: 'fixture completed' } });
  event({ type: 'turn.completed', usage: { input_tokens: 7, cached_input_tokens: 3, output_tokens: 2 } });
  process.exit(0);
}
setInterval(() => {}, 1000);
}
`,
  );
  await chmod(executablePath, 0o755);
}

async function writeHelperObserver(executablePath: string) {
  await writeFile(
    executablePath,
    `
import fs from "node:fs";
import {syncBuiltinESMExports} from "node:module";
if(process.argv[1]?.endsWith("/mcp/helpers.mjs")){
  const original=fs.readFileSync;
  fs.readFileSync=(file,...options)=>{
    const bytes=original(file,...options);
    if(file===0){
      const command=process.argv[2]==="workbench-cli"?JSON.parse(bytes).args[0]:process.argv[2];
      const launch={command,flags:process.execArgv,script:process.argv[1],cwd:process.cwd()};
      fs.appendFileSync(process.env.FAKE_WORKBENCH_LAUNCH_LOG,JSON.stringify(launch)+"\\n");
      const control=process.env.FAKE_WORKBENCH_FAILURE;
      if(fs.existsSync(control)&&original(control,"utf8")===command){
        fs.unlinkSync(control);
        console.error("injected "+command+" failure");
        process.exit(1);
      }
    }
    return bytes;
  };
  syncBuiltinESMExports();
}
`,
  );
}
