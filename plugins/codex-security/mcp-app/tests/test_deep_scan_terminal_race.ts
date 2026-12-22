import assert from "node:assert/strict";
import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { mkdir, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { setImmediate } from "node:timers/promises";
import * as z from "zod/v4";
import { asRecord, isRecord } from "../src/record.ts";
import { createWorkbenchRunner } from "./workbench-command-fixture.ts";
import type { DeepScanCoordinator } from "../src/deep-scan/coordinator.ts";
import {
  recordCodexSecurityWorkerScanDraft,
  standardScanDraft,
  pausePoint,
} from "./deep_scan_coordinator_fixture.ts";
import type { CodexWorkerRequest } from "../src/deep-scan/types.ts";
import { once } from "node:events";
import {
  CodexSdkWorkerExecutor,
  DeepScanCoordinatorRegistry,
  connect,
  threadId,
  workbench,
} from "./deep_scan_server_fixture.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const timeout = { timeout: 30_000 };
const failureMessage = "fixture parent failure";
const lostMessage = "committed cancellation response lost";
type Result = Awaited<ReturnType<Client["callTool"]>>;

function ok(result: Result) {
  assert.notEqual(result.isError, true, JSON.stringify(result.content));
  assert.ok(isRecord(result.structuredContent));
  return result.structuredContent;
}

const scanResult = z.looseObject({
  scanId: z.string(),
  progress: z.object({ status: z.string() }),
});

function workspaceScan(result: Result) {
  return scanResult.parse(asRecord(ok(result).workspace)?.results);
}

function rejected(result: Result, message: string) {
  assert.equal(result.isError, true);
  assert.ok(
    JSON.stringify(result.content).includes(message),
    JSON.stringify(result.content),
  );
}

async function scanAt(
  t: TestContext,
  stage: "worker" | "finish" | "cleanup",
  earlyReceipt = false,
  interrupted?: "advanced" | "merged",
) {
  const root = await temporaryDirectory("deep-scan-terminal-race-", true);
  const target = join(root, "target");
  const config = join(root, "codex-home", "codex-security");
  const gates: ReturnType<typeof pausePoint>[] = [];
  let coordinator: DeepScanCoordinator;
  let started: Promise<Result>;
  t.after(async () => {
    for (const gate of gates) gate.release();
    coordinator?.cancel("fixture cleanup");
    await started?.catch(() => {});
    await rm(root, { recursive: true, force: true });
  });
  function gate() {
    const point = pausePoint();
    gates.push(point);
    return point;
  }
  await mkdir(target);
  await writeFile(join(target, "fixture.py"), "const value = 1;\n");
  await mkdir(config, {
    recursive: true,
  });
  await writeFile(
    join(config, "config.toml"),
    "[deep_scan]\nworkers = 1\nmax_discovery_runs = 1\n" +
      (stage === "worker" ? "" : "max_time_hours = 1e-12\n"),
    { mode: 0o600 },
  );
  const run = createWorkbenchRunner(root, !!interrupted);
  const held = gate();
  const before: Record<string, () => Promise<void>> = {};
  const after: Record<string, () => Promise<void>> = {};
  const calls: string[] = [];
  let scanId: string;
  let finished = false;
  workbench.root = join(root, "scans");
  workbench.run = async (args: string[]) => {
    const cmd = args[0];
    calls.push(cmd);
    await before[cmd]?.();
    const result = await run(args);
    if (cmd === "begin-deep-scan") scanId = result.deepScan.scanId;
    if (cmd === "finish-deep-scan") finished = true;
    if (
      finished &&
      ((stage === "finish" && cmd === "finish-deep-scan") ||
        (stage === "cleanup" && cmd === "get-deep-scan"))
    ) {
      finished = false;
      await held.pause();
    }
    await after[cmd]?.();
    return result;
  };
  const workerReady = Promise.withResolvers<void>();
  let workerRunning = false;
  t.mock.method(
    CodexSdkWorkerExecutor.prototype,
    "run",
    async ({ artifactContext, signal }: CodexWorkerRequest) => {
      assert.ok(artifactContext);
      const result = join(artifactContext.root, "result.json");
      if (interrupted) {
        await recordCodexSecurityWorkerScanDraft(
          { ...artifactContext, scanId },
          {
            scanId,
            complete: false,
            findings: [],
            reviewState: {
              surfaces:
                interrupted === "merged"
                  ? [{ label: "Earlier query", disposition: "needs_follow_up" }]
                  : [],
              explicitExclusions: [],
              deferred: [],
            },
          },
        );
        if (interrupted === "advanced")
          await rename(result, result + ".previous");
      }
      await recordCodexSecurityWorkerScanDraft(
        { ...artifactContext, scanId },
        standardScanDraft(scanId, "saved-issue", "reviewer"),
      );
      // Simulate stopping after the head advanced, before result replacement.
      if (interrupted === "advanced")
        await rename(result + ".previous", result);
      workerRunning = true;
      workerReady.resolve();
      if (!signal.aborted) await once(signal, "abort");
      workerRunning = false;
      throw new DOMException("Canceled", "AbortError");
    },
  );
  const prototype = DeepScanCoordinatorRegistry.prototype;
  const startCoordinator = prototype.start;
  t.mock.method(prototype, "start", function (this: unknown, options: object) {
    coordinator = startCoordinator.call(this, {
      ...options,
      heartbeatIntervalMs: 60_000,
      log: undefined,
    });
    return coordinator;
  });
  const { call, start } = await connect(t);
  const deepScan = "start_codex_security_deep_scan";
  started = earlyReceipt
    ? call(deepScan, { targetPath: target, returnScanIdEarly: true })
    : start(target);
  const ready = stage === "worker" ? workerReady.promise : held.entered;
  if (earlyReceipt) {
    assert.equal(ok(await started).scanId, scanId!);
    await ready;
  } else {
    await Promise.race([
      ready,
      started.then((result) => assert.fail(JSON.stringify(result.content))),
    ]);
  }
  const parent = (cmd: string, ...args: string[]) =>
    run([cmd, "--scan-id", scanId, ...args]);
  return {
    gate,
    scanId: scanId!,
    run,
    parent,
    before,
    after,
    calls,
    started,
    workerRunning: () => workerRunning,
    coordinator: coordinator!,
    release: held.release,
    rejoin: () => call(deepScan, { scanId }),
    cancel: () => call("cancel_codex_security_scan_from_app", { scanId }),
    fail: () =>
      call("fail_codex_security_scan", { scanId, message: failureMessage }),
    deep: async () =>
      (await parent("get-deep-scan", "--thread-id", threadId)).deepScan,
    saved: async () => (await parent("get-scan")).workspace.results,
  };
}

test(
  "rejoining by ID during detached publication shares one completion",
  timeout,
  async (t) => {
    const scan = await scanAt(t, "cleanup", true);
    const sealing = scan.gate();
    scan.before["complete-scan"] = sealing.pause;
    scan.release();
    await sealing.entered;
    const joined = Promise.withResolvers<void>();
    scan.after["begin-deep-scan"] = async () => joined.resolve();
    const result = scan.rejoin();
    await joined.promise;
    await setImmediate();
    sealing.release();
    const completion = asRecord(ok(await result).completion);
    assert.equal(asRecord(completion?.scan)?.reportAvailable, true);
    assert.equal(scan.calls.filter((cmd) => cmd === "complete-scan").length, 1);
  },
);

for (const response of ["early", "late"] as const) {
  test(
    `a committed parent failure defeats a pending cancellation with ${response} notification`,
    timeout,
    async (t) => {
      const scan = await scanAt(t, "cleanup");
      const cancellation = scan.gate();
      const failure = scan.gate();
      scan.before["cancel-scan"] = cancellation.pause;
      scan.after["fail-scan"] = failure.pause;
      const cancel = scan.cancel();
      await cancellation.entered;
      const fail = scan.fail();
      await failure.entered;
      assert.equal((await scan.deep()).status, "succeeded");
      assert.equal((await scan.saved()).progress.status, "failed");
      if (response === "early") {
        failure.release();
        ok(await fail);
      }
      cancellation.release();
      scan.release();
      rejected(await cancel, "Only a running scan can be canceled");
      const stopped = await scan.coordinator.settled();
      assert.equal(
        stopped.status,
        response === "early" ? "failed" : "succeeded",
      );
      if (response === "early") assert.equal(stopped.error, failureMessage);
      failure.release();
      ok(await fail);
      assert.equal((await scan.started).isError, true);
    },
  );
}

test(
  "a lost cancellation response after successful discovery reaches both waiters",
  timeout,
  async (t) => {
    const scan = await scanAt(t, "cleanup");
    const writing = scan.gate();
    scan.after["cancel-scan"] = async () => {
      await writing.pause();
      throw new Error(lostMessage);
    };
    const cancel = scan.cancel();
    await writing.entered;
    writing.release();
    scan.release();
    rejected(await cancel, lostMessage);
    rejected(await scan.started, lostMessage);
    assert.equal((await scan.saved()).progress.status, "canceled");
  },
);

for (const [stage, status] of [
  ["finish", "canceled"],
  ["worker", "canceled"],
  ["worker", "failed"],
] as const) {
  test(
    `cancellation during ${stage} recognizes a saved ${status} parent`,
    timeout,
    async (t) => {
      const scan = await scanAt(t, stage);
      if (status === "failed")
        await scan.parent("fail-scan", "--message", failureMessage);
      else await scan.parent("cancel-scan");
      const read = Promise.withResolvers<void>();
      scan.after["get-scan"] = async () => read.resolve();
      const cancel = scan.cancel();
      await read.promise;
      await setImmediate();
      assert.equal(scan.workerRunning(), false);
      scan.release();
      const saved = workspaceScan(await cancel);
      assert.equal(saved.progress.status, status);
      assert.equal(scan.calls.includes("cancel-scan"), false);
      if (status === "failed") {
        assert.equal(saved.failureMessage, failureMessage);
        rejected(await scan.started, failureMessage);
      } else assert.equal(ok(await scan.started).status, status);
    },
  );
}

for (const interrupted of ["advanced", "merged"] as const)
  test(
    `Canceled worker cleanup keeps the ${interrupted} checkpoint selected by an interrupted parent failure`,
    timeout,
    async (t) => {
      const scan = await scanAt(t, "worker", false, interrupted);
      const cleanup = scan.gate();
      scan.after["upsert-deep-scan-worker"] = cleanup.pause;
      const cancel = scan.cancel();
      await cleanup.entered;
      ok(await scan.fail());
      cleanup.release();
      await cancel;
      rejected(await scan.started, failureMessage);
      assert.equal((await scan.deep()).error, failureMessage);
      assert.equal((await scan.saved()).findingCount, 1);
    },
  );

for (const lost of [false, true]) {
  test(
    `a redundant failure during stopped publication preserves ${lost ? "the lost response" : "cancellation"}`,
    timeout,
    async (t) => {
      const scan = await scanAt(t, "worker");
      const publication = scan.gate();
      scan.before["preserve-scan-results"] = publication.pause;
      if (lost)
        scan.after["cancel-scan"] = async () => {
          throw new Error(lostMessage);
        };
      let returned = false;
      const cancel = scan.cancel().then((result) => {
        returned = true;
        return result;
      });
      await publication.entered;
      const failure = await scan.fail();
      assert.equal(
        scanResult.parse(ok(failure).scan).progress.status,
        "canceled",
      );
      assert.match(JSON.stringify(failure.content), /already canceled/);
      assert.equal(returned, false);
      assert.equal((await scan.deep()).status, "canceled");
      assert.equal((await scan.saved()).progress.status, "canceled");
      publication.release();
      if (lost) {
        rejected(await cancel, lostMessage);
        rejected(await scan.started, lostMessage);
      } else {
        assert.equal(workspaceScan(await cancel).progress.status, "canceled");
        assert.equal(ok(await scan.started).status, "canceled");
      }
      assert.equal((await scan.saved()).findingCount, 1);
    },
  );
}

for (const [timing, stage, lost] of [
  ["before", "cleanup"],
  ["during", "cleanup"],
  ["during", "finish"],
  ["during", "finish", true],
] as const) {
  test(
    `cancellation recognizes completion ${timing} admission at ${stage}${lost ? " with a lost response" : ""}`,
    timeout,
    async (t) => {
      const scan = await scanAt(t, stage);
      const read = scan.gate();
      scan.after["get-scan"] = read.pause;
      if (lost)
        scan.after["finish-deep-scan"] = async () => {
          throw new Error("committed finish response lost");
        };
      if (timing === "before") await scan.parent("complete-scan");
      const cancel = scan.cancel();
      await read.entered;
      if (timing === "during") await scan.parent("complete-scan");
      read.release();
      await setImmediate();
      scan.release();
      if (timing === "before") {
        assert.equal(workspaceScan(await cancel).progress.status, "complete");
        assert.equal(scan.calls.includes("cancel-scan"), false);
      } else rejected(await cancel, "Only a running scan can be canceled");
      assert.equal((await scan.coordinator.settled()).status, "succeeded");
      assert.partialDeepStrictEqual(ok(await scan.started), {
        completion: { scan: { reportAvailable: true } },
      });
      assert.equal((await scan.saved()).progress.status, "complete");
    },
  );
}

test(
  "joined cancellation returns the original scan while its first caller displays the replacement",
  timeout,
  async (t) => {
    const scan = await scanAt(t, "cleanup");
    const write = scan.gate();
    scan.before["cancel-scan"] = write.pause;
    const first = scan.cancel();
    await write.entered;
    const joined = scan.cancel();
    const workspace = await scan.parent("cancel-scan");
    const replacement = await scan.run([
      "start-scan",
      "--workspace-id",
      workspace.id,
    ]);
    const next = replacement.results.scanId;
    assert.notEqual(next, scan.scanId);
    scan.release();
    assert.equal(await scan.coordinator.wait(undefined, 0), undefined);
    write.release();
    const responses = await Promise.all([first, joined]);
    for (const response of responses)
      assert.deepEqual(response._meta, {
        "codex/telemetry": { span: { target_id: scan.scanId } },
      });
    assert.equal(workspaceScan(responses[0]).scanId, next);
    const original = workspaceScan(responses[1]);
    assert.equal(original.scanId, scan.scanId);
    assert.equal(original.progress.status, "canceled");
    assert.equal(scan.calls.filter((c) => c === "cancel-scan").length, 1);
    assert.equal(ok(await scan.started).status, "canceled");
  },
);

test(
  "a cancellation arriving as local discovery settles still stops its running parent",
  timeout,
  async (t) => {
    const scan = await scanAt(t, "cleanup");
    const finishing = scan.gate();
    scan.before["complete-scan"] = finishing.pause;
    // The host may find a coordinator whose terminal promise has resolved before registry eviction.
    const local = scan.coordinator.cancelAfterPersistence.bind(
      scan.coordinator,
    );
    const late = t.mock.method(
      scan.coordinator,
      "cancelAfterPersistence",
      async (...args: Parameters<typeof local>) => {
        scan.release();
        await scan.coordinator.settled();
        return local(...args);
      },
    );
    const canceled = workspaceScan(await scan.cancel());
    assert.equal(late.mock.callCount(), 1);
    assert.equal(canceled.progress.status, "canceled");
    assert.equal((await scan.saved()).progress.status, "canceled");
    finishing.release();
    assert.equal((await scan.coordinator.settled()).status, "succeeded");
    rejected(await scan.started, "Only a running scan can be completed");
  },
);
