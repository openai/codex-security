import assert from "node:assert/strict";
import type { ChildProcess } from "node:child_process";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { afterEach, test, type TestContext } from "node:test";
import { connectMcpClient } from "./support/mcp-client.ts";
import type { CodexWorkerRequest } from "../src/deep-scan/types.js";
import {
  fakeCodexFixture,
  temporaryDirectories,
  workerRequest,
} from "./deep_scan_executor_fixture.ts";
import { mockWorkerSpawn } from "./deep_scan_cancellation_cases.ts";
import {
  captureDrafts,
  CodexSdkWorkerExecutor,
  coordinatorFixture,
  createCoordinator,
  recordingClock,
  temporaryDirectories as coordinatorDirectories,
} from "./deep_scan_coordinator_fixture.ts";
import { trustedParentSandbox } from "./support/fake-codex-fixture.ts";
import { replaceEnvironment } from "./support/fake-codex-source.ts";
import { readJson } from "./support/json.ts";
import { finding, scanId, workerDraft } from "./scan-draft-fixture.ts";
import { importSource } from "./import-module.ts";

const { createCodexSecurityArtifactWriterServer } = await importSource(
  "artifact-writer-main.ts",
);
const draftTool = "record_codex_security_scan_draft";
const config = {
  workers: 1,
  subagents: 0,
  stopAfterNoNew: 3,
  stopAfterConsecutiveErrors: 2,
  maxDiscoveryRuns: 3,
};
const preserved = finding("preserved", "fixture.ts");
afterEach(async () => {
  await temporaryDirectories.cleanup();
  await coordinatorDirectories.cleanup();
});

async function fixture(
  t: TestContext,
  deepScanConfig = config,
  onAbort?: () => void,
) {
  t.after(replaceEnvironment({ FAKE_CODEX_MARKER: undefined }));
  const fake = await fakeCodexFixture(null);
  t.after(
    replaceEnvironment({
      CODEX_HOME: fake.root,
      CODEX_SECURITY_CONFIG_PATH: path.join(fake.root, "config.toml"),
      CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: undefined,
      OPENAI_API_KEY: undefined,
      CODEX_API_KEY: "synthetic-worker-key",
    }),
  );
  const workers: { child: ChildProcess; signal: AbortSignal }[] = [];
  t.after(
    mockWorkerSpawn(fake.executablePath, (child, _args, options) => {
      const signal = options.signal!;
      workers.push({ child, signal });
      if (onAbort) signal.addEventListener("abort", onAbort, { once: true });
    }),
  );
  const executor = new CodexSdkWorkerExecutor({
    parentSandbox: trustedParentSandbox,
    deepScanConfig,
  });
  let sequence = 0;
  return {
    root: fake.root,
    workers,
    async run(events: unknown[], request?: Partial<CodexWorkerRequest>) {
      const promptPath = path.join(fake.root, `events-${++sequence}.md`);
      // The fake process buffers turn.completed and delays its exit after SIGTERM.
      const continuationPrompt =
        "STREAM_EVENTS COMPLETE_THEN_HANG\n" + JSON.stringify(events);
      await writeFile(promptPath, continuationPrompt);
      return executor.run(
        workerRequest(promptPath, fake.root, {
          ...request,
          promptPath,
          continuationPrompt,
        }),
      );
    },
  };
}

function submission(status: string, fields: object = {}) {
  return {
    type: "item.completed",
    item: {
      type: "mcp_tool_call",
      server: "cs_artifacts",
      tool: draftTool,
      status,
      ...fields,
    },
  };
}

// Replay the registered writer's MCP response as a Codex item.
async function writer(t: TestContext, root: string, id = scanId) {
  const server = await createCodexSecurityArtifactWriterServer({
    CODEX_SECURITY_ARTIFACT_ROOT: root,
    CODEX_SECURITY_REPO_ROOT: root,
    CODEX_SECURITY_SCAN_ID: id,
  });
  const client = await connectMcpClient(t, server);
  const draft = workerDraft([preserved], { scanId: id, complete: false });
  return async (override: object) => {
    const result = await client.callTool({
      name: draftTool,
      arguments: { ...draft, ...override },
    });
    return submission(result.isError ? "failed" : "completed", { result });
  };
}

test("schema, handler and transport errors stop the attempt despite intervening reads", async (t) => {
  const f = await fixture(t);
  const submit = await writer(t, f.root);
  const schema = await submit({ threatModel: "{}" });
  const handler = await submit({
    scanId: "eeeeeeee-eeee-4eee-aeee-eeeeeeeeeeee",
  });
  const transport = submission("failed", {
    error: { message: "transport closed" },
  });
  const read = submission("completed", { tool: "read_deep_scan_peer_notes" });
  const signal = new AbortController().signal;
  const onUsage = t.mock.fn();
  for (const [last, detail] of [
    [schema, /Input validation error/],
    [handler, /coordinator-bound worker scan/],
    [transport, /transport closed/],
  ] as const) {
    await assert.rejects(
      f.run([schema, read, last], { signal, onUsage }),
      (error: Error) => {
        assert.match(error.message, /2 consecutive failed draft submissions/);
        assert.match(error.message, detail);
        return true;
      },
    );
    const worker = f.workers.at(-1)!;
    assert.ok(worker.signal.aborted);
    assert.ok(
      worker.child.exitCode !== null || worker.child.signalCode !== null,
      "stopped worker must exit before draft validation",
    );
  }
  assert.equal(signal.aborted, false);
  assert.equal(onUsage.mock.callCount(), 0);
});

test("a persisted submission resets the count and unrelated failures are ignored", async (t) => {
  const f = await fixture(t);
  const submit = await writer(t, f.root);
  const failure = await submit({ threatModel: "{}" });
  const saved = await submit({});
  await f.run([
    failure,
    saved,
    failure,
    submission("failed", { server: "foreign" }),
    submission("failed", { tool: "read_deep_scan_peer_notes" }),
    { ...failure, type: "item.updated" },
  ]);
  assert.equal(f.workers[0].signal.aborted, false);
  assert.equal((await readJson(f.root, "result.json")).findings.length, 1);
});

test("resumed turns sharing an executor count their own submission failures", async (t) => {
  const f = await fixture(t, { ...config, stopAfterConsecutiveErrors: 3 });
  const failed = submission("failed");
  const [, result] = await Promise.all([
    assert.rejects(
      f.run([failed, failed, failed], { resumeThreadId: "first" }),
      /3 consecutive failed/,
    ),
    f.run([failed, failed], { resumeThreadId: "second" }),
  ]);
  assert.equal(result.threadId, "second");
  assert.equal(f.workers.filter((w) => w.signal.aborted).length, 1);
});

for (const outcome of ["succeeded", "failed", "canceled"] as const) {
  test(`coordinator retains checkpoints when a submission attempt stops (${outcome})`, async (t) => {
    const settings = {
      ...config,
      maxDiscoveryRuns: outcome === "failed" ? 3 : 1,
    };
    const f = await fixture(
      t,
      settings,
      outcome === "canceled"
        ? () => coordinator.cancel("user cancellation")
        : undefined,
    );
    const { fixture: scan, store } = await coordinatorFixture(settings);
    const { drafts, onComplete } = captureDrafts();
    const resumes: (string | undefined)[] = [];
    const sleeps: number[] = [];
    let continuation: string | undefined;
    const coordinator = createCoordinator(
      scan,
      store,
      {
        async run(request) {
          const first = resumes.length === 0;
          resumes.push(request.resumeThreadId);
          continuation = request.continuationPrompt;
          const submit = await writer(
            t,
            request.workingDirectory,
            scan.run.scanId,
          );
          const complete = outcome === "failed" ? first : !first;
          const saved = await submit({
            complete,
            ...(!first && complete && { findings: [] }),
          });
          assert.equal(saved.item.status, "completed");
          // A complete draft survives even when malformed duplicates hit the limit.
          const failure = await submit({ threatModel: "{}" });
          const last =
            outcome === "failed"
              ? submission("failed", { error: { message: "transport closed" } })
              : failure;
          return f.run([saved, failure, last], request);
        },
      },
      {
        clock: recordingClock(sleeps),
        random: () => 0,
        retryDelaysMs: [60_000],
        onComplete,
      },
    );
    coordinator.start();
    const terminal = await coordinator.wait(AbortSignal.timeout(120_000));
    assert.equal(terminal.status, outcome, terminal.error);
    const retry = [undefined, "fixture-thread-id"];
    if (outcome === "failed") {
      assert.deepEqual(resumes, [undefined, ...retry, ...retry]);
      assert.deepEqual(sleeps, [60_000, 60_000]);
      const aggregate = await readJson(store.iterations[0].resultPath);
      assert.equal(aggregate.findings.length, 1);
      assert.ok(aggregate.findings[0].provenance);
    } else {
      assert.deepEqual(resumes, outcome === "canceled" ? [undefined] : retry);
    }
    if (outcome === "succeeded") {
      assert.deepEqual(sleeps, [0]);
      assert.match(continuation ?? "", /threatModel/);
      assert.equal(drafts[0].findings.length, 1);
    } else assert.equal(store.finishCalls.length, 0);
    for (const worker of store.workers.values()) {
      if (worker.kind !== "discovery") continue;
      const head = await readJson(worker.artifactDir, "checkpoint-head.json");
      const checkpoint = await readJson(
        worker.artifactDir,
        "checkpoints",
        head.checkpoint,
      );
      assert.equal(checkpoint.complete, worker.status === "succeeded");
      assert.deepEqual(checkpoint.findings[0].provenance, preserved.provenance);
    }
  });
}
