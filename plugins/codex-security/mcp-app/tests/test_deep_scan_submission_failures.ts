import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { afterEach, test, type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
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

async function fixture(t: TestContext, onAbort?: () => void) {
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
  const signals: AbortSignal[] = [];
  t.after(
    mockWorkerSpawn(fake.executablePath, (_child, _args, options) => {
      const signal = options.signal!;
      signals.push(signal);
      if (onAbort) signal.addEventListener("abort", onAbort, { once: true });
    }),
  );
  let sequence = 0;
  return {
    root: fake.root,
    signals,
    async run(
      events: unknown[],
      request?: Partial<CodexWorkerRequest>,
      limit = 2,
    ) {
      const promptPath = path.join(fake.root, `events-${++sequence}.md`);
      const continuationPrompt = "STREAM_EVENTS\n" + JSON.stringify(events);
      await writeFile(promptPath, continuationPrompt);
      return new CodexSdkWorkerExecutor({
        parentSandbox: trustedParentSandbox,
        deepScanConfig: { ...config, stopAfterConsecutiveErrors: limit },
      }).run(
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
  const client = new Client({ name: "submission-fixture", version: "1.0.0" });
  const [left, right] = InMemoryTransport.createLinkedPair();
  await server.connect(right);
  await client.connect(left);
  t.after(async () => {
    await client.close();
    await server.close();
  });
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
  }
  assert.ok(f.signals.every((s) => s.aborted));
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
  assert.equal(f.signals[0].aborted, false);
  assert.equal((await readJson(f.root, "result.json")).findings.length, 1);
});

test("concurrent resumed turns enforce their own limits", async (t) => {
  const f = await fixture(t);
  const events = [submission("failed"), submission("failed")];
  const [, result] = await Promise.all([
    assert.rejects(
      f.run(events, { resumeThreadId: "first" }, 2),
      /2 consecutive failed/,
    ),
    f.run(events, { resumeThreadId: "second" }, 3),
  ]);
  assert.equal(result.threadId, "second");
  assert.equal(f.signals.filter((s) => s.aborted).length, 1);
});

for (const outcome of ["succeeded", "failed", "canceled"] as const) {
  test(`coordinator retains checkpoints when a submission attempt stops (${outcome})`, async (t) => {
    const f = await fixture(
      t,
      outcome === "canceled"
        ? () => coordinator.cancel("user cancellation")
        : undefined,
    );
    const { fixture: scan, store } = await coordinatorFixture({
      ...config,
      maxDiscoveryRuns: outcome === "failed" ? 3 : 1,
    });
    const { drafts, onComplete } = captureDrafts();
    const resumes: (string | undefined)[] = [];
    const coordinator = createCoordinator(
      scan,
      store,
      {
        async run(request) {
          const first = resumes.length === 0;
          resumes.push(request.resumeThreadId);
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
          const events = [saved];
          // After the successful retry, malformed duplicate calls hit the limit
          // again. The validated complete draft should finish the review.
          if (!complete || outcome === "succeeded") {
            const failure = await submit({ threatModel: "{}" });
            events.push(failure, failure);
          }
          return f.run(events, request);
        },
      },
      { retryDelaysMs: [0], onComplete },
    );
    coordinator.start();
    const terminal = await coordinator.wait(AbortSignal.timeout(120_000));
    assert.equal(terminal.status, outcome, terminal.error);
    const retry = [undefined, "fixture-thread-id"];
    if (outcome === "failed") {
      assert.deepEqual(resumes, [undefined, ...retry, ...retry]);
      const aggregate = await readJson(store.iterations[0].resultPath);
      assert.equal(aggregate.findings.length, 1);
      assert.ok(aggregate.findings[0].provenance);
    } else {
      assert.deepEqual(resumes, outcome === "canceled" ? [undefined] : retry);
    }
    if (outcome === "succeeded") assert.equal(drafts[0].findings.length, 1);
    else assert.equal(store.finishCalls.length, 0);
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
