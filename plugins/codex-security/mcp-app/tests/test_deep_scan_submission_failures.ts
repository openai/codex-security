import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, test, type TestContext } from "node:test";
import type { CodexWorkerRequest } from "../src/deep-scan/types.js";
import { mockWorkerSpawn } from "./deep_scan_cancellation_cases.ts";
import {
  fakeCodexFixture,
  temporaryDirectories,
  workerRequest,
} from "./deep_scan_executor_fixture.ts";
import {
  captureDrafts,
  CodexSdkWorkerExecutor,
  coordinatorFixture,
  recordCodexSecurityWorkerScanDraft,
  recordingClock,
  startCoordinator,
  temporaryDirectories as coordinatorDirectories,
} from "./deep_scan_coordinator_fixture.ts";
import { trustedParentSandbox } from "./support/fake-codex-fixture.ts";
import { replaceEnvironment } from "./support/fake-codex-source.ts";
import { finding, workerDraft } from "./scan-draft-fixture.ts";

const config = {
  workers: 1,
  subagents: 0,
  stopAfterNoNew: 1,
  stopAfterConsecutiveErrors: 2,
  maxDiscoveryRuns: 1,
};

afterEach(async () => {
  await temporaryDirectories.cleanup();
  await coordinatorDirectories.cleanup();
});

function submission(status: string, fields: object = {}) {
  return {
    type: "item.completed",
    item: {
      type: "mcp_tool_call",
      server: "cs_artifacts",
      tool: "record_codex_security_scan_draft",
      status,
      ...fields,
    },
  };
}

const rejected = submission("failed", {
  result: { content: [{ type: "text", text: "Invalid input at threatModel" }] },
});
const disconnected = submission("failed", {
  error: { message: "transport closed" },
});
const saved = submission("completed");

async function worker(t: TestContext) {
  t.after(replaceEnvironment({ FAKE_CODEX_MARKER: undefined }));
  const { root, executablePath } = await fakeCodexFixture(null);
  t.after(mockWorkerSpawn(executablePath));
  t.after(
    replaceEnvironment({
      CODEX_HOME: root,
      CODEX_SECURITY_CONFIG_PATH: join(root, "config.toml"),
      CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: undefined,
      OPENAI_API_KEY: undefined,
      CODEX_API_KEY: "synthetic-worker-key",
    }),
  );
  const executor = new CodexSdkWorkerExecutor({
    parentSandbox: trustedParentSandbox,
    deepScanConfig: config,
  });
  let turn = 0;
  return async (events: unknown[], options?: Partial<CodexWorkerRequest>) => {
    const promptPath = join(root, `events-${++turn}.md`);
    const prompt =
      "STREAM_EVENTS COMPLETE_THEN_HANG\n" + JSON.stringify(events);
    await writeFile(promptPath, prompt);
    return executor.run(
      workerRequest(promptPath, root, {
        ...options,
        promptPath,
        continuationPrompt: prompt,
      }),
    );
  };
}

test("only successful draft submissions reset a worker's failure streak", async (t) => {
  const run = await worker(t);
  const read = submission("completed", { tool: "read_deep_scan_peer_notes" });
  await Promise.all([
    assert.rejects(
      run([rejected, read, rejected]),
      /2 consecutive failed draft submissions: Invalid input at threatModel/,
    ),
    run(
      [
        rejected,
        saved,
        rejected,
        submission("failed", { server: "unrelated" }),
      ],
      { resumeThreadId: "another-worker" },
    ),
  ]);
});

for (const [failure, delay] of [
  [rejected, 0],
  [disconnected, 60_000],
] as const) {
  test(`resumes a partial draft after ${delay ? "transport failure" : "writer rejection"} and accepts the completed checkpoint`, async (t) => {
    const run = await worker(t);
    const { fixture, store } = await coordinatorFixture(config);
    const { scanId } = fixture.run;
    const { drafts, onComplete } = captureDrafts();
    const requests: CodexWorkerRequest[] = [];
    const sleeps: number[] = [];
    const coordinator = startCoordinator(
      fixture,
      store,
      {
        async run(request) {
          requests.push(request);
          const complete = requests.length === 2;
          await recordCodexSecurityWorkerScanDraft(
            {
              root: request.workingDirectory,
              repoRoot: fixture.run.targetPath,
              layout: "worker",
              scanId,
            },
            workerDraft(complete ? [] : [finding("preserved", "fixture.ts")], {
              scanId,
              complete,
            }),
          );
          return run([saved, failure, failure], request);
        },
      },
      {
        clock: recordingClock(sleeps),
        random: () => 0,
        retryDelaysMs: [60_000],
        onComplete,
      },
    );
    const terminal = await coordinator.wait(AbortSignal.timeout(120_000));
    assert.equal(terminal.status, "succeeded", terminal.error);
    assert.deepEqual(
      requests.map((r) => r.resumeThreadId),
      [undefined, "fixture-thread-id"],
    );
    assert.deepEqual(sleeps, [delay]);
    if (failure === rejected)
      assert.match(
        requests[1].continuationPrompt!,
        /Invalid input at threatModel/,
      );
    assert.equal(drafts[0].findings.length, 1);
  });
}
