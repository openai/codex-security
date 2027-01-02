import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import assert from "node:assert/strict";
import { after, test } from "node:test";
import type { CodexWorkerRequest } from "../src/deep-scan/types.js";
import {
  coordinatorFixture,
  FakeExecutor,
  HostedExecutionError,
  runCoordinator,
  temporaryDirectories,
} from "./deep_scan_coordinator_fixture.ts";

after(() => temporaryDirectories.cleanup());

class RetainedExecutor extends FakeExecutor {
  released: string[] = [];
  previous = new Map<string, string>();

  corrupt = false;

  override async run(request: CodexWorkerRequest) {
    const previous = this.previous.get(request.workingDirectory);
    if (request.resumeThreadId) {
      assert.equal(this.released.includes(request.resumeThreadId), false);
    } else if (previous) {
      assert.ok(
        this.released.includes(previous),
        "abandoned sessions must be released before replacement",
      );
    }
    const result = await super.run({
      ...request,
      onThreadStarted: async (threadId) => {
        this.previous.set(request.workingDirectory, threadId);
        await request.onThreadStarted?.(threadId);
      },
    });
    if (this.corrupt && this.discoveryCalls === 1)
      await writeFile(join(request.workingDirectory, "result.json"), "{");
    return result;
  }

  async releaseSession(threadId: string) {
    assert.equal(
      this.released.includes(threadId),
      false,
      "a session is released once",
    );
    this.released.push(threadId);
  }
}

for (const [label, options, sessions] of [
  ["missing output resumes the retained session", { missingResults: 1 }, 1],
  ["invalid output releases before starting a replacement", {}, 2],
] as const) {
  test(label, async () => {
    const { fixture, store } = await coordinatorFixture({
      workers: 1,
      subagents: 3,
      stopAfterNoNew: 1,
      maxDiscoveryRuns: 1,
    });
    const executor = new RetainedExecutor(options);
    executor.corrupt = sessions === 2;
    const terminal = await runCoordinator(fixture, store, executor, {
      retryDelaysMs: [0],
      random: () => 0,
    });
    assert.equal(terminal?.status, "succeeded", terminal?.error);
    assert.equal(executor.discoveryCalls, 2);
    assert.equal(executor.released.length, sessions);
  });
}

test("discovery expiry cannot publish an unconfirmed hosted turn", async (t) => {
  const { fixture, store } = await coordinatorFixture();
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const terminal = await runCoordinator(
    fixture,
    store,
    {
      async run({ signal }) {
        t.mock.timers.tick(500);
        assert.ok(signal.aborted);
        throw new HostedExecutionError("host acceptance unknown");
      },
    },
    { discoveryTimeoutMs: 500 },
  );
  assert.equal(terminal?.status, "failed");
  assert.match(terminal.error ?? "", /host acceptance unknown/);
});
