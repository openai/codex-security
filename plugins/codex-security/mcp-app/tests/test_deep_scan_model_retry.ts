import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { after, test } from "node:test";
import { executor } from "./support/deep-scan-executor-module.ts";
import { restoreEnv } from "./support/fake-codex-source.ts";
import type { CodexWorkerRequest } from "../src/deep-scan/types.ts";
import {
  coordinatorFixture,
  captureDrafts,
  createCoordinator,
  FakeExecutor,
  immediateClock,
  readModelFileInputs,
  runCoordinator,
  temporaryDirectories,
  validateModelFileInputs,
} from "./deep_scan_coordinator_fixture.ts";

after(temporaryDirectories.cleanup);

test("model input receipts include native user settings inherited by MCP workers", async () => {
  const { fixture } = await coordinatorFixture({
    workers: 1,
    maxDiscoveryRuns: 1,
  });
  const home = fixture.run.targetPath;
  const config = join(home, "config.toml");
  const snapshot = join(home, "snapshot.toml");
  const instructions = join(home, "instructions.md");
  await mkdir(home, { recursive: true });
  await writeFile(snapshot, "");
  await writeFile(instructions, "Instructions from the file");
  const saved = [
    "CODEX_HOME",
    "CODEX_SECURITY_CONFIG_PATH",
    "CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH",
  ].map((key) => [key, process.env[key]] as const);
  try {
    process.env.CODEX_HOME = home;
    delete process.env.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH;
    for (const configPath of [undefined, snapshot]) {
      restoreEnv("CODEX_SECURITY_CONFIG_PATH", configPath);
      const model = 'model_instructions_file = "instructions.md"\n';
      await writeFile(config, model);
      const modelFileInputs = await executor.currentModelFileInputs();
      const validate = () =>
        new executor.CodexSdkWorkerExecutor({
          modelFileInputs,
        }).validateModelFileInputs(new AbortController().signal);
      await writeFile(
        config,
        model + 'developer_instructions = "Added after registration"\n',
      );
      await assert.rejects(validate(), /developer_instructions changed/);
      await writeFile(config, model);
      await validate();
      assert.equal(modelFileInputs.model_instructions_file.path, instructions);
    }
    await writeFile(snapshot, 'developer_instructions = "Override"');
    const explicit = await executor.currentModelFileInputs();
    await writeFile(config, 'developer_instructions = "Home"');
    assert.deepEqual(
      (await executor.currentModelFileInputs()).developer_instructions,
      explicit.developer_instructions,
    );
  } finally {
    for (const [key, value] of saved) restoreEnv(key, value);
  }
});

test("a changed model file stops discovery retries and preserves interrupted sibling work", async () => {
  const { fixture, store } = await coordinatorFixture({
    workers: 2,
    maxDiscoveryRuns: 2,
  });
  await mkdir(fixture.run.targetPath, { recursive: true });
  const path = join(fixture.run.targetPath, "instructions.md");
  const config = { model_instructions_file: path };
  await writeFile(path, "original");
  const saved = await readModelFileInputs(config);
  let turns = 0;
  let releaseFirst!: () => void;
  const siblingStarted = new Promise<void>((resolve) => {
    releaseFirst = resolve;
  });
  const executor = {
    validateModelFileInputs: (signal: AbortSignal) =>
      validateModelFileInputs(saved, config, signal),
    async run(request: CodexWorkerRequest): Promise<never> {
      turns++;
      if (turns === 1) {
        await siblingStarted;
        throw new Error("transient connection failure");
      }
      assert.equal(turns, 2, "the retry started a new model turn");
      releaseFirst();
      return new Promise((_, reject) =>
        request.signal.addEventListener(
          "abort",
          () => reject(new Error("sibling transport stopped")),
          { once: true },
        ),
      );
    },
  };
  await assert.rejects(
    runCoordinator(fixture, store, executor, {
      retryDelaysMs: [1],
      clock: {
        ...immediateClock,
        sleep: async () => {
          await writeFile(path, "changed");
        },
      },
    }),
    /model_instructions_file changed/u,
  );
  assert.equal(turns, 2);
  assert.equal(store.run.status, "running");
  assert.ok(store.workerUpdates.every((worker) => worker.attempt === 1));
  assert.ok(
    store.workerUpdates.some(
      (worker) =>
        worker.status === "canceled" &&
        worker.error?.startsWith("coordinator_shutdown:"),
    ),
  );
});

for (const stage of ["batch", "retry"] as const) {
  test(`a discovery deadline during ${stage} model-file validation retains accepted evidence`, async (t) => {
    const { fixture, store } = await coordinatorFixture({
      stopAfterNoNew: 99,
      maxDiscoveryRuns: 8,
    });
    const first = new FakeExecutor({ discoveryCandidateId: "accepted" });
    let turns = 0;
    let discoverySignal: AbortSignal | undefined;
    let entered!: () => void;
    const validating = new Promise<void>((resolve) => {
      entered = resolve;
    });
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const { onComplete, drafts } = captureDrafts();
    const coordinator = createCoordinator(
      fixture,
      store,
      {
        async validateModelFileInputs(signal) {
          discoverySignal ??= signal;
          if (
            signal !== discoverySignal ||
            turns !== (stage === "batch" ? 1 : 2)
          )
            return;
          entered();
          return new Promise<void>((_, reject) =>
            signal.addEventListener("abort", () => reject(signal.reason), {
              once: true,
            }),
          );
        },
        async run(request) {
          if (++turns === 1) return first.run(request);
          throw new Error("transient connection failure");
        },
      },
      {
        onComplete,
        discoveryTimeoutMs: 500,
        retryDelaysMs: [1],
        clock: immediateClock,
      },
    );
    t.after(() => coordinator.cancel("fixture cleanup"));
    coordinator.start();
    await validating;
    t.mock.timers.tick(500);
    t.mock.timers.reset();
    const terminal = await coordinator.wait(undefined, 5_000);
    assert.equal(terminal?.status, "succeeded", terminal?.error);
    assert.equal(terminal.terminalReason, "capped");
    const [manifest] = drafts;
    assert.ok(manifest);
    assert.deepEqual(
      manifest.findings.map((finding) => finding.provenance["candidateId"]),
      ["accepted"],
    );
    assert.equal(turns, stage === "batch" ? 1 : 2);
    assert.equal(store.iterations[0]?.workerIds.length, 1);
    assert.deepEqual(store.finishCalls[0]?.omittedWorkerIds, []);
    assert.equal(store.failureMessages.length, 0);
    if (stage === "retry")
      assert.ok(
        store.workerUpdates.some(
          (worker) => worker.status === "canceled" && worker.attempt === 1,
        ),
      );
  });
}
