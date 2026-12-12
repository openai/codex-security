import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { stringify as stringifyToml } from "smol-toml";
import { assertFlagPair, assertConfigOverrides } from "./assertions.ts";
import {
  CodexSdkWorkerExecutor,
  launchWorker,
  withWorkerFixture,
  workerRequest,
} from "./deep_scan_executor_fixture.ts";
import { trustedParentSandbox } from "./support/fake-codex-fixture.ts";
import { jsonLines, readJson } from "./support/json.ts";

export async function testWorkerCyberAccessSettings() {
  await withWorkerFixture(async ({ root }, prompt, output) => {
    await writeFile(prompt, "Review.");
    await writeFile(path.join(root, "private.config.toml"), "");
    await writeFile(
      path.join(root, "config.toml"),
      "[features]\napi_key_cyber_access_programs = false\n",
    );
    const parent = {
      daybreak: false,
      service_tier: "ultrafast",
      codex_security: { cyber_access_program: "standard" },
      features: { cli_daybreak: true, api_key_model_discovery: true },
      profile: "cloud.production",
      profiles: {
        "cloud.production": {
          daybreak: true,
          features: { cli_daybreak: false },
        },
      },
    };
    const cases = [
      {
        threadId: "active",
        recordedTurn: "current",
        program: "daybreak_blue",
        tier: "default",
        expectedProgram: "daybreak_blue",
        expectedTier: "default",
        gate: true,
        daybreak: true,
      },
      {
        threadId: "disabled",
        recordedTurn: "current",
        program: "daybreak_red",
        tier: "fast",
        snapshot: {
          native_profile: "private",
          daybreak: false,
          features: { api_key_cyber_access_programs: false },
        },
        expectedProgram: "daybreak_red",
        expectedTier: "fast",
        gate: false,
        daybreak: false,
      },
      {
        threadId: "missing",
        recordedTurn: "another",
        program: "daybreak_blue",
        expectedProgram: "standard",
        expectedTier: "ultrafast",
        gate: undefined,
        daybreak: true,
      },
    ];
    const workers = await Promise.all(
      cases.map(async (entry) => {
        const prefix = path.join(root, entry.threadId);
        const config = prefix + ".toml";
        const snapshot = prefix + ".deep.toml";
        const rollout = prefix + ".jsonl";
        await writeFile(
          config,
          stringifyToml({
            ...parent,
            features: {
              ...parent.features,
              ...(entry.snapshot && { api_key_cyber_access_programs: true }),
            },
          }),
        );
        if (entry.snapshot)
          await writeFile(
            snapshot,
            stringifyToml({ worker_runtime: entry.snapshot }),
          );
        await writeFile(
          rollout,
          jsonLines([
            { type: "session_meta", payload: { id: entry.threadId } },
            {
              type: "turn_context",
              payload: {
                turn_id: entry.recordedTurn,
                cyber_access_program: entry.program,
              },
            },
          ]),
        );
        const executor = new CodexSdkWorkerExecutor({
          parentSandbox: trustedParentSandbox,
          serviceTier: entry.tier,
          parentTurn: { threadId: entry.threadId, turnId: "current" },
        });
        const failRead = prefix + ".read-fails-once";
        const start = (attemptId: string, resumeThreadId?: string) =>
          launchWorker(
            executor,
            workerRequest(prompt, output, { attemptId, resumeThreadId }),
            {
              CODEX_HOME: root,
              CODEX_SECURITY_CONFIG_PATH: config,
              CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: entry.snapshot
                ? snapshot
                : undefined,
              OPENAI_API_KEY: undefined,
              CODEX_API_KEY: "synthetic-worker-key",
            },
          );
        return { ...entry, failRead, start };
      }),
    );
    // A transient read must prevent launch and leave the coordinator able to retry.
    await writeFile(workers[0]!.failRead, "");
    await assert.rejects(
      workers[0]!.start("failed"),
      /synthetic parent read temporary failure/,
    );
    const failed = path.join(output, "failed.json");
    assert.deepEqual((await readJson(failed + ".preflight")).requests, [
      { method: "thread/read", threadId: "active" },
    ]);
    await assert.rejects(readFile(failed), { code: "ENOENT" });

    for (const resumed of [false, true]) {
      await Promise.all(
        workers.map(async (worker) => {
          const attempt = worker.threadId + (resumed ? "-resume" : "-start");
          const { exec } = await worker.start(
            attempt,
            resumed ? "previous" : undefined,
          );
          assertFlagPair(
            exec.argv,
            "--cyber-access-program",
            worker.expectedProgram,
          );
          assertConfigOverrides(exec.argv, {
            daybreak: worker.daybreak,
            service_tier: worker.expectedTier,
            "features.cli_daybreak": false,
            "features.api_key_model_discovery": true,
            "features.api_key_cyber_access_programs": worker.gate,
            codex_security: undefined,
          });
          assert.equal(exec.environment.CODEX_API_KEY, "synthetic-worker-key");
          // Cached parent decisions, including a missing turn, survive a failed service on resume.
          if (!resumed) await writeFile(worker.failRead, "");
        }),
      );
    }
  });
}
