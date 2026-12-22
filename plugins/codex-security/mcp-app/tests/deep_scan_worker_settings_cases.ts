import assert from "node:assert/strict";
import childProcess from "node:child_process";
import { writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import path from "node:path";
import { stringify } from "smol-toml";
import * as z from "zod/v4";
import { CodexSdkWorkerExecutor } from "./support/deep-scan-executor-module.ts";
import {
  captureWorkerLaunches,
  fakeCodexFixture,
  workerRequest,
} from "./deep_scan_executor_fixture.ts";
import { replaceEnvironment, restoreEnv } from "./support/environment.ts";
import { trustedParentSandbox as parentSandbox } from "./support/fake-codex-fixture.ts";
import { assertFlagPair, assertConfigOverrides } from "./assertions.ts";
import { readJson } from "./support/json.ts";

const launchSchema = z.object({
  argv: z.array(z.string()),
  requests: z.array(z.object({ method: z.string() })).optional(),
  openaiAuthentication: z.object({ CODEX_API_KEY: z.string() }).optional(),
});

export async function testWorkerCyberAccessSettings() {
  const fixture = await fakeCodexFixture();
  const { root } = fixture;
  const prompt = path.join(root, "prompt.md");
  await writeFile(prompt, "CAPTURE_SYNTHETIC_OPENAI_AUTH");
  await writeFile(
    path.join(root, "config.toml"),
    "[features]\napi_key_cyber_access_programs=false",
  );
  await writeFile(path.join(root, "private.config.toml"), "");
  const turn = { threadId: "thread", turnId: "active" };
  function saveProgram(program?: string) {
    return writeFile(
      path.join(root, "thread.jsonl"),
      [
        { type: "session_meta", payload: { id: turn.threadId } },
        {
          type: "turn_context",
          payload: { turn_id: turn.turnId, cyber_access_program: program },
        },
      ]
        .map((row) => JSON.stringify(row))
        .join("\n") + "\n",
    );
  }

  const base = {
    profile: "cloud.production",
    daybreak: false,
    service_tier: "flex",
    features: {
      cli_daybreak: false,
      api_key_model_discovery: true,
      api_key_cyber_access_programs: false,
    },
    profiles: {
      "cloud.production": {
        daybreak: true,
        service_tier: "fast",
        features: { api_key_cyber_access_programs: true },
      },
    },
    codex_security: { cyber_access_program: "daybreak_blue" },
  };
  const cases = [
    {
      name: "no settings",
    },
    {
      name: "no matching parent turn keeps the runner defaults",
      parentTurn: { ...turn, turnId: "missing" },
    },
    {
      name: "inherit server selection across worker start and resume",
      parentTurn: turn,
      serverDefault: true,
    },
    {
      name: "keep an explicit scan program when the parent omitted it",
      parentTurn: turn,
      config: { codex_security: { cyber_access_program: "daybreak_blue" } },
      program: "daybreak_blue",
    },
    {
      name: "respect a worker opt-out when the parent omitted the program",
      parentTurn: turn,
      config: { daybreak: false },
      daybreak: false,
    },
    {
      name: "inherit explicit Standard over a scan program",
      parentTurn: turn,
      parentProgram: "standard",
      config: { codex_security: { cyber_access_program: "daybreak_blue" } },
      program: "standard",
      gate: true,
    },
    {
      name: "inherit program and enable gate over native home",
      parentTurn: turn,
      parentProgram: "daybreak_red",
      program: "daybreak_red",
      gate: true,
    },
    {
      name: "fall back to scan settings for a missing turn",
      parentTurn: { ...turn, turnId: "missing" },
      config: base,
      daybreak: true,
      cli: false,
      discovery: true,
      program: "daybreak_blue",
      gate: true,
      tier: "fast",
    },
    {
      name: "respect disabled gate and parent speed across retry and resume",
      parentTurn: turn,
      parentProgram: "daybreak_red",
      config: base,
      snapshot: {
        native_profile: "private",
        daybreak: false,
        features: {
          api_key_cyber_access_programs: false,
          cli_daybreak: true,
          api_key_model_discovery: false,
        },
      },
      parentServiceTier: "default",
      daybreak: false,
      cli: true,
      discovery: false,
      program: "daybreak_red",
      gate: false,
      tier: "default",
    },
  ];
  const restore = replaceEnvironment({
    CODEX_HOME: root,
    CODEX_CLI_PATH: process.execPath,
    CODEX_SECURITY_CONFIG_PATH: undefined,
    CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: undefined,
    OPENAI_API_KEY: undefined,
    CODEX_API_KEY: "synthetic-worker-api-key",
  });
  const configPath = path.join(root, "scan.toml");
  const deepPath = path.join(root, "snapshot.toml");
  const original = childProcess.spawn;
  const launches = captureWorkerLaunches(original, fixture);
  try {
    for (const c of cases) {
      await saveProgram(c.parentProgram);
      restoreEnv("CODEX_SECURITY_CONFIG_PATH", c.config && configPath);
      restoreEnv(
        "CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH",
        c.snapshot && deepPath,
      );
      if (c.config) await writeFile(configPath, stringify(c.config));
      if (c.snapshot)
        await writeFile(deepPath, stringify({ worker_runtime: c.snapshot }));
      const executor = new CodexSdkWorkerExecutor({
        parentSandbox,
        parentTurn: c.parentTurn,
        serviceTier: c.parentServiceTier,
      });
      const request = workerRequest(prompt, root);
      if (c.snapshot) {
        await writeFile(path.join(root, "thread.read-fails-once"), "");
        launches.length = 0;
        await assert.rejects(
          executor.run(request),
          /synthetic parent read temporary failure/,
        );
        assert.equal(
          launches.some(({ args }) => args[0] === "exec"),
          false,
        );
      }

      async function check(resumeThreadId?: string) {
        launches.length = 0;
        await executor.run({ ...request, resumeThreadId });
        const records = await Promise.all(
          launches.map(async ({ markerPath }) =>
            launchSchema.parse(await readJson(markerPath)),
          ),
        );
        const requested = (
          record: z.infer<typeof launchSchema>,
          method: string,
        ) => record.requests?.some((req) => req.method === method);
        const preflight = records.find((r) => requested(r, "config/read"));
        const worker = records.find((r) => r.argv[0] === "exec");
        assert.ok(preflight, c.name);
        assert.ok(worker, c.name);
        assert.equal(
          records.some((r) => requested(r, "thread/read")),
          Boolean(c.parentTurn && !resumeThreadId),
          c.name,
        );
        for (const launch of [worker, preflight]) {
          assertConfigOverrides(launch.argv, {
            daybreak: c.daybreak,
            service_tier: c.tier,
            "features.cli_daybreak":
              c.serverDefault && launch === worker ? false : c.cli,
            "features.api_key_model_discovery": c.discovery,
            "features.api_key_cyber_access_programs": c.gate,
          });
        }
        if (c.program)
          assertFlagPair(worker.argv, "--cyber-access-program", c.program);
        else assert.ok(!worker.argv.includes("--cyber-access-program"));
        assert.equal(
          worker.openaiAuthentication?.CODEX_API_KEY,
          "synthetic-worker-api-key",
        );
      }

      await check();
      if (c.serverDefault || c.snapshot) {
        await saveProgram("standard");
        if (c.snapshot) {
          await writeFile(deepPath, "[worker_runtime]\ndaybreak=true");
          await writeFile(configPath, "");
        }
        await check("resumed");
      }
    }
  } finally {
    childProcess.spawn = original;
    syncBuiltinESMExports();
    restore();
  }
}
