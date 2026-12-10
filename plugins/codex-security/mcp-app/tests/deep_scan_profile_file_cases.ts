import assert from "node:assert/strict";
import childProcess from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import path from "node:path";
import { stringify } from "smol-toml";
import { readJson } from "./support/json.ts";
import { assertConfigOverrides, assertFlagPair } from "./assertions.ts";
import { trustedParentSandbox } from "./support/fake-codex-fixture.ts";
import { replaceEnvironment } from "./support/fake-codex-source.ts";
import {
  CodexSdkWorkerExecutor,
  assertWorkerSubagentPolicy,
  captureWorkerLaunches,
  fakeCodexFixture,
  workerRequest,
} from "./deep_scan_executor_fixture.ts";

export async function testWorkerSelectedProfileFiles() {
  const fixture = await fakeCodexFixture();
  const { root } = fixture;
  const scan = path.join(root, "parent scan");
  const worker = path.join(scan, "worker");
  await mkdir(worker, { recursive: true });
  const configPath = path.join(root, "selected.toml");
  const deepPath = path.join(root, "deep.toml");
  const prompt = path.join(root, "prompt.md");
  const codeMode = { enabled: true, excluded_tool_namespaces: ["private"] };
  const homeConfig = stringify({
    model_provider: "synthetic",
    model_providers: {
      synthetic: {
        name: "Synthetic gateway",
        wire_api: "responses",
        auth: { command: "./synthetic-auth", cwd: path.join(root, "helpers") },
      },
    },
    otel: {
      exporter: {
        "otlp-http": {
          tls: { "client-private-key": path.join(root, "client.key") },
        },
      },
    },
  });
  await writeFile(path.join(root, "config.toml"), homeConfig);
  await writeFile(prompt, "CAPTURE_SYNTHETIC_CODEX_CONFIG");
  await writeFile(deepPath, "[worker_runtime]\n");
  await writeFile(
    configPath,
    stringify({
      model_instructions_file: "../instructions.md",
      model_catalog_json: "model catalog.json",
      experimental_compact_prompt_file: "./compact.md",
      agents: { enabled: true, max_depth: 3 },
      features: {
        view_image: false,
        shell_tool: false,
        unified_exec: false,
        enable_fanout: true,
        code_mode: codeMode,
      },
    }),
  );
  const restore = replaceEnvironment({
    CODEX_CLI_PATH: process.execPath,
    CODEX_HOME: root,
    CODEX_SECURITY_SCAN_DIR: scan,
    CODEX_SECURITY_CONFIG_PATH: configPath,
    CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: deepPath,
  });
  const original = childProcess.spawn;
  const launches = captureWorkerLaunches(original, fixture);
  try {
    const executor = new CodexSdkWorkerExecutor({
      parentSandbox: trustedParentSandbox,
    });
    for (const resumeThreadId of [undefined, "running"]) {
      const start = launches.length;
      await executor.run(workerRequest(prompt, worker, { resumeThreadId }));
      const calls = launches.slice(start);
      const launch = calls.find(({ args }) => args[0] === "exec");
      const preflight = calls.find(({ args }) => args.includes("app-server"));
      assert.ok(launch && preflight);
      const child = await readJson(launch.markerPath);
      assert.equal(child.argv.includes("resume"), Boolean(resumeThreadId));
      assertFlagPair(child.argv, "--cd", worker);
      assertConfigOverrides(child.argv, {
        model_instructions_file: path.join(root, "instructions.md"),
        model_catalog_json: path.join(scan, "model catalog.json"),
        experimental_compact_prompt_file: path.join(scan, "compact.md"),
        "agents.max_depth": 3,
        "features.view_image": false,
        "features.shell_tool": false,
        "features.unified_exec": false,
      });
      assertWorkerSubagentPolicy(child.argv, 0, codeMode);
      assertWorkerSubagentPolicy(preflight.args, 0, codeMode);
      assert.equal(child.codexConfig, homeConfig);
      assert.equal(child.deepConfigPath, deepPath);
    }
  } finally {
    childProcess.spawn = original;
    syncBuiltinESMExports();
    restore();
  }
}
