import assert from "node:assert/strict";
import type { ChildProcess } from "node:child_process";
import { subscribe, unsubscribe } from "node:diagnostics_channel";
import { once } from "node:events";
import { globSync } from "node:fs";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import test, { type TestContext } from "node:test";
import { stringify } from "smol-toml";
import { workerRequest } from "./deep_scan_executor_fixture.ts";
import {
  CodexSdkWorkerExecutor,
  coordinatorFixture,
  createCoordinator,
  temporaryDirectories,
} from "./deep_scan_coordinator_fixture.ts";
import { pluginRoot } from "./artifact-server-fixture.ts";
import { importSource } from "./import-module.ts";
import { scanId } from "./scan-draft-fixture.ts";
import { trustedParentSandbox } from "./support/fake-codex-fixture.ts";
import { replaceEnvironment } from "./support/fake-codex-source.ts";

const { effectiveWriterSettings, writerSettings } = await importSource(
  "src/deep-scan/worker-writer.ts",
);

test("managed writer visibility wins over project and private profile settings", () => {
  const hidden = ["direct", "deferred", "code_mode"];
  const config = (omit_tools_from: string[]) => ({
    mcp_servers: {
      cs_artifacts: { omit_tools_from, env: { PRIVATE: "fixture" } },
    },
  });
  const profile = writerSettings(config([]));
  assert.deepEqual(profile, { omit_tools_from: [] });
  const response = {
    config: config(hidden),
    layers: [
      {
        name: { type: "legacyManagedConfigTomlFromFile" },
        config: config(hidden),
      },
      { name: { type: "project" }, config: config([]) },
      { name: { type: "user" }, config: config([]) },
    ],
  };
  assert.deepEqual(effectiveWriterSettings(response, profile), {
    filters: {},
    unavailable: "omitted",
  });
  // Codex can ignore omissions when a model uses strict third-party code mode.
  const strict = writerSettings({
    features: { code_mode_only_strict_3p_tools: true },
  });
  assert.deepEqual(effectiveWriterSettings(response, strict), { filters: {} });
});

const sdkRequire = createRequire(import.meta.resolve("@openai/codex-sdk"));
const cliRequire = createRequire(
  sdkRequire.resolve("@openai/codex/package.json"),
);
const platformRoot = dirname(
  cliRequire.resolve(
    `@openai/codex-${process.platform}-${process.arch}/package.json`,
  ),
);
const exe = process.platform === "win32" ? "codex.exe" : "codex";
const [binary] = globSync(`vendor/*/{bin,codex}/${exe}`, { cwd: platformRoot });
assert.ok(binary);
const cli = join(platformRoot, binary);
const tool = "record_codex_security_scan_draft";
const blocked = { disabled_tools: [tool] };
const allowed = { disabled_tools: [] };
const hidden = { omit_tools_from: ["code_mode", "direct", "deferred"] };
const restored = { omit_tools_from: [] };
const direct = { omit_tools_from: ["code_mode"] };
type Filter =
  | typeof blocked
  | typeof hidden
  | { enabled: boolean }
  | { enabled_tools: string[] };
type Scenario = [
  home: Filter,
  profile: Filter | null,
  project: Filter | null,
  visible: boolean,
  trust?: "trusted" | "untrusted",
];
const cases: Record<string, Scenario> = {
  "profile blocks": [allowed, blocked, null, false],
  "profile disables server": [allowed, { enabled: false }, null, false],
  "project enables disabled server": [
    { enabled: false },
    null,
    { enabled: true },
    true,
  ],
  "project allowlist excludes writer": [
    allowed,
    null,
    { enabled_tools: [] },
    false,
  ],
  "profile permits": [blocked, allowed, null, true],
  "trusted project blocks": [allowed, null, blocked, false],
  "trusted project permits": [blocked, null, allowed, true],
  "project overrides profile": [blocked, blocked, allowed, true],
  "project vetoes profile": [allowed, allowed, blocked, false],
  "untrusted project cannot unblock": [
    blocked,
    null,
    allowed,
    false,
    "untrusted",
  ],
  "profile omits all tools": [allowed, hidden, null, false],
  "project restores omitted tools": [allowed, hidden, restored, true],
  "all tool surfaces omitted": [hidden, null, null, false],
  "only code mode omitted": [direct, null, null, true],
};

test("native Deep Scan preflight and exec agree on the worker's draft tool", async (t) => {
  const requestsWithDraft: boolean[] = [];
  const server = createServer(async (req, res) => {
    if (req.url !== "/v1/responses") return res.writeHead(404).end();
    let body = "";
    for await (const chunk of req) body += chunk;
    const catalog = JSON.stringify(JSON.parse(body).tools);
    requestsWithDraft.push(catalog.includes(`"name":"${tool}"`));
    res
      .writeHead(200, { "content-type": "text/event-stream" })
      .end(
        'data: {"type":"response.completed","response":{"id":"synthetic","output":[]}}\n\n',
      );
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.close();
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const base_url = `http://127.0.0.1:${address.port}/v1`;
  for (const [name, scenario] of Object.entries(cases)) {
    await t.test(name, async (t) => {
      const { executor, request, visible } = await configureWorker(
        t,
        base_url,
        scenario,
      );
      requestsWithDraft.length = 0;
      const worker = executor.run(request);
      if (visible) {
        await worker;
        assert.deepEqual(requestsWithDraft, [true]);
      } else {
        await assert.rejects(worker, (error: Error) => {
          assert.equal(error.name, "DeepScanNonRetryableError");
          assert.match(
            error.message,
            /cs_artifacts\.record_codex_security_scan_draft is unavailable/,
          );
          assert.match(
            error.message,
            /cs_artifacts(?: is disabled|\.(?:omit_tools_from|enabled_tools|disabled_tools))/,
          );
          return true;
        });
        assert.deepEqual(requestsWithDraft, []);
      }
    });
  }
});

for (const [stop, expected] of [
  ["early deadline", "succeeded"],
  ["deadline", "failed"],
  ["cancel", "canceled"],
  ["deadline then cancel", "canceled"],
] as const) {
  test(`native writer preflight handles ${stop}`, async (t) => {
    const { executor } = await configureWorker(t, "http://127.0.0.1:1/v1", [
      blocked,
      null,
      null,
      false,
    ]);
    const { fixture, store } = await coordinatorFixture();
    t.after(() => temporaryDirectories.cleanup());
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const coordinator = createCoordinator(fixture, store, executor, {
      discoveryTimeoutMs: 500,
    });

    // Interrupt the real CLI before it replies. An early deadline precedes
    // discovery of the missing tool. All other stops arrive during mcp get.
    let interrupted = false;
    const observe = (event: unknown) => {
      const child = (event as { process: ChildProcess }).process;
      child.once("spawn", () => {
        if (basename(child.spawnfile) !== exe) return;
        const target =
          stop === "early deadline"
            ? child.spawnargs.includes("app-server")
            : child.spawnargs.slice(-4).join(" ") ===
              "mcp get cs_artifacts --json";
        if (!target || interrupted) return;
        interrupted = true;
        if (stop !== "cancel") t.mock.timers.tick(500);
        if (expected === "canceled") coordinator.cancel("user canceled");
      });
    };
    subscribe("child_process", observe);
    t.after(() => {
      unsubscribe("child_process", observe);
    });
    coordinator.start();
    const terminal = await coordinator.wait(undefined);
    assert.ok(interrupted);
    assert.equal(terminal.status, expected);
    assert.equal(
      store.workerUpdates.some((update) => update.terminalFailure),
      expected === "failed",
    );
    if (expected === "succeeded")
      assert.equal(terminal.terminalReason, "capped");
    else assert.deepEqual(store.finishCalls, []);
    if (expected === "failed")
      assert.match(
        terminal.error,
        /cs_artifacts\.record_codex_security_scan_draft/,
      );
    else assert.deepEqual(store.failureMessages, []);
  });
}

async function configureWorker(
  t: TestContext,
  base_url: string,
  [home, profile, project, visible, trust_level = "trusted"]: Scenario,
) {
  // Native Codex on Windows needs a home outside the system temp directory.
  const base = process.platform === "win32" ? process.cwd() : tmpdir();
  const root = await realpath(await mkdtemp(join(base, ".codex-writer-")));
  t.after(() => rm(root, { recursive: true, force: true, maxRetries: 10 }));
  const repoRoot = join(root, "project");
  const output = join(root, "output");
  const prompt = join(root, "prompt");
  const snapshot = join(root, "snapshot.toml");
  const config = join(root, "config.toml");
  await mkdir(join(repoRoot, ".codex"), { recursive: true });
  await mkdir(join(repoRoot, ".git"));
  await mkdir(output);
  await writeFile(prompt, "Inspect the synthetic repository.");
  await writeFile(
    config,
    stringify({
      model_provider: "fixture",
      model_providers: {
        fixture: {
          name: "fixture",
          base_url,
          wire_api: "responses",
          requires_openai_auth: false,
        },
      },
      chatgpt_base_url: base_url,
      cli_auth_credentials_store: "file",
      features: {
        plugins: false,
        incremental_tools: false,
        api_key_model_discovery: false,
        code_mode: false,
        code_mode_only: false,
      },
      projects: { [repoRoot]: { trust_level } },
      mcp_servers: { cs_artifacts: { command: process.execPath, ...home } },
    }),
  );
  if (profile) {
    await writeFile(snapshot, '[worker_runtime]\nnative_profile="scan"\n');
    await writeFile(
      join(root, "scan.config.toml"),
      stringify({ mcp_servers: { cs_artifacts: profile } }),
    );
  }
  if (project)
    await writeFile(
      join(repoRoot, ".codex", "config.toml"),
      stringify({ mcp_servers: { cs_artifacts: project } }),
    );
  t.after(
    replaceEnvironment({
      CODEX_CLI_PATH: cli,
      CODEX_HOME: root,
      CODEX_SECURITY_CONFIG_PATH: config,
      CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: profile ? snapshot : undefined,
      OPENAI_API_KEY: undefined,
      CODEX_API_KEY: undefined,
    }),
  );
  const executor = new CodexSdkWorkerExecutor({
    model: "gpt-5.4",
    parentSandbox: trustedParentSandbox,
    artifactContext: { pluginRoot, repoRoot, scanId },
  });
  const request = workerRequest(prompt, repoRoot, {
    artifactContext: { layout: "worker", root: output },
    signal: AbortSignal.timeout(30_000),
  });
  return { executor, request, visible };
}
