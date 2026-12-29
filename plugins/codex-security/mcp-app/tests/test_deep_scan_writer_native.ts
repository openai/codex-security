import assert from "node:assert/strict";
import type { ChildProcess } from "node:child_process";
import { subscribe, unsubscribe } from "node:diagnostics_channel";
import { once } from "node:events";
import { globSync } from "node:fs";
import {
  mkdir,
  mkdtemp,
  realpath,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { json } from "node:stream/consumers";
import test, { type TestContext } from "node:test";
import { stringify } from "smol-toml";
import { assertConfigOverrides } from "./assertions.ts";
import {
  assertWorkerPermissionProfile,
  workerRequest,
} from "./deep_scan_executor_fixture.ts";
import {
  CodexSdkWorkerExecutor,
  coordinatorFixture,
  createCoordinator,
  temporaryDirectories,
} from "./deep_scan_coordinator_fixture.ts";
import { installedPlugin as pluginRoot } from "./support/commands.ts";
import { importSource } from "./import-module.ts";
import { scanId } from "./scan-draft-fixture.ts";
import { trustedParentSandbox } from "./support/fake-codex-fixture.ts";
import { replaceEnvironment } from "./support/environment.ts";

const { effectiveWriterSettings, writerSettings } = await importSource(
  "src/deep-scan/worker-writer.ts",
);

test("managed writer visibility wins over project and private profile settings", async () => {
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
  const noLookup = async () =>
    assert.fail("an explicit filter needs no catalog");
  assert.match(
    (await effectiveWriterSettings(response, profile, noLookup)).unavailable
      .detail,
    /omit_tools_from/,
  );
  // Codex can ignore omissions when a model uses strict third-party code mode.
  const strict = writerSettings({
    features: { code_mode_only_strict_3p_tools: true },
  });
  const codeOnly = async () => ({ tool_mode: "code_mode_only" });
  assert.deepEqual(await effectiveWriterSettings(response, strict, codeOnly), {
    filters: {},
  });
  // An empty tool allowlist is decisive even in strict code mode.
  assert.match(
    (
      await effectiveWriterSettings(
        response,
        { ...strict, enabled_tools: [] },
        noLookup,
      )
    ).unavailable.detail,
    /enabled_tools/,
  );
});

test("partial omissions respect model overrides and keep uncertain workers eligible", async () => {
  const check = (omitted: string[], model?: object) =>
    effectiveWriterSettings(
      {
        config: {
          features: { code_mode: false },
          mcp_servers: { cs_artifacts: { omit_tools_from: omitted } },
        },
      },
      undefined,
      async () => model,
    );
  const onlyCode = ["direct", "deferred"];
  assert.deepEqual(await check(onlyCode, { tool_mode: "code_mode_only" }), {
    filters: {},
  });
  assert.deepEqual(
    await check(["direct", "code_mode"], { supports_search_tool: true }),
    { filters: {} },
  );
  assert.deepEqual(await check(onlyCode), { filters: {} });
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
const missing = `cs_artifacts\\.${tool} is unavailable`;
const block = { disabled_tools: [tool] };
const allow = { disabled_tools: [] };
const omit = { omit_tools_from: ["code_mode", "direct", "deferred"] };
type Filter = Record<string, boolean | string[]>;
type Layers = {
  home?: Filter;
  profile?: Filter;
  project?: Filter;
  trusted?: boolean;
};

const disabled = "disabled_tools";
const off = { enabled: false };
// A missing reason means the draft must appear in the actual worker request.
const cases: [name: string, layers: Layers, reason?: string][] = [
  ["profile blocks", { profile: block }, disabled],
  ["profile disables server", { profile: off }, "is disabled"],
  ["profile unblocks", { home: block, profile: allow }],
  ["project enables server", { home: off, project: { enabled: true } }],
  ["empty allowlist", { project: { enabled_tools: [] } }, "enabled_tools"],
  ["project blocks", { project: block }, disabled],
  ["project unblocks", { home: block, project: allow }],
  ["profile overridden", { home: block, profile: block, project: allow }],
  ["profile vetoed", { profile: allow, project: block }, disabled],
  ["untrusted", { home: block, project: allow, trusted: false }, disabled],
  ["profile omits tool", { profile: omit }, "omit_tools_from"],
  ["project restores", { profile: omit, project: { omit_tools_from: [] } }],
  ["all surfaces omitted", { home: omit }, "omit_tools_from"],
  [
    "direct hidden without search or code mode",
    { home: { omit_tools_from: ["direct"] } },
    "omit_tools_from",
  ],
  [
    "direct and deferred hidden with code mode disabled",
    { home: { omit_tools_from: ["direct", "deferred"] } },
    "omit_tools_from",
  ],
  ["only code mode omitted", { home: { omit_tools_from: ["code_mode"] } }],
];

async function modelServer(t: TestContext) {
  const requestsWithDraft: boolean[] = [];
  const server = createServer(async (req, res) => {
    if (req.url !== "/v1/responses") return res.writeHead(404).end();
    const { tools } = (await json(req)) as {
      tools: { name?: string; tools?: { name: string }[] }[];
    };
    const writer = tools.find(({ name }) => name === "mcp__cs_artifacts");
    requestsWithDraft.push(
      writer?.tools?.some(({ name }) => name === tool) ?? false,
    );
    res.setHeader("content-type", "text/event-stream");
    res.end(
      'data: {"type":"response.completed","response":{"id":"synthetic","output":[]}}\n\n',
    );
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  return { address, requestsWithDraft };
}

test("shared login stays masked when discovery resumes", async (t) => {
  const { address, requestsWithDraft } = await modelServer(t);
  const { executor, request, linkedAuth, homePath } = await setupWorker(
    t,
    {},
    address.port,
    true,
  );
  const launches: string[][] = [];
  const onChild = (event: unknown) => {
    const child = (event as { process: ChildProcess }).process;
    child.once("spawn", () => {
      if (basename(child.spawnfile) === exe && child.spawnargs.includes("exec"))
        launches.push(child.spawnargs);
    });
  };
  subscribe("child_process", onChild);
  t.after(() => unsubscribe("child_process", onChild));
  const first = await executor.run(request).catch((error: unknown) => {
    if (process.platform !== "win32" || !(error instanceof Error)) throw error;
    // An unelevated Windows sandbox must refuse before making a model request.
    assert.equal(error.name, "DeepScanNonRetryableError");
    assert.match(
      error.message.trimEnd(),
      /failed to prepare Windows sandbox: windows unelevated restricted-token sandbox cannot enforce deny-read restrictions directly; refusing to run unsandboxed \(code -32603\)$/,
    );
    assert.equal(requestsWithDraft.length, 0);
    return null;
  });
  if (first !== null) {
    assert.ok(first.threadId);
    await executor.run({
      ...request,
      attemptId: "resume-shared-login",
      resumeThreadId: first.threadId,
      continuationPrompt: "Continue reviewing the synthetic repository.",
    });
    assert.ok(launches[1]?.includes("resume"));
  }
  assert.equal(launches.length, first === null ? 1 : 2);
  for (const args of launches) {
    assertConfigOverrides(args, { cli_auth_credentials_store: "file" });
    assertWorkerPermissionProfile(args, {
      extends: ":read-only",
      filesystem: { ":root": "read", [linkedAuth]: "deny", [homePath]: "deny" },
      network: { enabled: false },
    });
  }
});

test("native Deep Scan preflight and exec agree on the worker's draft tool", async (t) => {
  const { address, requestsWithDraft } = await modelServer(t);
  for (const [name, layers, reason] of cases) {
    await t.test(name, async (t) => {
      const { executor, request } = await setupWorker(t, layers, address.port);
      requestsWithDraft.length = 0;
      const turn = executor.run(request);
      if (reason) {
        await assert.rejects(turn, {
          name: "DeepScanNonRetryableError",
          message: new RegExp(`${missing}.*${reason}`),
        });
      } else await turn;
      assert.deepEqual(requestsWithDraft, reason ? [] : [true]);
    });
  }
});

for (const [stop, expected] of [
  ["early deadline", "succeeded"],
  ["deadline", "failed"],
  ["cancel", "canceled"],
  ["deadline then cancel", "canceled"],
]) {
  test(`native writer preflight handles ${stop}`, async (t) => {
    const { executor } = await setupWorker(t, {
      home: stop.includes("cancel") ? off : block,
    });
    const { fixture, store } = await coordinatorFixture();
    t.after(() => temporaryDirectories.cleanup());
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const coordinator = createCoordinator(fixture, store, executor, {
      discoveryTimeoutMs: 500,
    });

    // Interrupt before preflight replies, during cleanup after a confirmed
    // filter block, or while fetching the reason for a disabled server.
    const interrupt = t.mock.fn(() => {
      if (stop !== "cancel") t.mock.timers.tick(500);
      if (stop.includes("cancel")) coordinator.cancel("user canceled");
    });
    const onChild = (event: unknown) => {
      const child = (event as { process: ChildProcess }).process;
      child.once("spawn", () => {
        if (basename(child.spawnfile) !== exe) return;
        const args = child.spawnargs;
        if (args.includes("app-server")) {
          if (stop === "early deadline") interrupt();
          if (stop === "deadline") child.once("exit", interrupt);
        } else if (args.slice(-4).join(" ") === "mcp get cs_artifacts --json") {
          interrupt();
        }
      });
    };
    subscribe("child_process", onChild);
    t.after(() => unsubscribe("child_process", onChild));

    coordinator.start();
    const terminal = await coordinator.wait(undefined);
    assert.equal(interrupt.mock.callCount(), 1);
    assert.equal(terminal.status, expected);
    assert.equal(store.finishCalls.length, expected === "succeeded" ? 1 : 0);
    assert.equal(
      store.workerUpdates.some((u) => u.terminalFailure),
      expected === "failed",
    );
    if (expected === "failed")
      assert.match(terminal.error, new RegExp(`${missing}.*disabled_tools`));
    else assert.deepEqual(store.failureMessages, []);
    if (expected === "succeeded")
      assert.equal(terminal.terminalReason, "capped");
  });
}

async function setupWorker(
  t: TestContext,
  layers: Layers,
  port = 1,
  shared = false,
) {
  const { home = allow, profile, project, trusted = true } = layers;
  // Native Codex on Windows needs a home outside the system temp directory.
  const base = process.platform === "win32" ? process.cwd() : tmpdir();
  const root = await realpath(await mkdtemp(join(base, ".codex-writer-")));
  t.after(() => rm(root, { recursive: true, force: true, maxRetries: 10 }));
  const repoRoot = join(root, "project");
  const projectConfig = join(repoRoot, ".codex");
  const output = join(root, "output");
  const prompt = join(root, "prompt");
  const snapshot = join(root, "snapshot.toml");
  const homePath = shared ? join(root, "credentials") : root;
  const linkedAuth = join(root, "auth.json");
  if (shared) {
    await mkdir(homePath, { mode: 0o700 });
    await writeFile(
      linkedAuth,
      JSON.stringify({ OPENAI_API_KEY: "synthetic" }),
      { mode: 0o600 },
    );
    if (process.platform !== "win32")
      await symlink(linkedAuth, join(homePath, "auth.json"));
    await writeFile(
      snapshot,
      'worker_runtime.cli_auth_credentials_store="file"\n',
    );
  }
  const config = join(homePath, "config.toml");
  await mkdir(projectConfig, { recursive: true });
  await mkdir(join(repoRoot, ".git"));
  await mkdir(output);
  await writeFile(prompt, "Inspect the synthetic repository.");
  const url = `http://127.0.0.1:${port}/v1`;
  const trust_level = trusted ? "trusted" : "untrusted";
  const writerConfig = (cs_artifacts: Filter) =>
    stringify({ mcp_servers: { cs_artifacts } });
  const user = stringify({
    model_provider: "fixture",
    model_providers: {
      fixture: { name: "fixture", base_url: url, requires_openai_auth: false },
    },
    chatgpt_base_url: url,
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
  });
  await writeFile(config, user);
  if (profile) {
    await writeFile(snapshot, 'worker_runtime.native_profile="scan"\n');
    await writeFile(join(root, "scan.config.toml"), writerConfig(profile));
  }
  if (project)
    await writeFile(join(projectConfig, "config.toml"), writerConfig(project));
  t.after(
    replaceEnvironment({
      CODEX_CLI_PATH: cli,
      CODEX_HOME: homePath,
      CODEX_SECURITY_CONFIG_PATH: config,
      CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH:
        profile || shared ? snapshot : undefined,
      OPENAI_API_KEY: undefined,
      CODEX_API_KEY: undefined,
    }),
  );
  const executor = new CodexSdkWorkerExecutor({
    model: "gpt-5.4",
    parentSandbox: shared
      ? {
          ...trustedParentSandbox,
          literalFilesystemDenies: [homePath, linkedAuth],
        }
      : trustedParentSandbox,
    artifactContext: { pluginRoot, repoRoot, scanId },
  });
  const request = workerRequest(prompt, repoRoot, {
    artifactContext: { layout: "worker", root: output },
    signal: AbortSignal.timeout(shared ? 90_000 : 30_000),
  });
  return { executor, request, linkedAuth, homePath };
}
