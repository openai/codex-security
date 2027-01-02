import { git } from "./git-fixture.js";
import { readJsonLines } from "./support/json.js";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { watch } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";
import { expect, test } from "bun:test";
import { parse as parseToml } from "smol-toml";
import { runCodexSkillCommand } from "../src/cli.js";
import { writeCodexConfig, type JsonObject } from "../src/config.js";
import { prepareCodexSecurityCredentialHome } from "../src/runtime.js";
import { capture } from "./cli-fixtures.js";
import { readOperationTelemetry } from "../src/operation-telemetry.js";
import {
  modelCatalog,
  nativeSkillEnvironment,
  runNativeSkill,
  skillProxy,
} from "./support/native-skill.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

function proxyProcess(source: string) {
  return spawn(process.execPath, [skillProxy, "-e", source], {
    env: { ...process.env, SYNTHETIC_NATIVE_CODEX: process.execPath },
    timeout: 10_000,
    windowsHide: true,
  });
}

// The origins reader kills the proxy after a single config response. On Windows
// it must finish reaping the native child before sending that response.
test("proxy closes its native child before replying to the origins reader", async () => {
  await using temp = await scopedTemporaryDirectory("native-origins-");
  const exited = join(temp.path, "exited");
  const child = proxyProcess(`
    require("node:readline").createInterface({input:process.stdin}).on("line", line=>{
      const {id,method}=JSON.parse(line);
      if(method==="config/read") console.log(JSON.stringify({id,result:{}}));
    });
    process.on("exit",()=>require("node:fs").writeFileSync(${JSON.stringify(exited)},"done"));
  `);
  const closed = once(child, "close");
  const output = createInterface({ input: child.stdout });
  try {
    child.stdin.write(
      JSON.stringify({
        method: "initialize",
        params: { clientInfo: { name: "codex_security_deep_scan" } },
      }) + "\n",
    );
    child.stdin.write(
      JSON.stringify({
        id: 2,
        method: "config/read",
        params: { includeLayers: true },
      }) + "\n",
    );
    expect((await output[Symbol.asyncIterator]().next()).value).toBe(
      '{"id":2,"result":{}}',
    );
    expect(await readFile(exited, "utf8")).toBe("done");
  } finally {
    child.stdin.end();
    await closed;
  }
});

test("proxy propagates early native failure while its input is still open", async () => {
  const child = proxyProcess(
    'console.error("synthetic failure"); process.exitCode=23',
  );
  let diagnostic = "";
  child.stderr.setEncoding("utf8").on("data", (chunk) => {
    diagnostic += chunk;
  });
  expect(await once(child, "close")).toEqual([23, null]);
  expect(diagnostic).toBe("synthetic failure\n");
});

const disabledDaybreakFeatures = {
  cli_daybreak: false,
  api_key_cyber_access_programs: false,
  api_key_model_discovery: false,
};

async function storedApiKey(root: string) {
  const repository = join(root, "repository");
  await mkdir(repository);
  git(repository, "init", "--quiet");
  const environment: Record<string, string> = nativeSkillEnvironment(root);
  const ambientHome = environment["CODEX_HOME"]!;
  const sharedHome = await prepareCodexSecurityCredentialHome(environment);
  await writeFile(
    join(sharedHome, "auth.json"),
    JSON.stringify({ auth_mode: "apikey", OPENAI_API_KEY: "SYNTHETIC_KEY" }),
    { mode: 0o600 },
  );
  async function run(
    overrides: JsonObject = {},
    auth: "auto" | "api-key" = "auto",
    command: "patch" | "verify-fix" = "patch",
  ) {
    const env =
      auth === "api-key"
        ? { ...environment, OPENAI_API_KEY: "SYNTHETIC_KEY" }
        : environment;
    const { config, thread } = await runNativeSkill(
      command,
      repository,
      env,
      overrides,
      { auth },
    );
    return { ...config, daybreakEnabled: thread.daybreakEnabled ?? null };
  }
  return { root, repository, environment, ambientHome, sharedHome, run };
}

test.each([
  ["trusted", "patch", "component"],
  ["trusted", "verify-fix", ""],
  ["untrusted", "patch", ""],
  [undefined, "patch", ""],
] as const)(
  "stored %p trust for %s takes precedence over the credential home",
  async (trust, command, subdirectory) => {
    await using temp = await scopedTemporaryDirectory("stored-trust-");
    const { repository, environment, ambientHome, sharedHome } =
      await storedApiKey(temp.path);
    const directory = join(repository, subdirectory);
    await mkdir(directory, { recursive: true });
    await writeCodexConfig(join(repository, ".codex", "config.toml"), {
      mcp_servers: { synthetic: { command: "unused", enabled: false } },
    });
    await writeCodexConfig(join(ambientHome, "config.toml"), {
      ...(command === "verify-fix" && { daybreak: true }),
      cli_auth_credentials_store: "file",
      ...(trust && { projects: { [repository]: { trust_level: trust } } }),
    });
    await writeCodexConfig(join(sharedHome, "config.toml"), {
      ...(command === "verify-fix" && { daybreak: false }),
      projects: {
        [repository]: {
          trust_level: trust === "trusted" ? "untrusted" : "trusted",
        },
      },
    });
    const { inspection, modelProvider, thread } = await runNativeSkill(
      command,
      directory,
      environment,
      {},
      {
        auth: "chatgpt",
        ...(subdirectory && { modelProvider: "openai" }),
      },
    );
    expect(modelProvider).toBe("openai");
    if (command === "verify-fix") {
      expect(thread).toMatchObject({
        threadSource: "security_validation",
        sandbox: "read-only",
        approvalPolicy: "on-request",
        daybreakEnabled: true,
      });
    }
    expect(inspection.config.mcp_servers?.synthetic !== undefined).toBe(
      trust === "trusted",
    );
  },
);

const privateOtel = {
  environment: "synthetic-shared",
  exporter: "none",
  log_user_prompt: false,
};

async function storedProfile(root: string) {
  const { environment, ambientHome, sharedHome, repository, run } =
    await storedApiKey(root);
  const configPath = join(ambientHome, "config.toml");
  const sharedPath = join(sharedHome, "config.toml");
  await writeCodexConfig(sharedPath, { daybreak: false, otel: privateOtel });
  const otel = (environment: string) => ({
    environment,
    exporter: {
      "otlp-http": {
        endpoint: "https://telemetry.example.test/v1/logs",
        protocol: "json",
        headers: {
          Authorization: `Bearer synthetic-secret-${environment}`,
        },
      },
    },
    log_user_prompt: false,
  });
  const selected = {
    daybreak: true,
    features: disabledDaybreakFeatures,
    analytics: { enabled: false },
    otel: otel("selected"),
    responses_api_metadata: {
      "team.tag": "selected",
      root_only: "root",
      selected_only: "selected",
    },
  };
  await writeCodexConfig(configPath, {
    daybreak: false,
    features: { cli_daybreak: true },
    analytics: { enabled: true },
    otel: otel("root"),
    responses_api_metadata: { "team.tag": "root", root_only: "root" },
    projects: { [repository]: { trust_level: "trusted" } },
    profile: "selected",
    profiles: { selected },
  });
  await writeCodexConfig(join(repository, ".codex", "config.toml"), {
    analytics: { enabled: false },
    otel: { environment: "synthetic-project", exporter: "none" },
    responses_api_metadata: { "project.tag": "project" },
  });
  return { configPath, sharedPath, environment, selected, run };
}

async function expectPrivateSettings(sharedPath: string) {
  const shared = parseToml(await readFile(sharedPath, "utf8"));
  expect(shared["otel"]).toEqual(privateOtel);
  expect(shared["daybreak"]).toBe(false);
  for (const key of ["analytics", "responses_api_metadata"])
    expect(shared).not.toHaveProperty(key);
}

test.each(["patch", "verify-fix"] as const)(
  "stored %s inherits the selected profile without moving exporter credentials",
  async (command) => {
    await using temp = await scopedTemporaryDirectory("stored-config-");
    const { environment, selected, sharedPath, run } = await storedProfile(
      temp.path,
    );
    const observations = join(temp.path, "native-config.jsonl");
    environment["SYNTHETIC_CONFIG_OBSERVATIONS"] = observations;
    const inherited = await run({}, "auto", command);
    const { events } = await readOperationTelemetry(
      environment["CODEX_SECURITY_STATE_DIR"]!,
    );
    expect(events).toMatchObject([
      { command, type: "attempt_started" },
      { command, type: "attempt_finished", outcome: "completed" },
    ]);
    expect(inherited.responses_api_metadata).toMatchObject({
      codex_security_operation_id: events[0]!.operationId,
      codex_security_attempt_id: events[0]!.attemptId,
    });
    expect(inherited).toMatchObject({
      ...selected,
      daybreakEnabled: true,
      otel: privateOtel,
    });
    const launches = await readJsonLines(observations);
    expect(launches.length).toBeGreaterThanOrEqual(2);
    for (const launch of launches) {
      expect(launch.analytics).toEqual(selected.analytics);
      expect(launch.otel).toMatchObject(privateOtel);
      expect(JSON.stringify(launch.args)).not.toContain("synthetic-secret-");
      expect(launch.metadata).toMatchObject(selected.responses_api_metadata);
    }
    await expectPrivateSettings(sharedPath);
  },
);

test("patch overrides and profile settings do not persist into later stored or API-key runs", async () => {
  await using temp = await scopedTemporaryDirectory("stored-config-");
  const { configPath, sharedPath, selected, run } = await storedProfile(
    temp.path,
  );
  const configured = await run({
    analytics: { enabled: true },
    otel: { environment: "synthetic-explicit", exporter: "none" },
    responses_api_metadata: {
      "team.tag": "explicit",
      explicit_only: "caller",
    },
  });
  expect(configured).toMatchObject({
    analytics: { enabled: true },
    otel: { ...privateOtel, environment: "synthetic-explicit" },
    responses_api_metadata: {
      ...selected.responses_api_metadata,
      "team.tag": "explicit",
      explicit_only: "caller",
    },
  });
  await expectPrivateSettings(sharedPath);
  await writeCodexConfig(sharedPath, { otel: privateOtel });
  await writeCodexConfig(configPath, {
    analytics: { enabled: false },
    otel: { environment: "synthetic-next", exporter: "none" },
    responses_api_metadata: { "team.tag": "next" },
  });
  const next = await run();
  expect(next.otel).toMatchObject(privateOtel);
  expect(next.daybreakEnabled).toBeNull();
  expect(next.daybreak ?? null).toBeNull();
  for (const key of Object.keys(disabledDaybreakFeatures))
    expect(next.features?.[key]).not.toBe(false);

  const apiKey = await run({}, "api-key");
  expect(apiKey.otel?.["environment"]).toBe("synthetic-next");
  for (const config of [next, apiKey]) {
    expect(config.analytics?.["enabled"]).toBe(false);
    expect(config.responses_api_metadata).not.toHaveProperty("selected_only");
    expect(config.responses_api_metadata).not.toHaveProperty("explicit_only");
    expect(config.responses_api_metadata["team.tag"]).toBe("next");
    expect(
      config.responses_api_metadata["codex_security_attempt_id"],
    ).toBeString();
  }
  expect(next.responses_api_metadata?.["codex_security_attempt_id"]).not.toBe(
    apiKey.responses_api_metadata?.["codex_security_attempt_id"],
  );
});

test("stored patches keep the user’s /tmp restriction without copying write grants", async () => {
  await using temp = await scopedTemporaryDirectory("stored-sandbox-");
  const { repository, environment, ambientHome } = await storedApiKey(
    temp.path,
  );
  const scratch = join(repository, "scratch");
  const extra = join(temp.path, "extra");
  await mkdir(scratch);
  await mkdir(extra);
  await writeCodexConfig(join(ambientHome, "config.toml"), {
    sandbox_workspace_write: {
      exclude_slash_tmp: true,
      writable_roots: [extra],
    },
  });
  const { inspection } = await runNativeSkill(
    "patch",
    repository,
    { ...environment, TMPDIR: scratch, TEMP: scratch, TMP: scratch },
    {},
    { useConfiguredSandbox: true },
  );
  expect(inspection.config.sandbox_workspace_write.exclude_slash_tmp).toBe(
    true,
  );
  expect(
    inspection.config.sandbox_workspace_write.writable_roots ?? [],
  ).not.toContain(extra);
});

test("patch preserves native project and explicit Daybreak precedence with a stored API key", async () => {
  await using temp = await scopedTemporaryDirectory("stored-config-");
  const { ambientHome, repository, run } = await storedApiKey(temp.path);
  await writeCodexConfig(join(ambientHome, "config.toml"), {
    daybreak: true,
    features: { cli_daybreak: true },
    projects: { [repository]: { trust_level: "trusted" } },
  });
  await writeCodexConfig(join(repository, ".codex", "config.toml"), {
    daybreak: false,
    features: { cli_daybreak: false },
  });
  expect(await run()).toMatchObject({
    daybreak: false,
    daybreakEnabled: null,
    features: { cli_daybreak: false },
  });
  expect(await run({ daybreak: true })).toMatchObject({
    daybreak: true,
    daybreakEnabled: true,
    features: { cli_daybreak: false },
  });
});

test.each(["omitted", "explicit"] as const)(
  "stored API-key patches preserve %s settings for an active scan's later workers",
  async (settings) => {
    await using temp = await scopedTemporaryDirectory("stored-config-");
    const { root, environment, ambientHome, sharedHome, repository, run } =
      await storedApiKey(temp.path);
    await writeCodexConfig(join(ambientHome, "config.toml"), {});
    const patchOnly = join(root, "patch-only");
    const sharedRoot = join(root, "shared-root");
    await mkdir(patchOnly);
    await mkdir(sharedRoot);
    const scanConfig = join(root, "scan.toml");
    const workerConfigPath = join(root, "workers.toml");
    const workerRuntime: JsonObject =
      settings !== "explicit"
        ? {}
        : {
            daybreak: false,
            features: {
              cli_daybreak: true,
              api_key_cyber_access_programs: true,
              api_key_model_discovery: true,
              respect_system_proxy: false,
            },
            analytics: { enabled: false },
            otel: {
              environment: "synthetic-worker",
              exporter: "none",
              log_user_prompt: false,
            },
            responses_api_metadata: { "synthetic.tag": "worker" },
          };
    const inheritImageTool = settings === "omitted";
    await writeCodexConfig(
      scanConfig,
      inheritImageTool ? {} : { features: { view_image: false } },
    );
    const prompt = join(root, "prompt.md");
    await writeFile(prompt, "Synthetic worker request.");
    const executor = new URL(
      "../../../plugins/codex-security/mcp-app/src/deep-scan/executor.ts",
      import.meta.url,
    );
    const child = spawn(
      process.execPath,
      [
        fileURLToPath(
          new URL("./fixtures/stored-daybreak-workers.mjs", import.meta.url),
        ),
        fileURLToPath(executor),
        prompt,
      ],
      {
        cwd: repository,
        env: {
          ...environment,
          CODEX_HOME: sharedHome,
          CODEX_CLI_PATH: environment["SYNTHETIC_NATIVE_CODEX"],
          CODEX_API_KEY: "SYNTHETIC_KEY",
          CODEX_SECURITY_CONFIG_PATH: scanConfig,
          CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: workerConfigPath,
        },
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      },
    );
    const closed = once(child, "close");
    let stderr = "";
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    const lines = createInterface({ input: child.stdout });
    const responses = lines[Symbol.asyncIterator]();
    const response = async () => {
      const next = await responses.next();
      expect(next.done, stderr).toBe(false);
      return JSON.parse(next.value!);
    };
    const worker = async (
      kind: "discovery" | "compare",
      resumeThreadId?: string,
    ) => {
      child.stdin.write(JSON.stringify({ kind, resumeThreadId }) + "\n");
      const result = await response();
      expect(result.permissions).toMatchObject({
        extends: ":read-only",
        filesystem: { ":root": "read" },
      });
      expect(Object.keys(result.permissions.filesystem)).not.toContain(
        patchOnly,
      );
      expect(result.writableRoots).not.toContain(patchOnly);
      return result;
    };
    try {
      const { baseUrl } = await response();
      if (settings === "explicit")
        workerRuntime["openai_base_url"] = new URL("/worker/v1", baseUrl).href;
      await writeCodexConfig(workerConfigPath, {
        worker_runtime: workerRuntime,
      });
      const workerConfig = {
        // A legacy grant may coexist with the selected read-only profile.
        sandbox_workspace_write: { writable_roots: [sharedRoot] },
        model_catalog_json: modelCatalog,
        openai_base_url: baseUrl,
        mcp_servers: {
          "codex-security": { url: `${baseUrl}/mcp`, enabled: false },
        },
        cli_auth_credentials_store: "file",
        features: {
          plugins: false,
          respect_system_proxy: true,
          view_image: true,
        },
        analytics: { enabled: false },
        otel: { environment: "synthetic-shared", exporter: "none" },
      };
      await writeCodexConfig(join(sharedHome, "config.toml"), workerConfig);
      // The first worker initializes the executor's per-scan snapshot.
      const { threadId, resumed, ...baseline } = await worker("discovery");
      expect(threadId).toBeString();
      expect(resumed).toBe(false);
      expect(baseline.requestPath).toBe(
        settings === "explicit" ? "/worker/v1/responses" : "/v1/responses",
      );
      expect(baseline.program).toBe("standard");
      expect(baseline.tools.includes("view_image")).toBe(inheritImageTool);
      expect(baseline.daybreak).toBe(settings === "explicit" ? false : null);
      expect(baseline.telemetry).toEqual({
        analyticsEnabled: false,
        environment:
          settings === "explicit" ? "synthetic-worker" : "synthetic-shared",
        metadataTag: settings === "explicit" ? "worker" : null,
      });
      if (settings === "explicit")
        expect(baseline.daybreakFeatures).toEqual(workerRuntime["features"]);
      else expect(baseline.daybreakFeatures.respect_system_proxy).toBe(true);
      expect(await worker("compare")).toMatchObject({
        ...baseline,
        tools: [],
        resumed: false,
      });
      const features = disabledDaybreakFeatures;
      await writeCodexConfig(join(ambientHome, "config.toml"), {
        daybreak: true,
        features,
        analytics: { enabled: false },
        otel: { environment: "synthetic-patch", exporter: "none" },
        responses_api_metadata: { "synthetic.tag": "patch" },
      });
      const patch = await run({
        "sandbox_workspace_write.writable_roots": [patchOnly],
      });
      expect(patch.sandbox_workspace_write.writable_roots).toContain(patchOnly);
      expect(patch).toMatchObject({
        daybreak: true,
        features,
      });
      expect(await worker("discovery")).toMatchObject({
        ...baseline,
        resumed: false,
      });
      expect(await worker("discovery", threadId)).toMatchObject({
        ...baseline,
        resumed: true,
        threadId,
      });
      await writeCodexConfig(join(sharedHome, "config.toml"), {
        ...workerConfig,
        mcp_servers: {
          "codex-security": { url: `${baseUrl}/mcp`, enabled: false },
          "fixture.catalog": { command: process.execPath, enabled: false },
        },
      });
      expect(await worker("compare")).toMatchObject({
        ...baseline,
        tools: [],
        resumed: false,
      });
    } finally {
      lines.close();
      child.stdin.end();
      child.kill();
      await closed;
    }
  },
);

test.each([
  ["AbortError", "canceled", "canceled", false],
  ["TimeoutError", "failed", "execution", false],
  ["AbortError", "canceled", "canceled", true],
  ["TimeoutError", "failed", "execution", true],
] as const)(
  "records %s as %s/%s in the skill receipt (after launch: %p)",
  async (name, outcome, failureCategory, afterLaunch) => {
    await using temp = await scopedTemporaryDirectory("skill-startup-journal-");
    const state = temp.path;
    const reason = new DOMException("fixture stop", name);
    const controller = new AbortController();
    const readyDir = join(state, "child");
    await mkdir(readyDir);
    const script = join(state, "child.mjs");
    await writeFile(
      script,
      `import { writeFileSync } from "node:fs"; writeFileSync(${JSON.stringify(join(readyDir, "ready"))}, ""); setTimeout(() => {}, 10000);`,
    );
    const watcher = watch(readyDir, () => controller.abort(reason));
    try {
      if (!afterLaunch) controller.abort(reason);
      const result = runCodexSkillCommand(
        [script],
        {
          command: "patch",
          stdout: capture().stream,
          stderr: capture().stream,
          signal: controller.signal,
        },
        { command: process.execPath },
        { ...process.env, CODEX_SECURITY_STATE_DIR: state },
      );
      if (afterLaunch) expect(await result).toBe(143);
      else await expect(result).rejects.toBe(reason);
    } finally {
      watcher.close();
    }
    const record = await readOperationTelemetry(state);
    expect(record.events.map((event) => event.type)).toEqual([
      "attempt_started",
      "attempt_finished",
    ]);
    expect(record.events[1]).toMatchObject({ outcome, failureCategory });
  },
);
