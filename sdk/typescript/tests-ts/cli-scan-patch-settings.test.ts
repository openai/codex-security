import { runGitRepositoryCommand } from "./cli-patch-fixtures.js";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { main, runCodexSkillCommand } from "../src/cli.js";
import {
  inlineToml,
  type JsonObject,
  writeCodexConfig,
} from "../src/config.js";
import {
  capture,
  dependencies,
  fakePreflight,
  resultWithFindings,
  completePatch,
} from "./cli-fixtures.js";
import { prepareCodexSecurityCredentialHome } from "../src/runtime.js";
import { chatGptTokens } from "./support/chatgpt-credentials.js";
import { createCliTest } from "./support/cli-run.js";
import {
  nativeSkillArgs,
  nativeSkillEnvironment,
} from "./support/native-skill.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

async function patchSettings(
  overrides: JsonObject,
  options: {
    home?: JsonObject;
    standalone?: boolean;
    auth?: "api-key" | "chatgpt";
    flags?: string[];
    scanProgram?: ReturnType<
      typeof resultWithFindings
    >["requestedCyberAccessProgram"];
    onValidate?: NonNullable<Parameters<typeof dependencies>[0]>["onValidate"];
    beforeChild?: () => Promise<void>;
  } = {},
) {
  await using temp = await scopedTemporaryDirectory("patch-settings-");
  const repository = join(temp.path, "repository");
  await mkdir(repository);
  const environment = {
    ...nativeSkillEnvironment(temp.path),
    OPENAI_API_KEY: "SYNTHETIC_LOCAL_KEY",
    FIREWORKS_API_KEY: "SYNTHETIC_FIREWORKS_KEY",
    SYNTHETIC_ROOT_KEY: "SYNTHETIC_ROOT_VALUE",
    SYNTHETIC_PROVIDER_KEY: "SYNTHETIC_PROVIDER_VALUE",
    SYNTHETIC_PROVIDER_HEADER: "SYNTHETIC_HEADER_VALUE",
  };
  if (options.auth === "chatgpt") {
    const home = await prepareCodexSecurityCredentialHome(environment);
    await writeFile(
      join(home, "auth.json"),
      JSON.stringify({ auth_mode: "chatgpt", tokens: chatGptTokens }),
      { mode: 0o600 },
    );
  }
  const configPath = join(environment.CODEX_HOME, "config.toml");
  await writeCodexConfig(configPath, options.home ?? {});
  const homeBefore = await readFile(configPath, "utf8");
  await writeFile(join(repository, "app.ts"), "const value = 1;\n");
  const result = Object.assign(resultWithFindings(["high"]), {
    scanDir: temp.path,
    requestedCyberAccessProgram: options.scanProgram,
  });
  result.findings.findings[0]!.locations[0]!.path = "app.ts";
  const { stderr, stdout, runCli } = createCliTest(main);
  const receipt = capture();
  const status = await runCli(
    [
      ...(options.standalone
        ? ["patch", "Synthetic finding"]
        : ["scan", repository, "--patch"]),
      "--auth",
      options.auth ?? "api-key",
      "--model",
      "gpt-test",
      "--effort",
      "low",
      "--json",
      ...Object.entries(overrides).flatMap(([key, value]) => [
        "--codex",
        `${key}=${inlineToml(value)}`,
      ]),
      ...(options.flags ?? []),
    ],
    dependencies({
      onValidate: options.onValidate,
      currentDirectory: repository,
      environment,
      result,
      preflight: {
        ...fakePreflight(repository),
        model: "gpt-test",
        reasoningEffort: "low",
      },
      manualCodexPreparation: true,
      onRepositoryCommand: runGitRepositoryCommand,
      onCodex: async (args, output, env) => {
        await options.beforeChild?.();
        const status = await runCodexSkillCommand(
          [...nativeSkillArgs, ...args],
          { ...output!, stdout: receipt.stream },
          { command: process.execPath },
          env,
        );
        if (status === 0) {
          if (options.standalone) output!.stdout.write("Patch complete.");
          else completePatch(output, { status: "no_change", files: [] });
        }
        return status;
      },
    }),
  );
  expect(status, stderr.text() + stdout.text()).toBe(
    options.standalone ? 2 : 0,
  );
  if (options.standalone)
    expect(JSON.parse(stdout.text())).toMatchObject({
      applied: false,
      filesChanged: 0,
      files: [],
      error: { code: "NO_PATCH_APPLIED" },
    });
  expect(await readFile(configPath, "utf8")).toBe(homeBefore);
  const child = JSON.parse(receipt.text());
  return { ...child, daybreakEnabled: child.thread.daybreakEnabled ?? null };
}

test("validation and patching reuse the scan’s selected program", async () => {
  const validationPrograms: Array<string | undefined> = [];
  const child = await patchSettings(
    {},
    {
      flags: ["--validate"],
      scanProgram: "daybreak_blue",
      onValidate: async (validation) => {
        validationPrograms.push(validation.cyberAccessProgram);
        return {
          disposition: "deferred",
          report: "Additional evidence needed.",
          threadId: "validation-thread",
          outputDir: "evidence",
        };
      },
    },
  );
  expect(validationPrograms).toEqual(["daybreak_blue"]);
  expect(child.program).toBe("daybreakBlue");
});

const gates = (enabled: boolean) => ({
  cli_daybreak: enabled,
  api_key_cyber_access_programs: enabled,
  api_key_model_discovery: enabled,
});

test("inline patch uses the scan's selected profile over root and native defaults", async () => {
  const child = await patchSettings(
    {
      service_tier: "standard",
      daybreak: false,
      features: { goals: false, ...gates(false) },
      profile: "selected",
      "profiles.selected.service_tier": "fast",
      "profiles.selected.daybreak": true,
      "profiles.selected.features": gates(true),
    },
    {
      flags: ["--mode", "deep"],
      home: {
        service_tier: "standard",
        daybreak: false,
        features: { goals: true, ...gates(false) },
      },
    },
  );
  expect(child).toMatchObject({
    config: {
      model: "gpt-test",
      model_reasoning_effort: "low",
      service_tier: "fast",
      daybreak: true,
      features: { goals: true, ...gates(true) },
    },
    program: "daybreakBlue",
    daybreakEnabled: true,
    thread: { approvalPolicy: "never", sandbox: "workspace-write" },
  });
});

test("inline patches use each scan's inference endpoint and retain workspace routing with an API key", async () => {
  const root = "http://127.0.0.1:9/root/v1";
  const selected = "http://127.0.0.1:9/selected/v1";
  const home = { chatgpt_base_url: "http://127.0.0.1:9/workspace" };
  const routing = {
    openai_base_url: root,
    chatgpt_base_url: "http://127.0.0.1:9/other",
    "profiles.selected.openai_base_url": selected,
  };
  const [standard, deep] = await Promise.all([
    patchSettings(routing, { home }),
    patchSettings(
      { ...routing, profile: "selected" },
      { home, flags: ["--mode", "deep"] },
    ),
  ]);
  expect(standard.config).toMatchObject({ ...home, openai_base_url: root });
  expect(deep.config).toMatchObject({ ...home, openai_base_url: selected });
});

test("inline patch keeps the selected ChatGPT endpoint for account authentication", async () => {
  const endpoint = "http://127.0.0.1:9/account";
  const child = await patchSettings(
    { chatgpt_base_url: endpoint },
    { auth: "chatgpt" },
  );
  expect(child.config.chatgpt_base_url).toBe(endpoint);
});

test("inline patch takes scan defaults when the home enables fast Daybreak", async () => {
  const child = await patchSettings(
    {},
    { home: { service_tier: "fast", daybreak: true, features: gates(false) } },
  );
  expect(child).toMatchObject({
    config: { service_tier: "default", daybreak: false, features: gates(true) },
    program: "standard",
    daybreakEnabled: null,
  });
});

test("inline patch honors disabled profile gates", async () => {
  const child = await patchSettings({
    daybreak: true,
    features: gates(true),
    profile: "selected",
    "profiles.selected.daybreak": false,
    "profiles.selected.features": gates(false),
  });
  expect(child).toMatchObject({
    config: { daybreak: false, features: gates(false) },
    program: null,
    daybreakEnabled: null,
  });
});

test.each([
  ["standard", true, "standard"],
  ["daybreak_blue", false, "daybreakBlue"],
  ["daybreak_red", false, "daybreakRed"],
] as const)(
  "explicit %s takes priority over disabled native selection",
  async (program, daybreak, expected) => {
    const child = await patchSettings(
      { daybreak, "features.cli_daybreak": false },
      { flags: ["--cyber-access-program", program] },
    );
    expect(child).toMatchObject({
      program: expected,
      daybreakEnabled: daybreak ? true : null,
    });
  },
);

test.each([
  [{}, { daybreak: true }, "daybreakBlue", true],
  [{ daybreak: false }, { daybreak: true }, "standard", null],
  [{ daybreak: true }, { features: { cli_daybreak: false } }, null, true],
] as const)(
  "standalone patch resolves %o against home %o",
  async (overrides, home, program, daybreakEnabled) => {
    const child = await patchSettings(overrides, { standalone: true, home });
    expect(child).toMatchObject({ program, daybreakEnabled });
  },
);

test("standalone patch rejects a scan-only service tier", async () => {
  const { stderr, runCli } = createCliTest(main);
  expect(
    await runCli(
      ["patch", "issue", "--codex", 'service_tier="fast"'],
      dependencies(),
    ),
  ).toBe(2);
  expect(stderr.text()).toContain("Skill commands only support");
});

test("concurrent scan profiles keep their merged providers and tiers separate", async () => {
  const provider = {
    name: "Gateway",
    base_url: "http://127.0.0.1:9/root",
    wire_api: "responses",
    env_key: "SYNTHETIC_ROOT_KEY",
    http_headers: { "X-Root": "retained", "X-Selected": "root" },
  };
  const selected = {
    base_url: "http://127.0.0.1:9/selected",
    env_key: "SYNTHETIC_PROVIDER_KEY",
    http_headers: { "X-Selected": "profile" },
    env_http_headers: { "X-Synthetic": "SYNTHETIC_PROVIDER_HEADER" },
  };
  let arrivals = 0;
  const { promise: ready, resolve: release } = Promise.withResolvers<void>();
  const beforeChild = async () => {
    if (++arrivals === 2) release();
    await ready;
  };
  const root = {
    model_provider: "gateway",
    "model_providers.gateway": provider,
    "profiles.selected.model_providers.gateway": selected,
    service_tier: "fast",
    "profiles.selected.service_tier": "standard",
  };
  const [inactive, active] = await Promise.all([
    patchSettings(root, { beforeChild }),
    patchSettings({ ...root, profile: "selected" }, { beforeChild }),
  ]);
  expect(inactive).toMatchObject({
    modelProvider: "gateway",
    config: { service_tier: "fast", model_providers: { gateway: provider } },
  });
  expect(active).toMatchObject({
    modelProvider: "gateway",
    config: {
      service_tier: "standard",
      model_providers: {
        gateway: {
          ...provider,
          ...selected,
          http_headers: { "X-Root": "retained", "X-Selected": "profile" },
        },
      },
    },
    providerKey: "SYNTHETIC_PROVIDER_VALUE",
    providerHeader: "SYNTHETIC_HEADER_VALUE",
  });
});

test("a profile-only external provider retains its defaults with partial overrides", async () => {
  const header = { "X-Selected": "profile" };
  const child = await patchSettings({
    profile: "selected",
    "profiles.selected.model_provider": "fireworks",
    "profiles.selected.model_providers.fireworks.http_headers": header,
  });
  expect(child).toMatchObject({
    modelProvider: "fireworks",
    config: {
      model_providers: {
        fireworks: {
          base_url: "https://api.fireworks.ai/inference/v1",
          env_key: "FIREWORKS_API_KEY",
          wire_api: "responses",
          http_headers: header,
        },
      },
    },
  });
});

test.each([false, true])(
  "routes the xAI patch child through its adapter (standalone %s)",
  async (standalone) => {
    const xai = {
      name: "xAI",
      base_url: "https://API.X.AI:443/v1/",
      env_key: "SYNTHETIC_PROVIDER_KEY",
      wire_api: "responses",
    };
    const child = await patchSettings(
      {
        model_provider: "xai",
        "model_providers.xai": xai,
      },
      { standalone },
    );
    expect(child).toMatchObject({
      modelProvider: "xai",
      providerKey: "SYNTHETIC_PROVIDER_VALUE",
      config: {
        model_providers: {
          xai: {
            ...xai,
            base_url: expect.stringMatching(/^http:\/\/127\.0\.0\.1:\d+\//),
          },
        },
      },
    });
  },
);
