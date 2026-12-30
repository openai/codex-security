import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, test } from "bun:test";
import { preferredPatchModel } from "../src/cli-daybreak.js";
import { main, runCodexSkillCommand } from "../src/cli.js";
import {
  DEFAULT_CODEX_CONFIG,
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
  savedScan,
} from "./cli-fixtures.js";
import { runProviderSkill } from "./support/cli-provider-authentication.js";
import { prepareCodexSecurityCredentialHome } from "../src/runtime.js";
import { chatGptTokens } from "./support/chatgpt-credentials.js";
import { createCliTest } from "./support/cli-run.js";
import {
  nativeSkillArgs,
  nativeSkillEnvironment,
  proxyInvocation,
} from "./support/native-skill.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

async function patchSettings(
  overrides: JsonObject,
  options: {
    home?: JsonObject;
    standalone?: boolean;
    saved?: string[];
    candidate?: Record<string, unknown> | Record<string, unknown>[] | "error";
    model?: string | null;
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
    SYNTHETIC_PATCH_CANDIDATE: JSON.stringify(options.candidate),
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
        : options.saved
          ? ["patch", ...options.saved]
          : ["scan", repository, "--patch"]),
      "--auth",
      options.auth ?? "api-key",
      ...(options.model === null
        ? []
        : ["--model", options.model ?? "gpt-test"]),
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
      onWorkbench: ([command]) =>
        command === "list-global-findings"
          ? {
              findings: [
                { scanId: "scan-1", occurrenceId: "occ_1", findingId: "csf_1" },
              ],
            }
          : savedScan(result, "scan-1", repository),
      onRepositoryCommand: (_command, args) =>
        args.includes("--name-only") ? "app.ts\0" : "",
      currentDirectory: repository,
      environment,
      result,
      preflight: {
        ...fakePreflight(repository),
        model:
          options.model === null
            ? String(DEFAULT_CODEX_CONFIG["model"])
            : (options.model ?? "gpt-test"),
        reasoningEffort: "low",
      },
      onCodex: async (args, output, env) => {
        await options.beforeChild?.();
        const status = await runCodexSkillCommand(
          [...nativeSkillArgs, ...args],
          { ...output!, stdout: receipt.stream },
          { command: process.execPath },
          env,
          undefined,
          proxyInvocation(),
        );
        if (status === 0) {
          if (options.standalone) output!.stdout.write("Patch complete.");
          else completePatch(output, { files: ["app.ts"] });
        }
        return status;
      },
    }),
  );
  expect(status, stderr.text() + stdout.text()).toBe(0);
  expect(await readFile(configPath, "utf8")).toBe(homeBefore);
  const child = JSON.parse(receipt.text());
  return { ...child, daybreakEnabled: child.thread.daybreakEnabled ?? null };
}

describe("patch model selection", () => {
  const fallback = String(DEFAULT_CODEX_CONFIG["model"]);
  const advertised = (
    daybreakAvailability?: string,
    cyber = ["standard", "daybreakBlue"],
  ) => ({
    model: "gpt-6.2-astra",
    hidden: false,
    supportedReasoningEfforts: [{ reasoningEffort: "low" }],
    availableAccessPrograms: {
      cyber,
      ...(daybreakAvailability !== undefined && { daybreakAvailability }),
    },
  });
  const candidate = advertised("available");

  test.each([
    [candidate.model, candidate],
    [fallback, advertised("available", ["standard"])],
  ] as const)(
    "patch --scan prefers Blue before choosing a compatible patch model (%s)",
    async (expected, entry) => {
      const child = await patchSettings(
        {},
        {
          saved: ["--scan", "scan-1"],
          auth: "chatgpt",
          model: null,
          candidate: [{ ...candidate, model: fallback }, entry],
        },
      );
      expect(child.thread.model ?? child.config.model).toBe(expected);
      expect(child.program).toBe("daybreakBlue");
    },
  );

  test.each([
    [{}, ["standard", "daybreakRed"], "standard"],
    [{ daybreak: true }, ["standard", "daybreakRed"], "daybreakRed"],
    [{ daybreak: false }, ["daybreakRed"], "standard"],
  ] as const)(
    "issue text patch requires opt-in for Red when Blue is absent (%o)",
    async (overrides, programs, expected) => {
      const child = await patchSettings(overrides, {
        standalone: true,
        model: candidate.model,
        candidate: advertised("available", [...programs]),
      });
      expect(child.program).toBe(expected);
    },
  );

  test.each(["occ_1", "csf_1"])(
    "patch %s prefers Blue on a pinned model",
    async (id) => {
      const child = await patchSettings({}, { saved: [id] });
      expect(child.program).toBe("daybreakBlue");
    },
  );

  test.each([
    ["project", false],
    ["project", true],
    [undefined, false],
    ["unknown", false],
    ["sessionFlags", false],
  ] as const)(
    "checks patch catalog provenance before login (origin: %p, cli_daybreak: %p)",
    async (type, cli_daybreak) => {
      await using temp = await scopedTemporaryDirectory("patch-catalog-");
      // Simulate a native server that honors routes from a trusted checkout.
      const config = {
        model: fallback,
        features: { cli_daybreak },
        model_providers: {
          openai: { model_catalog_url: "https://catalog.invalid/models" },
        },
      };
      const origin = { name: { type }, version: "synthetic" };
      const result = await runProviderSkill(temp.path, {
        overrides: [],
        environment: {
          OPENAI_API_KEY: "SYNTHETIC_LOCAL_KEY",
          SYNTHETIC_REJECT_REQUEST: "model/list",
          SYNTHETIC_CONFIG_RESPONSE: JSON.stringify({
            config,
            layers: [{ ...origin, disabledReason: null, config }],
            origins: type && {
              "model_providers.openai.model_catalog_url": origin,
            },
          }),
        },
      });
      const methods = result.requests.map(({ method }) => method);
      if (type === "sessionFlags") {
        expect(result.status, result.stderr).toBe(0);
        expect(methods.slice(2, 4)).toEqual([
          "config/read",
          "account/login/start",
        ]);
        expect(methods.indexOf("model/list")).toBeGreaterThan(3);
        expect(
          result.requests.find(({ method }) => method === "turn/start")?.params
            ?.cyberAccessProgram,
        ).toBe("standard");
        return;
      }
      expect(methods).toEqual(["initialize", "initialized", "config/read"]);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("catalog route");
    },
  );

  test.each([false, true])(
    "standalone patch uses the preferred model on a later catalog page (Daybreak: %p)",
    async (daybreak) => {
      const child = await patchSettings(
        { daybreak },
        {
          standalone: true,
          model: null,
          candidate: daybreak
            ? candidate
            : advertised("enrollmentRequired", ["standard"]),
        },
      );
      expect(child.thread.model ?? child.config.model).toBe(candidate.model);
      expect(child.config.model_reasoning_effort).toBe("low");
      expect(child.program).toBe(daybreak ? "daybreakBlue" : "standard");
    },
  );

  test.each([
    ["daybreak_blue", "daybreakBlue", candidate.model],
    ["daybreak_red", "daybreakRed", fallback],
  ] as const)(
    "preserves scan-selected %s during validation and inline patching",
    async (setting, program, model) => {
      const validationPrograms: Array<string | undefined> = [];
      const child = await patchSettings(
        {},
        {
          flags: ["--validate"],
          onValidate: async (validation) => {
            validationPrograms.push(validation.cyberAccessProgram);
            return {
              disposition: "deferred",
              report: "Additional evidence needed.",
              threadId: "validation-thread",
              outputDir: "evidence",
            };
          },
          scanProgram: setting,
          model: null,
          candidate: advertised(),
        },
      );
      expect(validationPrograms).toEqual([setting]);
      expect(child.thread.model ?? child.config.model).toBe(model);
      expect(child.program).toBe(program);
    },
  );

  test("keeps the scan model when native Daybreak chose an unreported program", async () => {
    const child = await patchSettings(
      { daybreak: true },
      { model: null, candidate: advertised("available", ["daybreakRed"]) },
    );
    expect(child.thread.model ?? child.config.model).toBe(fallback);
  });

  test.each([true, false])(
    "honors an explicit default model (standalone: %p)",
    async (standalone) => {
      const child = await patchSettings(
        {},
        { standalone, model: fallback, candidate },
      );
      expect(child.thread.model ?? child.config.model).toBe(fallback);
    },
  );

  test("keeps the default if Codex disabled the requested Daybreak toggle", async () => {
    const child = await patchSettings(
      { daybreak: true },
      {
        standalone: true,
        home: { features: { cli_daybreak: false } },
        model: null,
        candidate,
      },
    );
    expect(child.thread.model ?? child.config.model).toBe(fallback);
    expect(child.program).toBeNull();
  });

  test("a selected profile can pin the scan default without --model", async () => {
    const child = await patchSettings(
      { profile: "selected", "profiles.selected.model": fallback },
      { model: null, candidate },
    );
    expect(child.thread.model ?? child.config.model).toBe(fallback);
  });

  const { supportedReasoningEfforts, availableAccessPrograms, ...model } =
    candidate;
  const incompatible = [
    ["hidden", { ...candidate, hidden: true }, "did not list"],
    ["missing effort", { ...model, availableAccessPrograms }, "effort support"],
    [
      "missing programs",
      { ...model, supportedReasoningEfforts },
      "requested access",
    ],
    [
      "enrollment required",
      advertised("enrollmentRequired"),
      "requested access",
    ],
    [
      "unavailable for model",
      advertised("unavailableForModel"),
      "requested access",
    ],
  ] as const;

  test("selects only visible, compatible and accessible patch catalog entries", async () => {
    const eligible = await preferredPatchModel(
      { model_reasoning_effort: "low" },
      "daybreakBlue",
      async () => ({ data: [candidate] }),
    );
    expect(eligible.entry?.["model"]).toBe(candidate.model);
    for (const [, entry, reason] of incompatible) {
      const choice = await preferredPatchModel(
        { model_reasoning_effort: "low" },
        "daybreakBlue",
        async () => ({ data: [entry] }),
      );
      expect(choice.entry, JSON.stringify(entry)).toBeUndefined();
      expect(choice.reason).toContain(reason);
    }
  });

  test.each([
    ...incompatible.map(([name, entry]) => [name, entry] as const),
    [
      "unsupported effort",
      {
        ...candidate,
        supportedReasoningEfforts: [{ reasoningEffort: "high" }],
      },
    ],
    ["missing model", undefined],
    ["catalog failure", "error"],
  ] as const)("retains the scan default for %s", async (_, entry) => {
    const child = await patchSettings(
      {},
      {
        scanProgram: "daybreak_blue",
        model: null,
        candidate: entry,
      },
    );
    expect(child.thread.model ?? child.config.model).toBe(fallback);
    expect(child.program).toBe("daybreakBlue");
  });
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

test("stored inline patch retains ChatGPT routing and describes worker-only temporary storage", async () => {
  const endpoint = "http://127.0.0.1:9/account";
  const child = await patchSettings(
    { chatgpt_base_url: endpoint },
    { auth: "chatgpt" },
  );
  expect(child.config.chatgpt_base_url).toBe(endpoint);
  expect(child.prompt).toContain(
    process.platform === "win32" ? "TEMP and TMP" : "TMPDIR",
  );
  expect(child.prompt).toContain("for that command only");
  expect(child.prompt).toContain("even on failure");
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
  [{}, {}, "daybreakBlue", null],
  [{}, { daybreak: false }, "standard", null],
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

test("inline patches keep preset command auth without adding an API key", async () => {
  const child = await patchSettings(
    { "model_providers.fireworks.auth.command": "synthetic-helper" },
    { flags: ["--provider", "fireworks"] },
  );
  const provider = child.config.model_providers.fireworks;
  expect(provider.auth.command).toBe("synthetic-helper");
  expect(provider.env_key).toBeNull();
});

test.each([false, true])(
  "routes the xAI patch child through its adapter (standalone %s)",
  async (standalone) => {
    const xai = {
      name: "xAI",
      base_url: "https://API.X.AI:443/v1/",
      env_key: "SYNTHETIC_PROVIDER_KEY",
      env_http_headers: { "X-Synthetic": "SYNTHETIC_PROVIDER_HEADER" },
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
      privateAdapterToken: true,
      providerKey: "SYNTHETIC_PROVIDER_VALUE",
      config: {
        shell_environment_policy: {
          set: { CODEX_SECURITY_XAI_ADAPTER_TOKEN: "" },
        },
        model_providers: {
          xai: {
            ...xai,
            base_url: expect.stringMatching(/^http:\/\/127\.0\.0\.1:\d+\/v1$/),
            env_http_headers: {
              ...xai.env_http_headers,
              "x-codex-security-adapter-token":
                "CODEX_SECURITY_XAI_ADAPTER_TOKEN",
            },
          },
        },
      },
    });
  },
);
