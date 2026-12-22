import { afterEach, expect, test } from "bun:test";
import {
  mkdir,
  readdir,
  readFile,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join, resolve } from "node:path";
import { parse, stringify } from "smol-toml";
import { main } from "../src/cli.js";
import {
  mergedCodexConfig,
  resolveCodexProfile,
  type JsonObject,
} from "../src/config.js";
import {
  createProviderProfile,
  privateReplayOverrides,
  restoreProviderProfile,
} from "../src/provider-profile.js";
import { codexSecurityCredentialHome, runWorkbench } from "../src/runtime.js";
import { dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { TestClient, mockWorkbench } from "./support/api-client.js";
import {
  codexFactory,
  preparedRuntime,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { rejecting } from "./support/errors.js";
import { workbenchCommand } from "./support/workbench-command.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "file-profile-replay-");

async function scanDirectories() {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const home = join(root, "home");
  const runtimeHome = join(root, "runtime");
  const scanDir = join(root, "scan");
  for (const path of [repository, home, runtimeHome, scanDir])
    await mkdir(path, { mode: 0o700 });
  return { root, repository, home, runtimeHome, scanDir };
}

async function replayOverrides(
  command: "resume" | "rerun",
  environment: NodeJS.ProcessEnv,
  repository: string,
  onWorkbench: (
    args: readonly string[],
    input?: string,
  ) => JsonObject | Promise<JsonObject>,
  scanId = "saved",
) {
  let replay: JsonObject | undefined;
  const { runCli, stderr } = createCliTest(main);
  const status = await runCli(
    ["scans", command, scanId, "--json"],
    dependencies({
      currentDirectory: repository,
      environment,
      onWorkbench,
      onConfig: (config) => {
        replay = config.codexOverrides;
      },
    }),
  );
  expect(status, stderr.text()).toBe(0);
  expect(replay).toBeDefined();
  return replay!;
}

const stopped = "synthetic stop after registration";
const lostReply = "Synthetic reply lost after commit";

test.each([
  ["canceled before launch", "available", false, "interrupted"],
  ["rejected endpoint", "available", false, /scan not found/i],
  ["lost reply", "legacy history", true, lostReply],
  ["lost reply", "empty", true, lostReply],
  ["lost reply", "unavailable", true, lostReply],
  ["lost reply", "malformed", true, lostReply],
  ["canceled after commit", "available", true, "interrupted"],
  ["canceled after commit", "unavailable", true, "interrupted"],
  ["model failure", "available", true, stopped],
] as const)(
  "private replay ownership after %s (receipt lookup %s)",
  async (boundary, receiptLookup, committed, expectedError) => {
    const { root, repository, home, runtimeHome, scanDir } =
      await scanDirectories();
    await writeFile(join(repository, "fixture.txt"), "Synthetic scan input.");
    const profile = join(home, "review.config.toml");
    const setProfile = (retries: number) =>
      writeFile(
        profile,
        stringify({
          model_provider: "openrouter",
          model_providers: {
            openrouter: {
              name: "Synthetic provider",
              wire_api: "responses",
              request_max_retries: retries,
            },
          },
        }),
      );
    await setProfile(4);
    const secret = "synthetic-private-value";
    const explicit = {
      base_url: "https://models.example.test/v1",
      env_key: "OPENROUTER_API_KEY",
      http_headers: { "X-Example": secret },
    };
    const environment = {
      PATH: process.env["PATH"],
      SystemRoot: process.env["SystemRoot"],
      TEMP: process.env["TEMP"],
      TMP: process.env["TMP"],
      CODEX_HOME: home,
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
      OPENROUTER_API_KEY: "synthetic-api-key",
    };
    const workbench = workbenchCommand(environment);
    const controller = new AbortController();
    let submitted!: JsonObject;
    let privatePath!: string;
    let original!: string;
    await using client = new TestClient(
      {
        pluginPath: PLUGIN_ROOT,
        codexOverrides:
          boundary === "rejected endpoint"
            ? { openai_base_url: `https://${secret}.example.test/v1` }
            : { profile: "review", model_providers: { openrouter: explicit } },
      },
      {
        environment,
        prepareRuntime: async () => preparedRuntime(runtimeHome),
        prepareOutputDir: async () => scanDir,
        runWorkbench: async (options, args, input) => {
          if (args[0] === "list-scans") {
            if (receiptLookup === "empty") return { scans: [] };
            if (receiptLookup === "malformed")
              return { scans: [{ scanId: 42, recipeAvailable: false }] };
            if (receiptLookup === "unavailable")
              throw new Error("Synthetic unavailable registration receipt");
          }
          if (args[0] !== "register-cli-scan")
            return runWorkbench(options, args, input);
          submitted = JSON.parse(input!).recipe;
          const { name } = submitted["providerProfile"] as JsonObject;
          privatePath = join(
            codexSecurityCredentialHome(environment),
            `${name}.config.json`,
          );
          original = await readFile(privatePath, "utf8");
          if (boundary === "rejected endpoint")
            args = [
              ...args,
              "--parent-scan-id",
              "00000000-0000-4000-8000-000000000001",
            ];
          if (boundary === "canceled before launch") controller.abort();
          // Older workbenches assign their own IDs and require a history lookup.
          if (
            receiptLookup === "legacy history" ||
            receiptLookup === "unavailable" ||
            receiptLookup === "malformed"
          )
            input = JSON.stringify({
              ...JSON.parse(input!),
              scanId: undefined,
            });
          const result = await runWorkbench(options, args, input);
          if (boundary === "lost reply") throw new Error(lostReply);
          if (boundary === "canceled after commit") {
            controller.abort();
            controller.signal.throwIfAborted();
          }
          return result;
        },
        createCodex: codexFactory(rejecting(stopped)),
      },
    );
    await expect(
      client.run(repository, { signal: controller.signal }),
    ).rejects.toThrow(expectedError);
    expect(original).toContain(secret);
    expect(submitted["providerProfile"]).toMatchObject({ home: "managed" });
    expect(JSON.stringify(submitted)).not.toContain(secret);
    const { scans } = await workbench(["list-scans", "--scan-root", scanDir]);
    expect(scans).toHaveLength(committed ? 1 : 0);
    expect(await Bun.file(privatePath).exists()).toBe(committed);
    if (!committed) return;
    expect(await readFile(privatePath, "utf8")).toBe(original);
    if (process.platform !== "win32")
      expect((await stat(privatePath)).mode & 0o777).toBe(0o600);
    const scanId = (scans as JsonObject[])[0]!["scanId"] as string;
    const { recipe } = await workbench([
      "get-scan-recipe",
      "--scan-id",
      scanId,
    ]);
    expect(recipe).toEqual(submitted);

    // Exercise a real CLI reload once for the retained recipe and private file.
    if (boundary !== "model failure") return;
    await setProfile(7);
    const overrides = await replayOverrides(
      "rerun",
      environment,
      repository,
      workbench,
      scanId,
    );
    const replay = await mergedCodexConfig({ codexOverrides: overrides }, home);
    expect(resolveCodexProfile(replay)).toMatchObject({
      model_providers: {
        openrouter: { ...explicit, request_max_retries: 7 },
      },
    });
  },
);

test.each([
  ["rerun", "inherited"],
  ["resume", "explicit"],
  ["rerun", "empty"],
  ["resume", "null"],
] as const)(
  "CLI %s writes reloaded file-profile settings and %s skills into the next worker snapshot",
  async (command, skills) => {
    const { root, repository, home, runtimeHome, scanDir } =
      await scanDirectories();
    await writeFile(join(root, "caller-catalog.json"), '{"models":[]}');
    const profilePath = join(home, "review.config.toml");
    const ambientAuth = {
      cli_auth_credentials_store: "file",
      forced_login_method: "chatgpt",
      forced_chatgpt_workspace_id: "synthetic-ambient-workspace",
    };
    await writeFile(join(home, "config.toml"), stringify(ambientAuth));
    const authOverrides: JsonObject =
      skills === "explicit"
        ? {
            cli_auth_credentials_store: "ephemeral",
            forced_login_method: "api",
            forced_chatgpt_workspace_id: "synthetic-explicit-workspace",
          }
        : {};
    const fileProfile = (version: string) => ({
      approval_policy: "on-request",
      openai_base_url: `https://${version}.example.test/v1`,
      model: version === "first" ? "initial-model" : "updated-model",
      model_reasoning_effort: version === "first" ? "low" : "high",
      analytics: { enabled: true },
      shell_environment_policy: {
        inherit: "all",
        exclude: ["FILE_SETTING"],
        set: { INHERITED: version },
      },
      otel: { exporter: "console", environment: version },
      agents: {
        reviewer: { config_file: "file-reviewer.toml", description: version },
      },
      skills: {
        config: [{ path: "file-skill", enabled: version === "first" }],
      },
      model_instructions_file: "file-instructions.md",
      model_catalog_json: "file-catalog.json",
      features: { view_image: true },
    });
    await writeFile(profilePath, stringify(fileProfile("first")));
    const explicit: JsonObject = {
      ...authOverrides,
      profile: "review",
      " approval_policy ": "never",
      analytics: { enabled: false },
      shell_environment_policy: {
        inherit: "none",
        exclude: [],
        set: { EXPLICIT: "kept" },
      },
      otel: { exporter: "none" },
      agents: { reviewer: { config_file: "caller-reviewer.toml" } },
      model_instructions_file: null,
      model_catalog_json: "../caller-catalog.json",
      features: { view_image: false, shell_tool: false },
    };
    const explicitEndpoint =
      skills === "explicit" ? "https://caller.example.test/v1" : undefined;
    if (explicitEndpoint) explicit["openai_base_url"] = explicitEndpoint;
    if (skills !== "inherited")
      explicit["skills"] =
        skills === "null"
          ? null
          : {
              config:
                skills === "empty"
                  ? []
                  : [{ path: "caller-skill", enabled: false }],
            };
    const environment = {
      CODEX_HOME: home,
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
    };
    const installedRoot = join(runtimeHome, "plugin");
    await mkdir(installedRoot);
    const alias = join(root, "runtime-alias");
    await symlink(
      runtimeHome,
      alias,
      process.platform === "win32" ? "junction" : "dir",
    );
    const runtime = preparedRuntime(runtimeHome);
    runtime.plugin.installedRoot = join(alias, "plugin");
    async function start(overrides: JsonObject, output: string) {
      let registration: { recipe: JsonObject } | undefined;
      await using client = new TestClient(
        { pluginPath: PLUGIN_ROOT, codexOverrides: overrides },
        {
          environment,
          ...scanRuntimeDependencies(runtimeHome, output),
          prepareRuntime: async () => runtime,
          runWorkbench: async (_runtime, args, input) => {
            if (args[0] === "register-cli-scan")
              registration = JSON.parse(input!);
            return mockWorkbench(args, input);
          },
          createCodex: codexFactory(rejecting(stopped)),
        },
      );
      await expect(client.run(repository, { mode: "deep" })).rejects.toThrow(
        stopped,
      );
      expect(registration?.recipe).toBeDefined();
      return registration!;
    }

    const first = await start(explicit, scanDir);
    const { recipe } = first;
    await writeFile(profilePath, stringify(fileProfile("reloaded")));
    const overrides = await replayOverrides(
      command,
      environment,
      repository,
      () => ({
        scanId: "saved",
        scanDir,
        recipe,
      }),
    );
    const secondDir = join(root, "second-scan");
    await mkdir(secondDir, { mode: 0o700 });
    const second = await start(overrides, secondDir);
    expect(second.recipe["config"]).toMatchObject({ approval_policy: "never" });
    expect([first, second]).toMatchObject([
      { model: "initial-model", reasoningEffort: "low" },
      { model: "updated-model", reasoningEffort: "high" },
    ]);
    const restored = parse(await readFile(runtime.deepScanConfigPath!, "utf8"))[
      "worker_runtime"
    ] as JsonObject;
    expect(restored).toMatchObject({
      ...ambientAuth,
      ...authOverrides,
      openai_base_url: explicitEndpoint ?? "https://reloaded.example.test/v1",
      model: "updated-model",
      model_reasoning_effort: "high",
      analytics: { enabled: false },
      shell_environment_policy: {
        inherit: "none",
        exclude: [],
        set: { INHERITED: "reloaded", EXPLICIT: "kept" },
      },
      otel: { exporter: "none", environment: "reloaded" },
      agents: {
        reviewer: {
          config_file: join(scanDir, "caller-reviewer.toml"),
          description: "reloaded",
        },
      },
      model_catalog_json: resolve(scanDir, "../caller-catalog.json"),
      features: { view_image: false, shell_tool: false },
    });
    const expectedSkills =
      skills === "inherited"
        ? { config: [{ path: join(home, "file-skill"), enabled: false }] }
        : skills === "explicit"
          ? {
              config: [{ path: join(scanDir, "caller-skill"), enabled: false }],
            }
          : skills === "empty"
            ? { config: [] }
            : undefined;
    const config = await mergedCodexConfig({ codexOverrides: overrides }, home);
    expect(resolveCodexProfile(config)["skills"]).toEqual(expectedSkills);
    expect(restored).not.toHaveProperty("model_instructions_file");
    const cached = await readdir(join(PLUGIN_ROOT, "skills"), {
      withFileTypes: true,
    });
    expect(restored["skills"]).toEqual({
      config: [
        ...(expectedSkills?.config ?? []),
        ...cached
          .filter((x) => x.isDirectory())
          .map((x) => ({
            path: join(installedRoot, "skills", x.name, "SKILL.md"),
            enabled: false,
          })),
      ],
    });
    const profile = recipe!["providerProfile"] as JsonObject;
    const privatePath = join(
      codexSecurityCredentialHome(environment),
      `${profile["name"]}.config.json`,
    );
    const saved = JSON.parse(await readFile(privatePath, "utf8"));
    expect(saved).not.toHaveProperty(" approval_policy ");
    expect(saved["openai_base_url"]).toBe(explicitEndpoint);
    expect(saved).not.toHaveProperty("model_catalog_json");
    expect(saved).not.toHaveProperty("features.shell_tool");
    expect(saved).toHaveProperty("model_instructions_file", null);
    expect(saved).not.toHaveProperty("shell_environment_policy.set.INHERITED");
    if (process.platform !== "win32")
      expect((await stat(privatePath)).mode & 0o777).toBe(0o600);
    expect(explicit["model_catalog_json"]).toBe("../caller-catalog.json");
  },
);

test("older private snapshots can repeat the saved policy but cannot change it", async () => {
  const home = await temporaryDirectory();
  const key = "\u0085approval_policy ";
  const headers = { [key]: "literal" };
  const saved = await createProviderProfile(
    home,
    { [key]: "never", model_providers: { test: { http_headers: headers } } },
    { replay: true },
  );
  const restore = (policy: string) =>
    restoreProviderProfile(
      { approval_policy: policy },
      { name: saved.name, home: "ambient" },
      { CODEX_HOME: home },
    );
  expect(await restore("never")).toEqual({
    approval_policy: "never",
    model_providers: { test: { http_headers: headers } },
  });
  await expect(restore("on-request")).rejects.toThrow(/approval_policy/);
  await writeFile(saved.path, JSON.stringify({ [key]: "nevre" }));
  await expect(restore("on-request")).rejects.toThrow(/approval_policy/);
  await writeFile(saved.path, JSON.stringify({ [key]: "on-failure" }));
  expect(await restore("on-request")).toEqual({
    approval_policy: "on-request",
  });
  await writeFile(saved.path, JSON.stringify({ approval_policy: null }));
  expect(await restore("on-request")).toEqual({
    approval_policy: "on-request",
  });
});

test("private replay preserves explicit clears over projected defaults and empty provider semantics", async () => {
  const home = await temporaryDirectory();
  const recipe: JsonObject = {
    model_provider: "openai",
    model_catalog_json: join(home, "original-catalog.json"),
    features: { shell_tool: true },
  };
  const providerCases: (JsonObject | null)[] = [
    null,
    {},
    { synthetic: { auth: null, http_headers: {} } },
  ];
  for (const providers of providerCases) {
    const overrides: JsonObject = {
      model_provider: null,
      model_catalog_json: "raw-relative-catalog.json",
      features: { shell_tool: null },
      shell_environment_policy: { exclude: [] },
      model_providers: providers,
    };
    const saved = await createProviderProfile(
      home,
      privateReplayOverrides(overrides, recipe),
      { replay: true },
    );
    try {
      const restored = await restoreProviderProfile(
        recipe,
        { name: saved.name, home: "ambient" },
        { CODEX_HOME: home },
      );
      expect(restored).toMatchObject({
        model_provider: null,
        model_catalog_json: recipe["model_catalog_json"],
        features: { shell_tool: null },
        shell_environment_policy: { exclude: [] },
      });
      if (providers === null || Object.keys(providers).length > 0)
        expect(restored["model_providers"]).toEqual(providers);
      else expect(restored).not.toHaveProperty("model_providers");
    } finally {
      await saved.cleanup();
    }
    await expect(readFile(saved.path)).rejects.toMatchObject({
      code: "ENOENT",
    });
  }
});
