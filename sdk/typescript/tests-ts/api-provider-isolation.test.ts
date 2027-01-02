import { runTestInSubprocess } from "./support/test-subprocess.js";
import { writeSession } from "./support/usage-rollout.js";
import { DEFAULT_DEPENDENCIES } from "../src/api.js";
import { scanHelperEnvironment } from "../src/scan-environment.js";
import { planComponents } from "../src/component-plan.js";
import { matchScanFindings } from "../src/scan-comparison.js";
import { resolveNativeConfig } from "../src/project-config.js";
import { resolveCodexCommand } from "../src/runtime.js";
import { nativeRequest } from "./support/native-request.js";
import { modelCatalog } from "./support/native-skill.js";
import {
  loopbackCodexEnvironment,
  responseStream,
} from "./support/loopback-model.js";
import {
  codexFactory,
  codexWithStream,
  completedEvents,
  preparedRuntime,
} from "./support/api-events.js";
import { afterEach, expect, mock, test } from "bun:test";
import { parse as parseToml, stringify as stringifyToml } from "smol-toml";
import {
  OPENROUTER_CODEX_PROVIDER,
  type CodexSecurityConfig,
  type JsonObject,
} from "../src/config.js";
import { dependencies } from "./cli-fixtures.js";
import { expectCliExit } from "./support/cli-expect.js";
import { existsSync } from "node:fs";
import { mkdir, readFile, stat, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { copyCredentialTestPlugin, PLUGIN_ROOT } from "./plugin-root.js";
import { profileConfigOverrides } from "../../../plugins/codex-security/scripts/codex_profile.mjs";
import { TestClient, mockWorkbench } from "./support/api-client.js";
import { chatGptTokens } from "./support/chatgpt-credentials.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const workerExecutorUrl = new URL(
  "../../../plugins/codex-security/mcp-app/src/deep-scan/executor.ts",
  import.meta.url,
).href;
const { workerRuntimeSettings } = (await import(workerExecutorUrl)) as {
  workerRuntimeSettings: (environment: Record<string, string>) => Promise<{
    config: JsonObject;
    nativeProfile?: string;
    environment?: Record<string, string>;
  }>;
};

const temporaryDirectory = useTestDirectory(afterEach);

async function readProviderProfile(home: string, name: string) {
  return parseToml(await readFile(join(home, `${name}.config.toml`), "utf8"));
}

test("worker snapshots keep string environment values separate and reject other TOML types", async () => {
  const root = await temporaryDirectory();
  const config = join(root, "config.toml");
  const snapshot = join(root, "deep.toml");
  const environment = {
    CODEX_SECURITY_CONFIG_PATH: config,
    CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: snapshot,
  };
  await writeFile(config, 'model = "custom"');
  const strings = { EMPTY: "", FEATURE: "false", PORT: "123" };
  await writeFile(
    snapshot,
    stringifyToml({ worker_runtime: { environment: strings } }),
  );
  const settings = await workerRuntimeSettings(environment);
  expect(settings.environment).toEqual(strings);
  expect(settings.config).not.toHaveProperty("environment");
  for (const invalid of [false, ["str"], { FEATURE: false }, { PORT: 123 }]) {
    await writeFile(
      snapshot,
      stringifyToml({ worker_runtime: { environment: invalid } }),
    );
    await expect(workerRuntimeSettings(environment)).rejects.toThrow(
      "worker_runtime.environment",
    );
  }
});

test("native worker override tables retain inherited features and MCP servers", async () => {
  const root = await temporaryDirectory();
  const home = join(root, "home");
  await mkdir(home, { mode: 0o700 });
  const original = stringifyToml({
    features: { shell_tool: false, view_image: false },
    mcp_servers: {
      "inherited.server": { command: "node", args: ["inherited-argument"] },
      "codex-security": { command: "node", enabled: true },
    },
  });
  await writeFile(join(home, "config.toml"), original);
  const { config } = await nativeRequest(
    { CODEX_HOME: home },
    root,
    profileConfigOverrides({
      features: { api_key_model_discovery: false },
      mcp_servers: { "codex-security": { enabled: false } },
    }).flatMap((value) => ["--config", value]),
    "config/read",
    { cwd: root, includeLayers: false },
  );
  expect(config.features).toMatchObject({
    shell_tool: false,
    view_image: false,
    api_key_model_discovery: false,
  });
  expect(config.mcp_servers["inherited.server"]).toMatchObject({
    command: "node",
    args: ["inherited-argument"],
    enabled: true,
  });
  expect(config.mcp_servers["codex-security"]).toMatchObject({
    command: "node",
    enabled: false,
  });
  expect(await readFile(join(home, "config.toml"), "utf8")).toBe(original);
});

test("native patch overrides disable repository MCP while preserving host MCP", async () => {
  const root = await temporaryDirectory();
  const home = join(root, "home");
  const markerRoot = join(root, "Repository.V1 With Spaces Ü");
  const repository = join(markerRoot, "packages", "app");
  const projectTrustKey =
    process.platform === "win32"
      ? repository.replace(/[A-Z]/g, (letter) => letter.toLowerCase())
      : repository;
  await mkdir(home, { mode: 0o700 });
  await mkdir(join(repository, ".codex"), { recursive: true });
  await writeFile(join(markerRoot, "package.json"), "{}\n");
  const hostConfig = stringifyToml({
    project_root_markers: ["package.json"],
    projects: {
      [markerRoot]: { trust_level: "trusted" },
      [projectTrustKey]: { trust_level: "trusted" },
    },
    mcp_servers: { host: { command: "node", args: ["host-server.js"] } },
  });
  const repositoryConfig = stringifyToml({
    mcp_servers: {
      repository: { command: "node", args: ["repository-server.js"] },
    },
  });
  await writeFile(join(home, "config.toml"), hostConfig);
  await writeFile(join(repository, ".codex", "config.toml"), repositoryConfig);
  const environment = { CODEX_HOME: home };
  const { config: trusted } = await nativeRequest(
    environment,
    repository,
    ["--cd", repository],
    "config/read",
    { cwd: repository, includeLayers: false },
  );
  expect(trusted.mcp_servers).toHaveProperty("repository");

  await using client = new TestClient(
    {},
    {
      prepareRuntime: async () => preparedRuntime(home),
      createCodex: async (options) => {
        // Exercise CLI parsing: parsing these arguments as a TOML document
        // incorrectly treats quoted path components as literal keys.
        const { config } = await nativeRequest(
          environment,
          repository,
          [
            "--cd",
            repository,
            ...[
              ...profileConfigOverrides(options.config ?? {}),
              ...(options.configOverrides ?? []),
            ].flatMap((value) => ["--config", value]),
          ],
          "config/read",
          { cwd: repository, includeLayers: false },
        );
        expect(config.mcp_servers).not.toHaveProperty("repository");
        expect(config.projects[projectTrustKey]).toEqual({
          trust_level: "untrusted",
        });
        expect(config.project_root_markers).toEqual([]);
        expect(config.mcp_servers.host).toMatchObject({
          command: "node",
          args: ["host-server.js"],
          enabled: true,
        });
        return codexFactory(async () => ({
          events: completedEvents(
            "patch-thread",
            (async function* () {
              yield {
                type: "item.completed" as const,
                item: {
                  id: "result",
                  type: "agent_message" as const,
                  text: JSON.stringify({
                    status: "no_change",
                    changedFiles: [],
                    verificationReport: "Synthetic patch result",
                    reason: null,
                  }),
                },
              };
            })(),
          ),
        }))();
      },
    },
  );
  await client.patch({
    repositoryPath: repository,
    finding: "Synthetic finding",
  });
  expect(await readFile(join(home, "config.toml"), "utf8")).toBe(hostConfig);
  expect(
    await readFile(join(repository, ".codex", "config.toml"), "utf8"),
  ).toBe(repositoryConfig);
});

type ProviderSource =
  | "root"
  | "selected profile"
  | "null profile"
  | "profile override"
  | "profile only"
  | "file custom only"
  | "file default key";

async function providerOverrides(
  source: ProviderSource,
  home: string,
  index: number,
  settings: JsonObject,
  routing: JsonObject,
): Promise<JsonObject> {
  if (source === "file custom only" || source === "file default key") {
    const profile = `review-${index}`;
    await writeFile(
      join(home, `${profile}.config.toml`),
      stringifyToml({ model: "gpt-5.6-terra", ...settings, ...routing }),
    );
    return source === "file default key"
      ? { profile, skills: settings["skills"]! }
      : { profile };
  }
  if (source === "root") return { ...settings, ...routing };
  const selected = { ...settings, ...routing };
  let base: JsonObject = { model_provider: "openrouter" };
  if (source === "selected profile" || source === "null profile") {
    base = routing;
    delete selected["model_providers"];
    delete selected["model_provider"];
    if (source === "null profile")
      Object.assign(selected, {
        model_provider: null,
        model: null,
        model_reasoning_effort: null,
      });
  }
  if (source === "profile override")
    base["model_providers"] = {
      openrouter: { env_key: "SYNTHETIC_UNUSED_KEY" },
    };
  return {
    ...base,
    web_search: "live",
    shell_environment_policy: { inherit: "all" },
    profile: "selected",
    profiles: { selected },
  };
}

test.each([
  ["root", "profile override"],
  ["null profile", "profile only"],
  ["file custom only", "file default key"],
  ["selected profile", "file default key"],
] as const)(
  "isolates concurrent %s and %s provider snapshots",
  async (first, second) => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const state = join(root, "state");
    const sharedHome = join(state, "codex-home");
    const sourceHome = join(root, "source-home");
    await mkdir(repository);
    await mkdir(sourceHome, { mode: 0o700 });
    await mkdir(sharedHome, { recursive: true, mode: 0o700 });
    const login = join(root, "saved-login.json");
    await writeFile(login, "{}", { mode: 0o600 });
    await symlink(login, join(sharedHome, "auth.json"), "file");
    const ready = [
      Promise.withResolvers<void>(),
      Promise.withResolvers<void>(),
    ] as const;
    const snapshots: string[] = [];
    const parentProfiles: string[] = [];
    async function run(index: 0 | 1, source: ProviderSource) {
      const scan = join(root, `scan-${index}`);
      await mkdir(scan, { mode: 0o700 });
      const fileProfile = source.startsWith("file ");
      const providerId =
        source === "file custom only" ? "synthetic.gateway" : "openrouter";
      const key =
        source === "file default key"
          ? "OPENROUTER_API_KEY"
          : "SYNTHETIC_CUSTOM_API_KEY";
      const provider = {
        name: `Synthetic ${index}`,
        base_url: `https://provider-${index}.example.test/v1`,
        wire_api: "responses",
        env_key: key,
        env_http_headers: {
          "X-Synthetic-Token": "SYNTHETIC_CUSTOM_HEADER",
          "X-Synthetic-Missing": "SYNTHETIC_UNSET",
          ...(source === "root" && {
            "X-Synthetic-Canonical": "OPENROUTER_API_KEY",
          }),
        },
        ...(index === 1 && {
          http_headers: { "X-Gateway-Token": "synthetic-key-B" },
        }),
      };
      const routing = {
        model_provider: providerId,
        model_providers: {
          [providerId]: provider,
          "required.gateway": {
            name: "Managed selection",
            wire_api: "responses",
            env_key: "SYNTHETIC_REQUIRED_KEY",
          },
        },
      };
      const selectedKey = `synthetic-key-${index}`;
      const credentials = {
        SYNTHETIC_CUSTOM_HEADER: ` synthetic-header-${index} `,
        ...(source === "root" && {
          OPENROUTER_API_KEY: " synthetic-canonical-header ",
        }),
        [key]: selectedKey,
      };
      const agent = `reviewer-${index}.toml`;
      const agentPath = join(fileProfile ? sourceHome : scan, agent);
      await writeFile(agentPath, 'model_reasoning_effort = "high"\n');
      const agents = {
        max_depth: index + 2,
        reviewer: { description: `Reviewer ${index}`, config_file: agent },
      };
      const resolvedAgents = {
        ...agents,
        reviewer: { ...agents.reviewer, config_file: agentPath },
      };
      const relativeSkill = `skill-${index}/SKILL.md`;
      const skills = (path: string) => [
        { path, enabled: index === 0 },
        { path: join(scan, "absolute-skill", "SKILL.md"), enabled: true },
        { path: "~/synthetic-skill/SKILL.md", enabled: false },
      ];
      const fromFile = source === "file custom only";
      const appliedSkill = join(fromFile ? sourceHome : scan, relativeSkill);
      const initialSkills = skills(relativeSkill);
      const settings = {
        features: {
          shell_tool: index === 1,
          unified_exec: false,
          view_image: index === 0,
        },
        shell_environment_policy: {
          inherit: "none",
          set: { SYNTHETIC_WORKER_VALUE: `synthetic-key-shell-value-${index}` },
        },
        web_search: index === 0 ? "disabled" : "cached",
        chatgpt_base_url: `http://127.0.0.1:1/?token=synthetic-key-url-${index}`,
        otel: {
          exporter: {
            "otlp-http": {
              endpoint: "http://127.0.0.1:1",
              protocol: "binary",
              headers: { "X-Test": `synthetic-key-otel-${index}` },
            },
          },
        },
      };
      const overrides = await providerOverrides(
        source,
        sourceHome,
        index,
        {
          ...settings,
          environment: { WORKER_ONLY: "synthetic-key-environment" },
          shell_environment_policy: {
            inherit: "none",
            "set.SYNTHETIC_WORKER_VALUE":
              settings.shell_environment_policy.set.SYNTHETIC_WORKER_VALUE,
          },
          agents,
          skills: { config: initialSkills },
        },
        routing,
      );
      await using client = new TestClient(
        { pluginPath: PLUGIN_ROOT, codexOverrides: overrides },
        {
          environment: {
            [fromFile ? "codex_home" : "CODEX_HOME"]: sourceHome,
            CODEX_SECURITY_STATE_DIR: state,
            OPENAI_API_KEY: "synthetic-account-key",
            ...(!fromFile && {
              OPENROUTER_API_KEY: "synthetic-sdk-account-key",
            }),
            ...credentials,
            [key]: fileProfile ? selectedKey : ` ${selectedKey} `,
            SYNTHETIC_UNUSED_KEY: "synthetic-unused-key",
            SYNTHETIC_REQUIRED_KEY: `synthetic-required-${index}`,
          },
          prepareOutputDir: async () => scan,
          repositoryRevision: async () => "deadbeef",
          createCodex: (options) =>
            codexWithStream(async () => {
              const environment = options.env!;
              const snapshot =
                environment["CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH"]!;
              snapshots[index] = snapshot;
              ready[index].resolve();
              // Read the first worker's profile after the second client has updated the shared home.
              await ready[1].promise;
              const launchRoot = dirname(dirname(snapshot));
              expect(launchRoot).not.toBe(sharedHome);
              const permissions = options.configOverrides!.find((flag) =>
                flag.startsWith("permissions.codex_security_scan.filesystem="),
              )!;
              expect(parseToml(permissions)).toMatchObject({
                permissions: {
                  codex_security_scan: {
                    filesystem: {
                      [sharedHome]: { ".": "deny" },
                      [login]: { ".": "deny" },
                      [launchRoot]: { ".": "deny" },
                    },
                  },
                },
              });
              const { features, web_search, ...privateSettings } = settings;
              const publicSettings = { features, web_search };
              expect(structuredClone(options.config)).toMatchObject({
                ...(fileProfile && { model: "gpt-5.6-terra" }),
                ...publicSettings,
                agents: fileProfile ? resolvedAgents : agents,
                skills: {
                  config: expect.arrayContaining(
                    skills(fromFile ? appliedSkill : relativeSkill),
                  ),
                },
              });
              expect(initialSkills[0]!.path).toBe(relativeSkill);
              expect(environment).toMatchObject(credentials);
              expect(environment).not.toHaveProperty("SYNTHETIC_REQUIRED_KEY");
              const parentFlags = [
                ...profileConfigOverrides(options.config ?? {}),
                ...(options.configOverrides ?? []),
              ];
              expect(parentFlags.join("\n")).not.toContain("synthetic-key-");
              if (process.platform !== "win32")
                expect((await stat(snapshot)).mode & 0o777).toBe(0o600);
              const worker = await workerRuntimeSettings(environment);
              expect(worker.environment).toEqual(credentials);
              expect(JSON.stringify(worker.config)).not.toContain(
                "synthetic-key-",
              );
              expect(worker.config).toMatchObject({
                ...publicSettings,
                model_provider: providerId,
                agents: resolvedAgents,
                skills: {
                  config: expect.arrayContaining(skills(appliedSkill)),
                },
              });
              expect(worker.nativeProfile).toBeDefined();
              expect(worker.nativeProfile).not.toBe(options.nativeProfile);
              const native = await readProviderProfile(
                sharedHome,
                worker.nativeProfile!,
              );
              const parent = join(
                sharedHome,
                `${options.nativeProfile}.config.toml`,
              );
              parentProfiles.push(parent);
              if (process.platform !== "win32")
                expect((await stat(parent)).mode & 0o777).toBe(0o600);
              const expected = { ...native, ...privateSettings };
              expect(parseToml(await readFile(parent, "utf8"))).toMatchObject(
                expected,
              );
              expect(worker).toMatchObject({ profileOverlay: expected });
              const actual = (native["model_providers"] as JsonObject)[
                providerId
              ] as JsonObject;
              expect(actual).toMatchObject(provider);
              expect(actual["http_headers"] ?? {}).toEqual(
                provider.http_headers ?? {},
              );
              const preflight = await readFile(
                environment["CODEX_SECURITY_CONFIG_PATH"]!,
                "utf8",
              );
              const persistent = await readFile(
                join(sharedHome, "config.toml"),
                "utf8",
              );
              expect(preflight).not.toContain("shell-value-");
              expect(persistent).not.toContain("model_providers");
              for (const text of [persistent, preflight]) {
                expect(text).not.toContain("synthetic-key-");
                expect(text).not.toContain("synthetic-header-");
              }
              throw new Error("provider snapshot checked");
            }),
        },
      );
      if (index === 1) await ready[0].promise;
      if (fileProfile)
        expect(
          await client.preflight(repository, { mode: "deep" }),
        ).toMatchObject({ model: "gpt-5.6-terra", modelProvider: providerId });
      await expect(client.run(repository, { mode: "deep" })).rejects.toThrow(
        "provider snapshot checked",
      );
    }
    const outcomes = await Promise.allSettled([
      run(0, first).finally(ready[0].resolve),
      run(1, second).finally(ready[1].resolve),
    ]);
    for (const outcome of outcomes)
      if (outcome.status === "rejected") throw outcome.reason;
    for (const path of parentProfiles) expect(existsSync(path)).toBe(false);
    expect(snapshots).toHaveLength(2);
    expect(snapshots[0]).not.toBe(snapshots[1]);
    for (const path of snapshots) expect(existsSync(dirname(path))).toBe(false);
    expect(existsSync(sharedHome)).toBe(true);
  },
);

const accountAndProviderKeys = [
  "OPENAI_API_KEY",
  "CODEX_API_KEY",
  "OPENROUTER_API_KEY",
  "FIREWORKS_API_KEY",
  "CHEAPER_INFERENCE_API_KEY",
];
const customKey = "SYNTHETIC_CUSTOM_API_KEY";
const customHeader =
  process.platform === "win32"
    ? "synthetic_custom_header"
    : "SYNTHETIC_CUSTOM_HEADER";
type ProviderScenario =
  "primary" | "header" | "competing" | "missing" | "inline";
const providerCases: [
  mode: "standard" | "deep",
  providerId: string,
  key: string,
  scenario: ProviderScenario,
  header?: string,
][] = [
  ["deep", "gateway", customKey, "primary"],
  ["standard", "gateway", "OPENAI_API_KEY", "primary"],
  ["deep", "gateway", customKey, "header", "FIREWORKS_API_KEY"],
  ["standard", "gateway", customKey, "header", "CODEX_API_KEY"],
  ["deep", "gateway", customKey, "header", "OPENAI_API_KEY"],
  ["standard", "gateway", customKey, "missing"],
  ["standard", "openrouter", "OPENROUTER_API_KEY", "primary"],
  ["deep", "openrouter", customKey, "primary"],
  ["deep", "openrouter", customKey, "missing"],
  ["deep", "fireworks", "FIREWORKS_API_KEY", "primary"],
  ["deep", "fireworks", customKey, "header", "FIREWORKS_API_KEY"],
  ["standard", "openrouter", "CODEX_API_KEY", "competing"],
  ["deep", "openrouter", "FIREWORKS_API_KEY", "competing"],
  ["deep", "synthetic.gateway", customKey, "inline", customHeader],
  ["deep", "synthetic.gateway", "CODEX_API_KEY", "inline", customHeader],
  ["deep", "openrouter", "OPENROUTER_API_KEY", "inline", customHeader],
  ["deep", "fireworks", "FIREWORKS_API_KEY", "inline", customHeader],
];

function credentialInputs(
  providerId: string,
  key: string,
  scenario: ProviderScenario,
  header?: string,
) {
  const competing = scenario === "competing";
  const missing = scenario === "missing";
  const inline = scenario === "inline";
  const gatewayHeader = providerId === "gateway" && header;
  const inactiveKey = gatewayHeader
    ? "CHEAPER_INFERENCE_API_KEY"
    : "SYNTHETIC_REQUIRED_KEY";
  const environment: Record<string, string> = {
    SYNTHETIC_UNUSED_KEY: "private-unused",
    CHEAPER_INFERENCE_API_KEY: "synthetic-retired-key",
  };
  if (inline) environment["OPENAI_API_KEY"] = "private-unrelated";
  if (gatewayHeader || competing || missing)
    for (const name of accountAndProviderKeys)
      environment[name] = "private-unrelated";
  const worker: Record<string, string> = {};
  if (!missing)
    worker[key] =
      providerId === "synthetic.gateway" ? " private-key " : "private-key";
  if (header) worker[header] = " private-header-key ";
  environment[inactiveKey] = "private-inactive";
  Object.assign(environment, worker);
  if (inline && providerId !== "synthetic.gateway")
    environment[key] = " private-key\n";
  if (header === "synthetic_custom_header") {
    // The declared spelling must win over a stale case alias on Windows.
    environment["SYNTHETIC_CUSTOM_HEADER"] = " private-stale-header ";
  }
  const parent: Record<string, string> = competing
    ? { OPENROUTER_API_KEY: "private-unrelated", ...worker }
    : worker;
  return { inactiveKey, environment, worker, parent };
}

for (const [mode, providerId, key, scenario, header] of providerCases)
  test(`${mode} ${scenario} credentials for ${providerId} with ${key}${header ? " and " + header : ""}`, async () => {
    const inline = scenario === "inline";
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const sourceHome = join(root, "source-home");
    const report = join(root, "environment.json");
    await mkdir(repository);
    await mkdir(sourceHome, { mode: 0o700 });
    const requests: ProviderRequest[] = [];
    using loopback = captureRequests(requests);
    const provider = {
      name: "Synthetic provider",
      wire_api: "responses",
      base_url: new URL("/gateway", loopback.url).href,
      env_key: key,
      ...(header === "OPENAI_API_KEY" ? { requires_openai_auth: true } : {}),
      ...(header
        ? {
            env_http_headers: {
              "X-Synthetic-Token": header,
              "X-Synthetic-Missing": "SYNTHETIC_UNSET_KEY",
              ...(providerId === "synthetic.gateway" && {
                "X-Synthetic-Primary": key,
              }),
            },
          }
        : {}),
    };
    const { inactiveKey, environment, worker, parent } = credentialInputs(
      providerId,
      key,
      scenario,
      header,
    );
    const config = {
      model: "synthetic-model",
      model_provider: providerId,
      model_providers: {
        [providerId]: provider,
        "required.gateway": { ...provider, env_key: inactiveKey },
      },
      features: { shell_tool: false, unified_exec: false },
    };
    const profile = join(sourceHome, "review.config.toml");
    if (!inline) await writeFile(profile, stringifyToml(config));

    let nativeProfile: string | undefined;
    let workerProfile: string | undefined;
    let workerDirectory: string | undefined;
    await using client = new TestClient(
      {
        pluginPath: await createPluginProbe(root, report),
        codexOverrides: inline ? config : { profile: "review" },
      },
      {
        environment: {
          CODEX_HOME: sourceHome,
          CODEX_SECURITY_STATE_DIR: join(root, "state"),
          ...environment,
        },
        repositoryRevision: async () => "deadbeef",
        runWorkbench: async (options, args, input) => {
          if (args[0] === "register-cli-scan")
            for (const name of providerId === "gateway" && header
              ? Object.keys(worker)
              : [key])
              expect(options.environment).not.toHaveProperty(name);
          return mockWorkbench(args, input);
        },
        createCodex: async (options) => {
          nativeProfile = options.nativeProfile;
          const env = options.env!;
          expect(options.apiKey).toBeUndefined();
          if (!inline) expect(env).toMatchObject(parent);
          expect(env).not.toHaveProperty(inactiveKey);
          for (const name of [...accountAndProviderKeys, key])
            expect(env[name]).toBe(parent[name]);
          const saved = await readProviderProfile(
            env["CODEX_HOME"]!,
            nativeProfile!,
          );
          expect(saved).toMatchObject({
            model_providers: { [providerId]: provider },
          });
          if (mode === "deep") {
            workerDirectory = dirname(
              env["CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH"]!,
            );
            workerProfile = (await workerRuntimeSettings(env)).nativeProfile;
            expect(workerProfile).toBeDefined();
            const workerSettings = await readProviderProfile(
              env["CODEX_HOME"]!,
              workerProfile!,
            );
            expect(workerSettings).toMatchObject({
              model_providers: { [providerId]: provider },
            });
            expect(workerSettings).not.toHaveProperty("mcp_servers");
          }
          for (const text of [
            await readFile(env["CODEX_SECURITY_CONFIG_PATH"]!, "utf8"),
            await readFile(join(env["CODEX_HOME"]!, "config.toml"), "utf8"),
            JSON.stringify([options.config, options.configOverrides]),
          ])
            expect(text).not.toContain("private-");
          // The local provider rejects the first request before any tool runs.
          // The read-only profile lets hosted runners read project instructions
          // without creating a nested filesystem sandbox.
          const native = await DEFAULT_DEPENDENCIES.createCodex({
            ...options,
            configOverrides: [
              ...(options.configOverrides ?? []),
              'default_permissions=":read-only"',
            ],
          });
          return {
            startThread(settings) {
              const thread = native.startThread(settings);
              return {
                id: null,
                async runStreamed(input, turn) {
                  // Drain through the native exit before removing the home on Windows.
                  const { events } = await thread.runStreamed(input, turn);
                  for await (const _event of events) {
                  }
                  throw new Error(
                    "Expected the provider to reject the request",
                  );
                },
              };
            },
          };
        },
      },
    );
    expect(await client.preflight(repository, { mode })).toMatchObject({
      authentication: { method: "api_key", source: key, verified: false },
      modelProvider: providerId,
    });
    if (providerId === "gateway" && scenario === "primary") {
      const request = { mode, auth: "chatgpt" as const };
      const guidance = `ChatGPT authentication cannot use the gateway provider's required ${key}`;
      await expect(client.preflight(repository, request)).rejects.toThrow(
        guidance,
      );
      await expect(client.run(repository, request)).rejects.toThrow(guidance);
      expect(nativeProfile).toBeUndefined();
    }
    if (scenario === "missing") {
      await expect(
        client.preflight(repository, { mode, auth: "api-key" }),
      ).rejects.toThrow(key);
      await expect(client.run(repository, { mode })).rejects.toThrow(key);
      expect(nativeProfile).toBeUndefined();
      return;
    }
    await expect(
      client.run(repository, { mode, outputDir: join(root, "scan") }),
    ).rejects.toThrow("Codex Exec exited with code 1");
    expect(requests).toEqual([
      {
        path: "/gateway/responses",
        authorization: `Bearer ${worker[key]!.trimEnd()}`,
        token: header ? worker[header]!.trim() : null,
      },
    ]);
    if (mode === "deep")
      expect(await Bun.file(report).json()).toEqual({
        nativeProfile: workerProfile,
        profileDirectory: workerDirectory,
        providerId,
        inherited: {
          SYNTHETIC_CUSTOM_API_KEY: null,
          SYNTHETIC_CUSTOM_HEADER: null,
          SYNTHETIC_REQUIRED_KEY: null,
          SYNTHETIC_UNUSED_KEY: null,
          CHEAPER_INFERENCE_API_KEY: null,
        },
        recovered: worker,
      });
    if (!inline)
      expect(await readFile(profile, "utf8")).toBe(stringifyToml(config));
  });

type ProviderRequest = {
  path: string;
  authorization: string | null;
  token: string | null;
};
function captureRequests(requests: ProviderRequest[]) {
  return Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const path = new URL(request.url).pathname;
      if (request.method !== "POST" || !path.endsWith("/responses"))
        return Response.json({});
      requests.push({
        path,
        authorization: request.headers.get("Authorization"),
        token: request.headers.get("X-Synthetic-Token"),
      });
      return Response.json(
        { error: { message: "Captured provider request" } },
        { status: 400 },
      );
    },
  });
}

test.each(["gateway", "openrouter"])(
  "planning and comparison use the selected %s credentials",
  async (id) => {
    const home = await temporaryDirectory();
    const repository = await temporaryDirectory();
    await writeFile(join(repository, "source.ts"), "export {};\n");
    const requests: ProviderRequest[] = [];
    using server = captureRequests(requests);
    const header = id === "gateway";
    const environment: NodeJS.ProcessEnv = {
      PATH: process.env["PATH"],
      SystemRoot: process.env["SystemRoot"],
      CODEX_HOME: home,
      CODEX_SECURITY_STATE_DIR: join(home, "state"),
      OPENAI_API_KEY: "synthetic-account",
      CODEX_API_KEY: "synthetic-provider",
    };
    const codexOverrides = {
      model: "gpt-test",
      model_catalog_json: modelCatalog,
      model_provider: id,
      [`model_providers.${id}`]: {
        name: "Synthetic provider",
        base_url: new URL("/gateway", server.url).href,
        wire_api: "responses",
        requires_openai_auth: false,
        ...(header
          ? { env_http_headers: { "X-Synthetic-Token": "CODEX_API_KEY" } }
          : { env_key: "CODEX_API_KEY" }),
      },
    };
    const options = {
      environment,
      config: { codexOverrides },
      workingDirectory: home,
    };
    const pair = {
      before: [{ occurrenceId: "before" }],
      after: [{ occurrenceId: "after" }],
    };
    const match = () => matchScanFindings(pair, options);
    const expected = {
      path: "/gateway/responses",
      authorization: header ? null : "Bearer synthetic-provider",
      token: header ? "synthetic-provider" : null,
    };
    const captured = "Captured provider request";
    await expect(planComponents(repository, options)).rejects.toThrow(captured);
    await expect(match()).rejects.toThrow(captured);
    expect(requests).toEqual([expected, expected]);

    requests.length = 0;
    delete environment["CODEX_API_KEY"];
    await expect(match()).rejects.toThrow(
      header ? captured : "Set CODEX_API_KEY",
    );
    expect(requests).toEqual(header ? [{ ...expected, token: null }] : []);
  },
);

const providerInheritance =
  "workers inherit the native provider and refine its endpoint through a private profile";
test(providerInheritance, async () => {
  // The worker executor reads its coordinator's environment.
  if (runTestInSubprocess(import.meta.path, providerInheritance)) return;
  const { CodexSdkWorkerExecutor } = await import(workerExecutorUrl);
  const home = await temporaryDirectory();
  const requests: ProviderRequest[] = [];
  using loopback = captureRequests(requests);
  const providers = (prefix: string) => ({
    "inherited.gateway": {
      name: "Inherited gateway",
      base_url: new URL(prefix, loopback.url).href,
      wire_api: "responses",
    },
  });
  await writeFile(
    join(home, "config.toml"),
    stringifyToml({
      model_provider: "inherited.gateway",
      model_providers: providers("/inherited"),
    }),
  );
  await writeFile(
    join(home, "synthetic.config.toml"),
    stringifyToml({
      model_providers: providers("/selected"),
    }),
  );
  const environment = {
    CODEX_HOME: home,
    CODEX_SECURITY_CONFIG_PATH: join(home, "snapshot.toml"),
    CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: join(home, "worker-snapshot.toml"),
  };
  Object.assign(process.env, environment, {
    CODEX_CLI_PATH: resolveCodexCommand({}).command,
    OPENAI_API_KEY: "synthetic-account-key",
    CODEX_API_KEY: "synthetic-account-key",
  });
  await writeFile(environment.CODEX_SECURITY_CONFIG_PATH, "");
  for (const worker_runtime of [{}, { native_profile: "synthetic" }]) {
    await writeFile(
      environment.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH,
      stringifyToml({ worker_runtime }),
    );
    const worker = new CodexSdkWorkerExecutor({
      model: "gpt-5.4",
      parentSandbox: { filesystemDenies: [] },
    });
    await expect(
      worker.compareFindings(
        "Synthetic request",
        home,
        AbortSignal.timeout(20_000),
        {
          type: "object",
          properties: {},
          required: [],
          additionalProperties: false,
        },
      ),
    ).rejects.toThrow("Captured provider request");
  }
  expect(requests.map((r) => r.path)).toEqual([
    "/inherited/responses",
    "/selected/responses",
  ]);
});

async function shellEnvironmentProbe(
  request: Request,
  index: number,
  outputs: string[],
) {
  const { input, tools } = await request.json();
  if (index % 2 === 1) {
    const command =
      process.platform === "win32"
        ? "cmd /c set | findstr synthetic-probe-"
        : "env | grep synthetic-probe-";
    const exec = tools.some(
      (tool: { name: string }) => tool.name === "exec_command",
    );
    return responseStream(index, [
      {
        type: "function_call",
        name: exec ? "exec_command" : "shell_command",
        call_id: `probe-${index}`,
        arguments: JSON.stringify(exec ? { cmd: command } : { command }),
      },
    ]);
  }
  outputs.push(
    JSON.stringify(
      input.findLast(
        (item: { call_id?: string }) => item.call_id === `probe-${index - 1}`,
      )?.output,
    ),
  );
}

test.skipIf(process.platform !== "win32")(
  "Windows launches keep the declared key and header across case collisions",
  () => {
    const config = {
      model_provider: "gateway",
      model_providers: {
        gateway: {
          env_key: "gateway_access",
          env_http_headers: { "X-Route": "Gateway_Route" },
        },
        peer: { env_key: "PEER_ACCESS" },
      },
    };
    const fresh = { gateway_access: "fresh", Gateway_Route: "current" };
    const stale = {
      GATEWAY_ACCESS: "old",
      GATEWAY_ROUTE: "old-route",
      Peer_Access: "inactive",
    };
    for (const env of [
      { ...fresh, ...stale },
      { ...stale, ...fresh },
    ])
      expect(scanHelperEnvironment(env, "auto", config)).toEqual(fresh);
    expect(
      scanHelperEnvironment(
        { ...stale, ...fresh, Gateway_Route: "" },
        "auto",
        config,
      ),
    ).toEqual({ ...fresh, Gateway_Route: "" });
    expect(() =>
      scanHelperEnvironment({ ...stale, gateway_access: "" }, "auto", config),
    ).toThrow("gateway_access");
  },
);

test.each(["host", "custom", "header-only"])(
  "fresh and resumed standard scans isolate %s credentials from tool shells",
  async (route) => {
    const custom = route === "custom";
    const explicit = route === "header-only";
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const outputDir = join(root, "scan");
    await mkdir(repository);
    const catalog = await Bun.file(modelCatalog).json();
    catalog.models[0].shell_type = "shell_command";
    const catalogPath = join(root, "models.json");
    await Bun.write(catalogPath, JSON.stringify(catalog));
    const headers: (string | null)[][] = [];
    const outputs: string[] = [];
    using server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        if (new URL(request.url).pathname !== "/v1/responses")
          return Response.json({});
        const index = headers.push([
          request.headers.get("x-codex-key"),
          request.headers.get("x-openai-key"),
          request.headers.get("authorization"),
        ]);
        const probe = await shellEnvironmentProbe(request, index, outputs);
        if (probe) return probe;
        // Interrupt the scan after the probe so its native thread can resume.
        return Response.json(
          { error: { message: "probe complete" } },
          { status: 400 },
        );
      },
    });
    let registration: JsonObject = {};
    const environment = {
      ...loopbackCodexEnvironment(root),
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
      CODEX_API_KEY: "synthetic-probe-codex",
      OPENAI_API_KEY: "synthetic-probe-openai",
      ...(custom &&
        process.platform === "win32" && {
          GATEWAY_ACCESS: "synthetic-probe-stale",
        }),
      gateway_access: "synthetic-probe-access",
      GATEWAY_ROUTE: "synthetic-probe-route",
      PEER_ACCESS: "synthetic-probe-peer",
      PEER_ROUTE: "synthetic-probe-peer-header",
      PRIVATE_VALUE: "synthetic-probe-private",
      PUBLIC_VALUE: "synthetic-probe-public",
    };
    const headerNames = {
      "X-Codex-Key": custom ? "GATEWAY_ROUTE" : "CODEX_API_KEY",
      ...(!explicit && { "X-OpenAI-Key": "OPENAI_API_KEY" }),
    };
    await using client = new TestClient(
      {
        pluginPath: PLUGIN_ROOT,
        codexOverrides: {
          model: "gpt-test",
          model_catalog_json: catalogPath,
          model_provider: "gateway",
          model_providers: {
            gateway: {
              name: "Gateway",
              base_url: new URL("/v1", server.url).href,
              requires_openai_auth: false,
              http_headers: { "x-codex-key": "fallback" },
              ...(custom && { env_key: "gateway_access" }),
              env_http_headers: headerNames,
            },
            peer: {
              name: "Peer",
              env_key: "PEER_ACCESS",
              env_http_headers: { route: "PEER_ROUTE" },
            },
          },
          shell_environment_policy: {
            inherit: "all",
            ignore_default_excludes: true,
            exclude: ["CODEX_API_KEY", "OPENAI_API_KEY", "PRIVATE_*"],
          },
        },
      },
      {
        environment,
        repositoryRevision: async () => "deadbeef",
        runWorkbench: async (_options, args, input) => {
          if (args[0] === "get-cli-scan-resume") return registration;
          const reply = mockWorkbench(args, input);
          if (args[0] === "register-cli-scan") {
            const { recipe } = JSON.parse(input!);
            const replay = await readFile(
              join(
                environment.CODEX_SECURITY_STATE_DIR,
                "codex-home",
                `${recipe.providerProfile.name}.config.json`,
              ),
              "utf8",
            );
            expect(
              JSON.parse(replay).model_providers.gateway.env_http_headers,
            ).toEqual(headerNames);
            expect(replay).not.toContain("synthetic-probe-");
            registration = { ...reply, recipe };
          }
          if (args[0] === "set-scan-thread")
            registration["threadId"] = args[args.indexOf("--thread-id") + 1]!;
          return reply;
        },
        createCodex: DEFAULT_DEPENDENCIES.createCodex,
      },
    );
    for (const resumeScanId of [undefined, "scan_example_001"]) {
      if (resumeScanId) {
        environment.CODEX_API_KEY += "-rotated";
        environment.gateway_access += "-rotated";
        environment.GATEWAY_ROUTE += "-rotated";
      }
      await expect(
        client.run(repository, {
          mode: "standard",
          outputDir,
          resumeScanId,
          auth: explicit ? "api-key" : "auto",
        }),
      ).rejects.toThrow("probe complete");
      const expected = [
        custom ? environment.GATEWAY_ROUTE : environment.CODEX_API_KEY,
        explicit ? null : environment.OPENAI_API_KEY,
        custom ? "Bearer " + environment.gateway_access : null,
      ];
      expect(headers.slice(resumeScanId ? 2 : 0)).toEqual([expected, expected]);
    }
    expect(outputs).toHaveLength(2);
    for (const output of outputs) {
      expect(output).toContain(environment.PUBLIC_VALUE);
      expect(output).not.toContain(environment.PRIVATE_VALUE);
      expect(output).not.toContain("synthetic-probe-codex");
      expect(output).not.toContain(environment.OPENAI_API_KEY);
      if (custom) {
        expect(output).not.toContain("synthetic-probe-access");
        expect(output).not.toContain("synthetic-probe-stale");
        expect(output).not.toContain("synthetic-probe-route");
      }
      expect(output).not.toContain("synthetic-probe-peer");
    }
  },
);

test("fresh and resumed discovery use native provider headers without OpenAI account auth", async () => {
  if (
    runTestInSubprocess(
      import.meta.path,
      "fresh and resumed discovery use native provider headers without OpenAI account auth",
    )
  )
    return;
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const home = join(root, "ambient");
  const state = join(root, "state");
  await mkdir(repository);
  await mkdir(home, { mode: 0o700 });
  await writeFile(
    join(home, "auth.json"),
    JSON.stringify({
      auth_mode: "apikey",
      OPENAI_API_KEY: "synthetic-ambient",
    }),
    { mode: 0o600 },
  );
  const catalog = await Bun.file(modelCatalog).json();
  catalog.models[0].shell_type = "shell_command";
  const catalogPath = join(root, "models.json");
  await Bun.write(catalogPath, JSON.stringify(catalog));
  const outputs: string[] = [];
  const inference: (string | null)[] = [];
  const modes: (string | null)[] = [];
  const sessions: (string | null)[] = [];
  const accountRequests: string[] = [];
  using server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const { pathname: path, searchParams } = new URL(request.url);
      const hasAccount =
        request.headers.has("authorization") ||
        request.headers.has("chatgpt-account-id");
      if (hasAccount) accountRequests.push(path);
      if (path !== "/v1/responses") return Response.json({});
      inference.push(request.headers.get("x-api-key"));
      sessions.push(request.headers.get("x-session"));
      modes.push(searchParams.get("mode"));
      return (
        (await shellEnvironmentProbe(request, inference.length, outputs)) ??
        responseStream(inference.length, "Done")
      );
    },
  });
  const managed = join(state, "codex-home");
  await mkdir(managed, { recursive: true, mode: 0o700 });
  await writeFile(
    join(managed, "config.toml"),
    stringifyToml({ chatgpt_base_url: new URL("/workspace", server.url).href }),
    { mode: 0o600 },
  );
  const { CodexSdkWorkerExecutor } = await import(workerExecutorUrl);
  const promptPath = join(repository, "prompt");
  await writeFile(promptPath, "Inspect the synthetic source.");
  const project = {
    profiles: {
      selected: {
        "model_providers.gateway": { query_params: { mode: "project" } },
      },
    },
  };
  await using client = new TestClient(
    {
      pluginPath: PLUGIN_ROOT,
      codexOverrides: resolveNativeConfig(project, {
        model: "gpt-test",
        model_catalog_json: catalogPath,
        shell_environment_policy: {
          inherit: "all",
          ignore_default_excludes: true,
          set: {
            AWS_SESSION_TOKEN: "synthetic-probe-secret-override",
            PUBLIC_MARKER: "synthetic-probe-public",
          },
        },
        profile: "selected",
        profiles: {
          selected: {
            model_provider: "gateway",
            model_providers: { gateway: { query_params: { mode: "cli" } } },
            chatgpt_base_url: new URL("/project", server.url).href,
          },
        },
        model_providers: {
          gateway: {
            name: "Gateway",
            base_url: new URL("/v1", server.url).href,
            wire_api: "responses",
            requires_openai_auth: false,
            env_http_headers: {
              "X-Api-Key": "CODEX_API_KEY",
              "X-Session": "AWS_SESSION_TOKEN",
            },
            supports_websockets: false,
          },
          unused: {
            name: "Unused",
            env_key: "SECOND_PROVIDER",
            env_http_headers: { "X-Other": "OPENAI_API_KEY" },
          },
        },
      }).codexOverrides,
    },
    {
      environment: {
        ...loopbackCodexEnvironment(home),
        CODEX_SECURITY_STATE_DIR: state,
        OPENAI_API_KEY: "synthetic-probe-secret-openai",
        CODEX_API_KEY: "synthetic-probe-secret-codex",
        AWS_SESSION_TOKEN: "synthetic-probe-secret-session",
        SECOND_PROVIDER: "synthetic-probe-secret-peer",
      },
      repositoryRevision: async () => "deadbeef",
      createCodex: async (options) => {
        expect(options.apiKey).toBeUndefined();
        expect(options.env).not.toHaveProperty("OPENAI_API_KEY");
        expect(options.config).not.toHaveProperty("chatgpt_base_url");
        const login = join(options.env!["CODEX_HOME"]!, "auth.json");
        expect(existsSync(login)).toBe(false);
        const stored = JSON.stringify({
          auth_mode: "chatgpt",
          tokens: { ...chatGptTokens, account_id: "synthetic-account" },
          last_refresh: new Date().toISOString(),
        });
        await writeFile(login, stored, { mode: 0o600 });
        Object.assign(process.env, options.env, {
          CODEX_CLI_PATH: resolveCodexCommand({}).command,
        });
        const snapshot = await workerRuntimeSettings(options.env!);
        expect(snapshot.environment).not.toHaveProperty("SECOND_PROVIDER");
        const profile = await readProviderProfile(
          options.env!["CODEX_HOME"]!,
          snapshot.nativeProfile!,
        );
        expect(JSON.stringify(profile)).not.toContain(
          "synthetic-probe-secret-codex",
        );
        const alias = Object.keys(snapshot.environment!).find(
          (name) =>
            snapshot.environment![name] === "synthetic-probe-secret-codex",
        )!;
        expect(profile).toMatchObject({
          shell_environment_policy: { set: { [alias]: "" } },
        });
        delete process.env[alias];
        process.env["SECOND_PROVIDER"] = "synthetic-probe-secret-ambient";
        const worker = new CodexSdkWorkerExecutor({
          model: "gpt-test",
          parentSandbox: { filesystemDenies: [] },
        });
        const run = (resumeThreadId?: string) =>
          worker.run({
            kind: "discovery",
            workingDirectory: repository,
            promptPath,
            subagents: 0,
            resumeThreadId,
            signal: AbortSignal.timeout(20_000),
          });
        const first = await run();
        expect(first.threadId).toBeTruthy();
        process.env[alias] = "synthetic-other";
        expect((await run(first.threadId)).threadId).toBe(first.threadId);
        expect(inference).toEqual(
          Array(4).fill("synthetic-probe-secret-codex"),
        );
        expect(sessions).toEqual(
          Array(4).fill("synthetic-probe-secret-session"),
        );
        expect(modes).toEqual(Array(4).fill("cli"));
        expect(outputs).toHaveLength(2);
        for (const output of outputs) {
          expect(output).toContain("synthetic-probe-public");
          expect(output).not.toContain("synthetic-probe-secret-");
        }
        expect(options.env).not.toHaveProperty("CODEX_API_KEY");
        expect(Object.values(options.env!)).not.toContain(
          "synthetic-probe-secret-openai",
        );
        expect(accountRequests.length).toBeGreaterThan(0);
        for (const path of accountRequests)
          expect(path).toStartWith("/workspace/");
        expect(await readFile(login, "utf8")).toBe(stored);
        throw new Error("discovery complete");
      },
    },
  );
  await expect(
    client.run(repository, { mode: "deep", outputDir: join(root, "scan") }),
  ).rejects.toThrow("discovery complete");
});

async function xaiDiscoveryProbe(
  repository: string,
  catalogPath: string,
  resume: boolean,
) {
  const undici = await import("undici/index.js");
  const fetch = mock(
    async (_url: URL, _options: { headers: HeadersInit; body: string }) =>
      new Response(
        'data: {"type":"response.completed","response":{"id":"synthetic","output":[]}}\n\n',
        { headers: { "content-type": "text/event-stream" } },
      ),
  );
  mock.module("undici/index.js", () => ({ ...undici, fetch }));
  const { CodexSdkWorkerExecutor } = await import(workerExecutorUrl);
  const promptPath = join(repository, "prompt");
  await writeFile(promptPath, "Inspect the synthetic source.");
  const catalog = JSON.parse(await readFile(modelCatalog, "utf8"));
  Object.assign(catalog.models[0], {
    slug: "grok-test",
    use_responses_lite: resume,
  });
  await writeFile(catalogPath, JSON.stringify(catalog));
  let threadId: string | undefined;
  return async (environment: Record<string, string>) => {
    const resumeThreadId = resume ? threadId : undefined;
    // Lite sends an incremental declaration on resume if the profile fails
    // to disable incremental_tools when the model catalog changes.
    if (resumeThreadId) {
      catalog.models[0].shell_type = "shell_command";
      await writeFile(catalogPath, JSON.stringify(catalog));
    }
    // The child must take the bypass and key from this scan's worker snapshot.
    Object.assign(process.env, environment, {
      CODEX_CLI_PATH: resolveCodexCommand({}).command,
      // A background marketplace fetch can outlive Codex and lock the fixture.
      GIT_ALLOW_PROTOCOL: "file",
      NO_PROXY: "coordinator.invalid",
      no_proxy: "coordinator.invalid",
      HTTP_PROXY: "http://127.0.0.1:1",
      http_proxy: "http://127.0.0.1:1",
      XAI_API_KEY: "coordinator-key",
      CODEX_SECURITY_XAI_ADAPTER_TOKEN: "another-scan-token",
    });
    const worker = new CodexSdkWorkerExecutor({
      model: "grok-test",
      parentSandbox: { filesystemDenies: [] },
    });
    const result = await worker.run({
      kind: "discovery",
      workingDirectory: repository,
      promptPath,
      subagents: 1,
      resumeThreadId,
      signal: AbortSignal.timeout(20_000),
    });
    expect(result.threadId).toBeTruthy();
    if (resumeThreadId) expect(result.threadId).toBe(resumeThreadId);
    threadId = result.threadId;
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, options] = fetch.mock.calls[0]!;
    expect(url.href).toBe("https://api.x.ai/v1/responses?version=preview");
    const headers = new Headers(options.headers);
    expect(headers.get("authorization")).toBe("Bearer synthetic-xai-key");
    expect(headers.has("x-codex-security-adapter-token")).toBe(false);
    expect(headers.get("x-synthetic")).toBe(workerHeader);
    const { tools } = JSON.parse(options.body);
    const hasTool = (name: string) =>
      tools.some(
        (tool: { type: string; name: string }) =>
          tool.type === "function" && tool.name.includes(name),
      );
    expect(hasTool("spawn_agent")).toBe(true);
    expect(hasTool("command")).toBe(Boolean(resumeThreadId));
    fetch.mockClear();
  };
}

const workerHeader = "synthetic-worker-header";

test.each([
  ["root", "openai", "rerun", "api-key"],
  ["profile", "openai", "resume", "api-key"],
  ["profile", "openai", "resume", "chatgpt"],
  ["profile", "openrouter", "rerun", "api-key"],
  ["root", "xai", "rerun", "api-key"],
  ["profile", "xai", "resume", "api-key"],
] as const)(
  "Deep workers inherit the %s %s endpoint across %s with %s auth",
  async (selection, provider, command, auth) => {
    if (
      provider === "xai" &&
      runTestInSubprocess(
        import.meta.path,
        `Deep workers inherit the ${selection} ${provider} endpoint across ${command} with ${auth} auth`,
      )
    )
      return;
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const scan = join(root, "scan");
    await mkdir(repository);
    await mkdir(scan, { mode: 0o700 });
    const catalogPath = join(root, "catalog.json");
    const probe =
      provider === "xai"
        ? await xaiDiscoveryProbe(repository, catalogPath, command === "resume")
        : undefined;
    const endpoint =
      provider === "xai"
        ? "https://api.x.ai/v1"
        : "https://endpoint.example.test/v1";
    const providerTable = {
      ...(probe
        ? { name: "xAI", env_key: "XAI_API_KEY" }
        : OPENROUTER_CODEX_PROVIDER),
      base_url: endpoint,
      query_params: { version: "preview" },
      ...(probe &&
        selection === "profile" && {
          "http_headers.X-Synthetic": workerHeader,
        }),
    };
    const overridden = "https://unused-provider.example.test/v1";
    const routing: JsonObject =
      provider === "openai"
        ? {
            openai_base_url: endpoint,
            chatgpt_base_url: "https://account.example.test",
            shell_environment_policy: { exclude: ["SYNTHETIC_PRIVATE_*"] },
            otel: { exporter: "none", log_user_prompt: false },
            ...(auth === "chatgpt"
              ? { "features.view_image": false }
              : { features: { view_image: false } }),
            ...(auth === "api-key" && {
              cli_auth_credentials_store: "ephemeral",
              forced_login_method: "api",
              forced_chatgpt_workspace_id: "synthetic-workspace",
            }),
          }
        : {
            ...(probe && {
              model_catalog_json: catalogPath,
              "model_providers.gateway": {
                name: "Synthetic",
                auth: { command: "synthetic-auth" },
              },
              ...(selection === "root"
                ? {
                    "model_providers.gateway.auth.env.HELPER_MODE":
                      "synthetic-mode",
                    "model_providers.xai.http_headers": {
                      "X-Synthetic": workerHeader,
                    },
                  }
                : {
                    "model_providers.gateway.auth": {
                      "env.HELPER_MODE": "synthetic-mode",
                    },
                    model_providers: {
                      xai: { http_headers: { "X-Synthetic": "unused" } },
                    },
                  }),
              "features.incremental_tools": true,
              features: { incremental_tools: true },
              "features ": { incremental_tools: true },
            }),
            model_provider: provider,
            ...(probe
              ? { "model_providers.xai": providerTable }
              : { model_providers: { [provider]: providerTable } }),
          };
    const environment = {
      CODEX_HOME: join(root, "ambient"),
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
      OpenAI_Api_Key: "synthetic-openai-key",
      CODEX_SECURITY_EMBEDDINGS_API_KEY: "synthetic-embedding-key",
      Codex_Security_Embeddings_Api_Key: "mixed-case-key",
      TENZAI_SERVICE_ACCOUNT_TOKEN: "synthetic-tenzai-token",
      Tenzai_Service_Account_Token: "mixed-case-token",
      HACKERONE_API_TOKEN: "synthetic-hackerone-token",
      HackerOne_Api_Username: "synthetic-identifier",
      OPENROUTER_API_KEY: "synthetic-openrouter-key",
      XAI_API_KEY: "synthetic-xai-key",
      NO_PROXY: "example.invalid",
    };
    await mkdir(environment.CODEX_HOME, { mode: 0o700 });
    if (auth === "chatgpt")
      await writeFile(
        join(environment.CODEX_HOME, "config.toml"),
        'cli_auth_credentials_store = "file"\nforced_chatgpt_workspace_id = "synthetic-ambient"',
      );
    await writeFile(
      join(environment.CODEX_HOME, "auth.json"),
      JSON.stringify({ auth_mode: "chatgpt", tokens: chatGptTokens }),
      { mode: 0o600 },
    );
    const { chatgpt_base_url, ...inference } = routing;
    let registration: JsonObject;
    const threadId = "11c6d280-0000-4400-8000-000000000001";
    const createSecurity = (config: CodexSecurityConfig) =>
      new TestClient(
        { ...config, pluginPath: PLUGIN_ROOT },
        {
          environment,
          runWorkbench: async (_options, args, input) => {
            if (args[0] === "get-cli-scan-resume") return registration;
            const reply = mockWorkbench(args, input);
            if (args[0] === "register-cli-scan")
              registration = {
                ...reply,
                threadId,
                recipe: JSON.parse(input!).recipe,
              };
            return reply;
          },
          repositoryRevision: async () => "deadbeef",
          createCodex: async (options) => {
            const worker = await workerRuntimeSettings(options.env!);
            const keys = Object.keys({ ...options.env, ...worker.environment });
            if (provider === "openai") {
              const key = "shell_environment_policy.set.EXPLICIT";
              expect(worker).toHaveProperty(
                `profileOverlay.${key}`,
                "synthetic-assignment",
              );
              if (options.nativeProfile) {
                const parent = await readProviderProfile(
                  options.env!["CODEX_HOME"]!,
                  options.nativeProfile,
                );
                expect(parent).toHaveProperty(key, "synthetic-assignment");
              } else {
                expect(options.config?.[key]).toBe("synthetic-assignment");
              }
              expect(keys).not.toContain("OpenAI_Api_Key");
              expect(options.apiKey).toBe(
                auth === "api-key" ? "synthetic-openai-key" : undefined,
              );
            }
            const inherited = keys.map((key) => key.toUpperCase());
            expect(inherited).not.toContain(
              "CODEX_SECURITY_EMBEDDINGS_API_KEY",
            );
            expect(inherited).not.toContain("TENZAI_SERVICE_ACCOUNT_TOKEN");
            expect(inherited).not.toContain("HACKERONE_API_TOKEN");
            expect(inherited).not.toContain("HACKERONE_API_USERNAME");
            const profile = worker.nativeProfile
              ? await readProviderProfile(
                  options.env!["CODEX_HOME"]!,
                  worker.nativeProfile,
                )
              : {};
            for (const config of [worker.config, options.config]) {
              const launched = { ...config, ...profile };
              expect(launched).toMatchObject(
                probe
                  ? {
                      model_provider: provider,
                      features: { incremental_tools: false },
                    }
                  : inference,
              );
              expect(launched["chatgpt_base_url"]).toBe(
                auth === "chatgpt" ? chatgpt_base_url : undefined,
              );
              if (auth === "chatgpt") {
                expect(launched["cli_auth_credentials_store"]).toBe("file");
                expect(launched).not.toHaveProperty(
                  "forced_chatgpt_workspace_id",
                );
              }
            }
            if (probe) {
              const token = options.env!["CODEX_SECURITY_XAI_ADAPTER_TOKEN"];
              expect(token).toBeTruthy();
              const flags = [
                worker.config,
                options.config,
                options.configOverrides,
              ];
              expect(JSON.stringify([flags, profile])).not.toContain(token!);
              expect(JSON.stringify(flags)).not.toContain(workerHeader);
              expect(JSON.stringify(flags)).not.toContain(overridden);
              expect(JSON.stringify(flags)).not.toContain("synthetic-mode");
              expect(profile).toMatchObject({
                shell_environment_policy: {
                  set: { CODEX_SECURITY_XAI_ADAPTER_TOKEN: "" },
                },
                model_providers: {
                  xai: { http_headers: { "X-Synthetic": workerHeader } },
                  gateway: { auth: { env: { HELPER_MODE: "synthetic-mode" } } },
                },
              });
              expect(options.configOverrides).toContain(
                "features.incremental_tools=false",
              );
              expect(options.env!["NO_PROXY"]).toBe(
                "example.invalid,127.0.0.1",
              );
              await probe(options.env!);
            }
            if (command === "resume")
              await writeSession(
                options.env!["CODEX_HOME"]!,
                threadId,
                {},
                { cwd: registration["scanDir"] as string },
              );
            throw new Error("worker snapshot ready");
          },
        },
      );
    await using client = createSecurity({
      codexOverrides: {
        ...(probe && { "model_providers.xai.base_url": overridden }),
        ...(auth === "chatgpt" && { forced_chatgpt_workspace_id: null }),
        ...(provider === "openai" && {
          "shell_environment_policy.set.EXPLICIT": "synthetic-assignment",
        }),
        ...(selection === "root"
          ? routing
          : {
              openai_base_url: "https://unused.example.test/v1",
              profile: "selected",
              profiles: { selected: routing },
            }),
      },
    });
    await expect(
      client.run(repository, { mode: "deep", outputDir: scan, auth }),
    ).rejects.toThrow("worker snapshot ready");
    const recipe = JSON.stringify(registration!["recipe"]);
    expect(recipe).not.toContain(endpoint);
    expect(recipe).not.toContain("SYNTHETIC_PRIVATE_*");
    expect(recipe).not.toContain("synthetic-assignment");
    expect(recipe).not.toContain("log_user_prompt");
    expect(recipe).not.toContain("synthetic-workspace");
    const { stdout } = await expectCliExit(
      2,
      ["scans", command, registration!["scanId"] as string, "--json"],
      {
        ...dependencies({
          currentDirectory: repository,
          environment,
          onWorkbench: () => registration,
        }),
        createSecurity: (config) => {
          if (auth === "chatgpt")
            expect(config.codexOverrides).not.toHaveProperty(
              "cli_auth_credentials_store",
            );
          return createSecurity(config);
        },
      },
    );
    expect(JSON.parse(stdout).message).toContain("worker snapshot ready");
    expect(environment.TENZAI_SERVICE_ACCOUNT_TOKEN).toBe(
      "synthetic-tenzai-token",
    );
    expect(environment.CODEX_SECURITY_EMBEDDINGS_API_KEY).toBe(
      "synthetic-embedding-key",
    );
  },
);

async function createPluginProbe(root: string, report: string) {
  const plugin = await copyCredentialTestPlugin(root);
  const probe = join(plugin, "environment-probe.mjs");
  await writeFile(
    probe,
    `import { writeFile } from "node:fs/promises";
import { createInterface } from "node:readline";
import { workerRuntimeSettings } from ${JSON.stringify(workerExecutorUrl)};
for await (const line of createInterface({ input: process.stdin })) {
  const request = JSON.parse(line);
  if (request.id === undefined) continue;
  let result = {};
  if (request.method === "initialize") {
    result = { protocolVersion: request.params.protocolVersion,
      capabilities: { tools: {} }, serverInfo: { name: "synthetic-environment", version: "1" } };
  } else if (request.method === "tools/list") {
    const settings = await workerRuntimeSettings(process.env);
    await writeFile(process.argv[2], JSON.stringify({
      inherited: Object.fromEntries([
        "SYNTHETIC_CUSTOM_API_KEY", "SYNTHETIC_CUSTOM_HEADER",
        "SYNTHETIC_REQUIRED_KEY", "SYNTHETIC_UNUSED_KEY", "CHEAPER_INFERENCE_API_KEY",
      ].map((name) => [name, process.env[name] ?? null])),
      nativeProfile: settings.nativeProfile,
      profileDirectory: settings.profileDirectory,
      providerId: settings.config.model_provider,
      recovered: settings.environment,
    }));
    result = { tools: [{ name: "synthetic_environment",
      description: "Synthetic provider environment probe",
      inputSchema: { type: "object", properties: {} } }] };
  }
  console.log(JSON.stringify({ jsonrpc: "2.0", id: request.id, result }));
  // Tool enumeration is the last request this fixture serves.
  if (request.method === "tools/list") break;
}
process.stdin.destroy();
`,
  );
  const manifestPath = join(plugin, ".mcp.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  const server = manifest.mcpServers["codex-security"];
  // Capture credentials from the process started with the registered allowlist.
  server.command = process.execPath;
  server.args = [probe, report];
  await writeFile(manifestPath, JSON.stringify(manifest));
  return plugin;
}
