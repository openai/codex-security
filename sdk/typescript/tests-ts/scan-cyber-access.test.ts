import { git } from "./git-fixture.js";
import { execFileSync } from "node:child_process";
import { mkdir, readdir, symlink, unlink, writeFile } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { afterEach, beforeEach, expect, mock, spyOn, test } from "bun:test";
import { DEFAULT_DEPENDENCIES, scanPreflightCodexConfig } from "../src/api.js";
import { resolveBundledCodexExecutable } from "../src/codex-sdk-environment.js";
import * as configuration from "../src/config.js";
import { planComponents } from "../src/component-plan.js";
import {
  resolveCodexProfile,
  structuredCodexConfig,
  type JsonObject,
} from "../src/config.js";
import { restoreProviderProfile } from "../src/provider-profile.js";
import { resolveScanCyberAccessProgram } from "../src/scan-cyber-access.js";
import * as runtime from "../src/runtime.js";
import { withProtectedExecutableRoots } from "../src/trusted-executable.js";
import catalogFixture from "./fixtures/native-skill-model-catalog.json" with { type: "json" };
import { copyCompletedScan } from "./plugin-root.js";
import { TestClient, mockWorkbench } from "./support/api-client.js";
import {
  codexFactory,
  completedCodex,
  completedEvents,
  preparedRuntime,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { rejecting } from "./support/errors.js";
import { jsonLines, parseJsonLines, writeJson } from "./support/json.js";
import { chatGptTokens } from "./support/chatgpt-credentials.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures("scan-cyber-");
const endpoint = "http://127.0.0.1:1";
const homeSettings = `chatgpt_base_url="${endpoint}"\nopenai_base_url="${endpoint}/v1"\n`;
const savedLogin = { auth_mode: "chatgpt", tokens: chatGptTokens };
const stored = { environment: { CODEX_API_KEY: "" } };
const model = (
  slug: string,
  cyber?: string[],
  daybreak_availability?: string,
) => ({
  ...catalogFixture.models[0]!,
  slug,
  available_access_programs: cyber && { cyber, daybreak_availability },
});
let home: string;
let catalog: string;
const homeFile = (name: string) => join(home, name);
const writeHomeConfig = (extra = "") =>
  writeFile(homeFile("config.toml"), homeSettings + extra);

beforeEach(async () => {
  home = await temporaryDirectory();
  catalog = homeFile("catalog.json");
  await writeJson(homeFile("auth.json"), savedLogin);
  await writeHomeConfig();
  await writeJson(catalog, {
    models: [
      catalogFixture.models[0]!,
      { ...model("standard", ["daybreak_red"]), priority: 10 },
      model("standard", ["daybreak_red", "standard"]),
      model("red", ["daybreak_red"]),
      { ...model("chatgpt-only", ["daybreak_red"]), supported_in_api: false },
      model("no-metadata"),
    ],
  });
});
afterEach(cleanup);

function keyEnvironment() {
  return {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([name]) =>
        /^(path|systemroot|comspec|temp|tmp|tmpdir)$/iu.test(name),
      ),
    ),
    HOME: home,
    USERPROFILE: home,
    CODEX_HOME: home,
    CODEX_API_KEY: "synthetic-scan-key",
    CODEX_SECURITY_STATE_DIR: homeFile("state"),
  };
}

type SelectorOptions = Pick<
  Parameters<typeof resolveScanCyberAccessProgram>[0],
  "command" | "environment" | "nativeProfile" | "onWarning"
>;
function select(
  model: string,
  config: JsonObject = {},
  options: Partial<SelectorOptions> = {},
) {
  return resolveScanCyberAccessProgram({
    cwd: home,
    command: { command: resolveBundledCodexExecutable() },
    ...options,
    environment: { ...keyEnvironment(), ...options.environment },
    model,
    config: resolveCodexProfile({
      model_catalog_json: catalog,
      cli_auth_credentials_store: "file",
      openai_base_url: endpoint + "/v1",
      chatgpt_base_url: endpoint,
      analytics: { enabled: false },
      ...config,
    }),
    signal: new AbortController().signal,
  });
}

async function scanFixture() {
  const root = await temporaryDirectory();
  const scanDir = join(root, "scan");
  await mkdir(scanDir, { mode: 0o700 });
  return {
    root,
    ...scanRuntimeDependencies(home, scanDir),
    environment: keyEnvironment(),
    resolveScanCyberAccessProgram,
  };
}

test("preflight resolves relative catalogs from the future scan directory", async () => {
  const repository = await temporaryDirectory();
  const { root, ...dependencies } = await scanFixture();
  await writeJson(join(root, "catalog.json"), catalogFixture);
  await using client = new TestClient(
    {
      codexOverrides: {
        model: "gpt-test",
        model_catalog_json: "../../catalog.json",
      },
    },
    dependencies,
  );
  const preview = await client.preflight(repository, {
    outputDir: join(root, "missing", "output"),
    requireDaybreak: true,
  });
  expect(preview.cyberAccess?.program).toBe("daybreak_blue");
  expect(await readdir(root)).not.toContain("missing");
});

test("online preflight checks the API-key catalog without registration or inference", async () => {
  const { root, ...dependencies } = await scanFixture();
  const repository = join(root, "repo");
  await mkdir(repository);
  const outputDir = join(root, "existing");
  await mkdir(outputDir);
  const sentinel = join(outputDir, "keep.txt");
  await writeFile(sentinel, "preserve");
  const runWorkbench = mock(rejecting("unexpected registration"));
  const onWarning = mock();
  await using client = new TestClient(
    {
      codexOverrides: {
        model: "gpt-test",
        model_catalog_json: catalog,
        approval_policy: "on-failure",
      },
    },
    { ...dependencies, runWorkbench },
  );
  const preview = await client.preflight(repository, {
    auth: "api-key",
    outputDir,
    archiveExisting: true,
    checkCyberAccess: true,
    onWarning,
  });
  expect(onWarning).toHaveBeenCalledTimes(1);
  expect(onWarning).toHaveBeenCalledWith(
    expect.stringContaining("approval_policy"),
  );
  expect(preview.authentication.method).toBe("api_key");
  expect(preview.cyberAccess).toEqual({
    model: "gpt-test",
    program: "daybreak_blue",
    status: "advertised",
    source: "automatic",
  });
  expect(JSON.stringify(preview)).not.toContain("synthetic-scan-key");
  expect(await Bun.file(sentinel).text()).toBe("preserve");
  expect(runWorkbench).not.toHaveBeenCalled();
});

test.each([
  ["standard", "advertised", "Standard"],
  ["no-metadata", "unverified", "Could not verify"],
  ["gpt-test", "disabled", "Daybreak is disabled"],
] as const)(
  "required scans stop before registration for %s",
  async (slug, status, reason) => {
    const repository = await temporaryDirectory();
    const { root, ...dependencies } = await scanFixture();
    const runWorkbench = mock(rejecting("unexpected registration"));
    await using client = new TestClient(
      {
        codexOverrides: {
          model: slug,
          model_catalog_json: catalog,
          ...(status === "disabled" && { daybreak: false }),
        },
      },
      { ...dependencies, runWorkbench },
    );
    const preview = await client.preflight(repository, {
      checkCyberAccess: true,
    });
    expect(preview.cyberAccess).toMatchObject({ program: "standard", status });
    const onWarning = mock();
    await expect(
      client.run(repository, { requireDaybreak: true, onWarning }),
    ).rejects.toThrow(reason);
    expect(runWorkbench).not.toHaveBeenCalled();
    expect(onWarning).not.toHaveBeenCalledWith(
      expect.stringContaining("Requesting Standard"),
    );
  },
);

test.each([
  ["enrollment_required", undefined],
  ["unavailable_for_model", "daybreak_red"],
] as const)(
  "a listed program cannot override %s",
  async (availability, cyberAccessProgram) => {
    const repository = await temporaryDirectory();
    const { root, ...dependencies } = await scanFixture();
    await writeJson(catalog, {
      models: [
        model(
          "listed",
          ["standard", "daybreak_blue", "daybreak_red"],
          availability,
        ),
      ],
    });
    await using client = new TestClient(
      { codexOverrides: { model: "listed", model_catalog_json: catalog } },
      dependencies,
    );
    const preview = await client.preflight(repository, {
      checkCyberAccess: true,
      cyberAccessProgram,
    });
    expect(preview.cyberAccess).toMatchObject({
      status: "unavailable",
      program: cyberAccessProgram ?? "daybreak_blue",
    });
    await expect(
      client.preflight(repository, {
        requireDaybreak: true,
        cyberAccessProgram,
      }),
    ).rejects.toThrow("is unavailable");
  },
);

test("required preflight checks the exact explicit program and never selects Red automatically", async () => {
  const repository = await temporaryDirectory();
  const { root, ...dependencies } = await scanFixture();
  await using client = new TestClient(
    {
      codexOverrides: { model: "red", model_catalog_json: catalog },
    },
    dependencies,
  );
  await expect(
    client.preflight(repository, { requireDaybreak: true }),
  ).rejects.toThrow("requires Daybreak Red");
  await expect(
    client.preflight(repository, {
      requireDaybreak: true,
      cyberAccessProgram: "daybreak_blue",
    }),
  ).rejects.toThrow("daybreak_blue is unavailable");
  const preview = await client.preflight(repository, {
    requireDaybreak: true,
    cyberAccessProgram: "daybreak_red",
  });
  expect(preview.cyberAccess).toMatchObject({
    source: "explicit",
    status: "advertised",
    program: "daybreak_red",
  });
  await expect(
    client.run(repository, {
      requireDaybreak: true,
      cyberAccessProgram: "standard",
    }),
  ).rejects.toThrow("incompatible with Standard");
});

test("bundled scans use available model programs even with remote discovery disabled", async () => {
  const offline = {
    features: { api_key_model_discovery: false },
    model_catalog_json: "catalog.json",
  };
  expect(await select("gpt-test", offline)).toBe("daybreak_blue");
  expect(await select("standard", offline)).toBe("standard");
  await expect(select("red", offline)).rejects.toThrow(
    "--cyber-access-program daybreak_red",
  );
  const onWarning = mock();
  for (const model of ["chatgpt-only", "no-metadata", "absent"]) {
    expect(await select(model, offline, { onWarning })).toBe("standard");
    expect(onWarning).toHaveBeenLastCalledWith(expect.stringContaining(model));
  }
  expect(onWarning).toHaveBeenCalledTimes(3);
  await expect(select("chatgpt-only", offline, stored)).rejects.toThrow(
    "requires Daybreak Red",
  );
  expect(
    await select("gpt-test", { ...offline, model_catalog_json: null }),
  ).toBe("standard");
  await expect(
    select("gpt-test", { model_catalog_json: "missing.json" }),
  ).rejects.toThrow(/os error 2|ENOENT/i);
});

test("the API-key forwarding gate is scoped to the selected credentials", async () => {
  const disabled = { "features.api_key_cyber_access_programs": false };
  for (const model of ["gpt-test", "red"])
    await expect(select(model, disabled)).rejects.toThrow(
      "features.api_key_cyber_access_programs",
    );
  expect(await select("gpt-test", disabled, stored)).toBe("daybreak_blue");
  expect(
    await select("gpt-test", {
      features: { api_key_cyber_access_programs: true },
      ...disabled,
    }),
  ).toBe("daybreak_blue");
});

test("native catalog routing follows the scan's selected identity", async () => {
  const route = {
    model_catalog_json: null,
    "model_providers.openai.model_catalog_url": endpoint + "/private-catalog",
  };
  const onWarning = mock();
  expect(await select("red", route, { ...stored, onWarning })).toBe("standard");
  expect(onWarning).toHaveBeenCalledTimes(1);
  const warning = onWarning.mock.calls[0]![0];
  expect(warning).toContain("Standard");
  expect(warning).not.toContain("private-catalog");

  await writeHomeConfig(`model_catalog_json=${JSON.stringify(catalog)}\n`);
  for (const credentials of [stored, {}])
    expect(await select("gpt-test", route, credentials)).toBe("daybreak_blue");
  expect(await select("chatgpt-only", route)).toBe("standard");
  expect(await Bun.file(homeFile("auth.json")).json()).toEqual(savedLogin);
  await writeJson(homeFile("auth.json"), {
    auth_mode: "apikey",
    OPENAI_API_KEY: "synthetic-stored-key",
  });
  await expect(select("red", route, stored)).rejects.toThrow(
    "requires Daybreak Red",
  );
});

test("stored login keeps private endpoints off catalog probe arguments", async () => {
  using spawn = spyOn(await import("node:child_process"), "spawn");
  const route = { openai_base_url: endpoint + "/v1?token=synthetic-secret" };
  const options = { ...stored, onWarning: mock() };
  expect(
    await select("gpt-test", { ...route, model_catalog_json: null }, options),
  ).toBe("standard");
  expect(options.onWarning).toHaveBeenCalledTimes(1);
  expect(await select("gpt-test", route, options)).toBe("daybreak_blue");
  const args = JSON.stringify(spawn.mock.calls.map((call) => call[1]));
  expect(args).toContain("app-server");
  expect(args).not.toContain("synthetic-secret");
});

test.each([false, true])(
  "keeps the project catalog private (inherited: %p)",
  async (inherited) => {
    const route = "https://chatgpt.com/custom/models";
    if (inherited)
      await writeHomeConfig(
        `[model_providers.openai]\nmodel_catalog_url="${route}"\n`,
      );
    // Substitute a local catalog at the file boundary. Native app-server still
    // authenticates, filters API models and resolves duplicate priorities.
    const write = configuration.writeCodexConfig;
    using probe = spyOn(configuration, "writeCodexConfig").mockImplementation(
      async (path, config) => {
        expect(dirname(path)).not.toBe(home);
        expect(config).toMatchObject({
          cli_auth_credentials_store: "ephemeral",
          model_providers: { openai: { model_catalog_url: route } },
        });
        expect(JSON.stringify(config)).not.toContain("synthetic-scan-key");
        await write(path, { ...config, model_catalog_json: catalog });
      },
    );
    const config: JsonObject = {
      model_catalog_json: null,
      model_providers: {
        openai: inherited ? {} : { model_catalog_url: route },
      },
    };
    const program = await select("gpt-test", config, {
      nativeProfile: inherited,
      environment: { OPENAI_API_KEY: "unused-ambient-key" },
    });
    expect(program).toBe("daybreak_blue");
    expect(probe).toHaveBeenCalledTimes(1);
    expect(await Bun.file(homeFile("auth.json")).json()).toEqual(savedLogin);
  },
);

function workspacePolicyEndpoints(
  workspaceDisablesDaybreak: boolean,
  disabledFeature = "cli_daybreak",
) {
  const account = "synthetic-workspace";
  const claims = Buffer.from(
    JSON.stringify({
      sub: "synthetic-user",
      "https://api.openai.com/auth": {
        chatgpt_user_id: "synthetic-user",
        chatgpt_account_id: account,
        chatgpt_plan_type: "enterprise",
      },
    }),
  ).toString("base64url");
  const login = {
    auth_mode: "chatgpt",
    last_refresh: new Date().toISOString(),
    tokens: {
      ...chatGptTokens,
      account_id: account,
      id_token: `eyJhbGciOiJub25lIn0.${claims}.c2ln`,
    },
  };
  const bundle = "/backend-api/wham/config/bundle";
  const projectBundle = "/project/api/codex/config/bundle";
  const inference = "/project/v1/responses";
  const requests: { path: string; headers: Headers }[] = [];
  const programs: unknown[] = [];
  const tools = new Set<string>();
  const policy = {
    id: "managed",
    name: "Disabled Daybreak",
    contents: `[features]\n${disabledFeature}=false\n`,
  };
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const path = new URL(request.url).pathname;
      requests.push({ path, headers: new Headers(request.headers) });
      if (path === bundle || path === projectBundle) {
        const disabled =
          path === bundle
            ? workspaceDisablesDaybreak
            : !workspaceDisablesDaybreak;
        return Response.json({
          requirements_toml: { enterprise_managed: disabled ? [policy] : [] },
        });
      }
      if (path !== inference) return new Response(null, { status: 404 });
      if (request.method !== "POST") return new Response(null, { status: 426 });
      const body = await request.json();
      programs.push(body.access_programs?.cyber);
      for (const { name } of body.tools ?? []) tools.add(name);
      return Response.json(
        { error: { message: "synthetic inference" } },
        { status: 400 },
      );
    },
  });
  const { origin } = server.url;
  const projectRoutes = {
    chatgpt_base_url: origin + "/project",
    openai_base_url: origin + "/project/v1",
  };

  return {
    server,
    projectRoutes,
    requests,
    programs,
    tools,
    bundle,
    projectBundle,
    login,
    async saveLogin(environment: NodeJS.ProcessEnv) {
      const managed =
        await runtime.prepareCodexSecurityCredentialHome(environment);
      const saved = JSON.stringify(login);
      await writeFile(
        join(managed, "config.toml"),
        `chatgpt_base_url="${origin}/backend-api"\n`,
        { mode: 0o600 },
      );
      await writeFile(join(managed, "auth.json"), saved, { mode: 0o600 });
      return { managed, saved };
    },
    checkAuthorization() {
      // Optional requests must not change the CI shard comparison's assertion count.
      const misrouted = requests.find(({ path, headers }) =>
        path === bundle
          ? headers.get("authorization") !==
              `Bearer ${chatGptTokens.access_token}` ||
            headers.get("chatgpt-account-id") !== account
          : path.startsWith("/project/") &&
            headers.get("authorization") !== "Bearer synthetic-scan-key",
      );
      expect(misrouted?.path).toBeUndefined();
    },
  };
}

test.each(["cli_daybreak", "api_key_cyber_access_programs"])(
  "component planning honors the dedicated workspace's disabled %s",
  async (feature) => {
    const endpoints = workspacePolicyEndpoints(true, feature);
    const { projectRoutes, requests, programs, bundle } = endpoints;
    using _server = endpoints.server;
    const repository = await temporaryDirectory();
    git(repository, "init", "-q");
    await writeFile(join(repository, "source.ts"), "export {};\n");
    const environment = keyEnvironment();
    const { managed, saved } = await endpoints.saveLogin(environment);
    const disabled = feature === "api_key_cyber_access_programs";
    if (disabled) await unlink(homeFile("auth.json"));
    const plan = planComponents(repository, {
      auth: disabled ? "api-key" : "auto",
      config: {
        codexOverrides: {
          ...projectRoutes,
          model: "gpt-test",
          model_catalog_json: catalog,
        },
      },
      environment,
    });
    await expect(plan).rejects.toThrow(
      disabled
        ? "features.api_key_cyber_access_programs"
        : "synthetic inference",
    );
    expect(requests.map(({ path }) => path)).toContain(bundle);
    expect(programs).toEqual(disabled ? [] : ["standard"]);
    expect(endpoints.tools).not.toContain("view_image");
    expect(await Bun.file(join(managed, "auth.json")).text()).toBe(saved);
    endpoints.checkAuthorization();
  },
);

test("component planning keeps an ambient catalog login separate from the scan workspace", async () => {
  const endpoints = workspacePolicyEndpoints(true);
  const { projectRoutes, requests, programs, bundle, login } = endpoints;
  using server = endpoints.server;
  const { origin } = server.url;
  await writeFile(
    homeFile("config.toml"),
    `chatgpt_base_url="${origin}/backend-api"\nopenai_base_url="${origin}/v1"\n[features]\nplugins=true\n`,
  );
  expect(await select("gpt-test", { chatgpt_base_url: origin }, stored)).toBe(
    "daybreak_blue",
  );
  const saved = JSON.stringify(login);
  await writeFile(homeFile("auth.json"), saved, { mode: 0o600 });
  expect(await select("gpt-test", projectRoutes)).toBe("standard");
  expect(requests.map(({ path }) => path)).toContain(bundle);
  expect(
    requests.some(
      ({ path }) => path.startsWith("/project") || path.includes("/plugins/"),
    ),
  ).toBe(false);
  requests.length = 0;
  const repository = await temporaryDirectory();
  git(repository, "init", "-q");
  await writeFile(join(repository, "source.ts"), "export {};\n");
  await expect(
    planComponents(repository, {
      auth: "api-key",
      config: {
        codexOverrides: {
          model: "gpt-test",
          model_catalog_json: catalog,
          ...projectRoutes,
          model_providers: {
            extra: { name: "Synthetic", wire_api: "responses" },
          },
        },
      },
      environment: keyEnvironment(),
    }),
  ).rejects.toThrow("synthetic inference");
  expect(requests.map(({ path }) => path)).not.toContain(bundle);
  expect(programs).toEqual(["daybreak_blue"]);
  expect(endpoints.tools).not.toContain("view_image");
  endpoints.checkAuthorization();
  expect(await Bun.file(homeFile("auth.json")).text()).toBe(saved);
});

test.each(["standard", "daybreak_blue"] as const)(
  "the first project-key turn requests %s under the dedicated login's policy",
  async (program) => {
    const endpoints = workspacePolicyEndpoints(program === "standard");
    const { projectRoutes, requests, programs, bundle, projectBundle, login } =
      endpoints;
    using server = endpoints.server;
    const { origin } = server.url;
    const repository = await temporaryDirectory();
    await writeFile(
      homeFile("config.toml"),
      `chatgpt_base_url="${origin}/ambient"\n`,
    );
    await writeJson(homeFile("auth.json"), {
      ...login,
      tokens: { ...login.tokens, access_token: "synthetic-ambient-token" },
    });
    const environment = {
      ...keyEnvironment(),
      GIT_ALLOW_PROTOCOL: "file",
      HTTPS_PROXY: endpoint,
      NO_PROXY: "127.0.0.1",
    };
    const { managed, saved } = await endpoints.saveLogin(environment);
    const policyCache = join(managed, "cloud-config-bundle-cache.json");
    let beforeTurn = requests.length;
    await using client = new TestClient(
      {
        codexOverrides: {
          ...projectRoutes,
          "chatgpt_base_url ": projectRoutes.chatgpt_base_url,
          model: "gpt-test",
          model_catalog_json: catalog,
        },
      },
      {
        environment,
        createCodex: DEFAULT_DEPENDENCIES.createCodex,
        resolveScanCyberAccessProgram,
        repositoryRevision: async () => "deadbeef",
        runWorkbench: async (_, args, input) => {
          if (args[0] === "register-cli-scan") {
            // Force exec to fetch policy again after discovery chose a program.
            await unlink(policyCache);
            beforeTurn = requests.length;
          }
          return mockWorkbench(args, input);
        },
      },
    );
    await expect(client.run(repository, { auth: "api-key" })).rejects.toThrow(
      "synthetic inference",
    );
    const turnRoutes = requests.slice(beforeTurn).map(({ path }) => path);
    expect(turnRoutes).toContain(bundle);
    expect(turnRoutes).not.toContain(projectBundle);
    expect(programs).toEqual([program]);
    expect(requests.some(({ path }) => path.startsWith("/ambient/"))).toBe(
      false,
    );
    expect(await Bun.file(join(managed, "auth.json")).text()).toBe(saved);

    endpoints.checkAuthorization();
  },
);

test("explicit opt-outs request Standard even for a Red-only model", async () => {
  const flag = { "features.cli_daybreak": false };
  for (const spelling of [
    flag,
    { "features.cli_daybreak ": false },
    { features: { "cli_daybreak ": false } },
    { " features": { cli_daybreak: false } },
  ] as JsonObject[]) {
    expect(resolveCodexProfile(spelling)).toEqual({
      features: { cli_daybreak: false },
    });
  }
  for (const credentials of [stored, {}]) {
    expect(await select("red", { daybreak: false }, credentials)).toBe(
      "standard",
    );
    expect(
      await select("red", scanPreflightCodexConfig(flag), credentials),
    ).toBe("standard");
  }
  await expect(
    select("red", {
      daybreak: false,
      "features.api_key_cyber_access_programs": false,
    }),
  ).rejects.toThrow("Cannot request Standard");
});

test("explicit opt-in, federation and custom launchers bypass discovery", async () => {
  expect(await select("red", { daybreak: true })).toBeUndefined();
  expect(await select("red", { model_provider: "custom" })).toBeUndefined();
  const bundled = resolveBundledCodexExecutable();
  const bypass: Partial<SelectorOptions>[] = [
    { environment: { OPENAI_FEDERATION_RULE_ID: "workload" } },
    { environment: { OPENAI_IDENTITY_TOKEN_FILE: "workload" } },
    { command: { command: "nonexistent-catalog-launcher" } },
    { command: { command: bundled, args: ["--invalid-for-codex"] } },
  ];
  for (const options of bypass)
    expect(await select("red", {}, options)).toBeUndefined();
});

test.each(["leaf", "table"])(
  "reruns retain the private %s catalog route and profile opt-out",
  async (kind) => {
    const repository = await temporaryDirectory();
    const url = "https://chatgpt.com/example/models";
    let codexOverrides: JsonObject = {
      model: "red",
      model_catalog_json: catalog,
      features: { cli_daybreak: true },
      "model_providers.openai": {
        model_catalog_url: "https://chatgpt.com/previous/models",
      },
      profile: "selected",
      profiles: {
        selected: {
          "features.cli_daybreak": false,
          ...(kind === "leaf"
            ? { "model_providers.openai.model_catalog_url": url }
            : { "model_providers.openai": { model_catalog_url: url } }),
        },
      },
    };
    for (const pass of ["initial", "rerun"]) {
      const { root, ...dependencies } = await scanFixture();
      const workbench = mock(mockWorkbench);
      await using client = new TestClient(
        { codexOverrides },
        {
          ...dependencies,
          createCodex: completedCodex(root),
          runWorkbench: async (_, args, input) => workbench(args, input),
        },
      );
      const result = await client.run(repository);
      expect(result.requestedCyberAccessProgram, pass).toBe("standard");
      const registration = workbench.mock.calls.find(
        ([args]) => args[0] === "register-cli-scan",
      );
      expect(registration?.[1]).toBeString();
      const { recipe } = JSON.parse(registration![1]!);
      expect(recipe.requestedCyberAccessProgram).toBe("standard");
      expect(JSON.stringify(recipe)).not.toContain(url);
      expect(
        JSON.stringify(structuredCodexConfig(codexOverrides)),
      ).not.toContain(url);
      codexOverrides = await restoreProviderProfile(
        recipe.config,
        recipe.providerProfile,
        dependencies.environment,
      );
      expect(
        resolveCodexProfile(codexOverrides)["model_providers"],
      ).toMatchObject({ openai: { model_catalog_url: url } });
    }
  },
);

test("bulk catalog reads stay bound to bundled Codex when a source alias changes", async () => {
  const source = await temporaryDirectory();
  const alias = join(source, "bin");
  const bundled = resolveBundledCodexExecutable();
  await symlink(dirname(bundled), alias, "junction");
  const prepare = runtime.prepareOutputDir;
  using removeAlias = spyOn(runtime, "prepareOutputDir").mockImplementationOnce(
    async (...args) => {
      await unlink(alias);
      return prepare(...args);
    },
  );
  const program = await withProtectedExecutableRoots([source], () =>
    select(
      "gpt-test",
      {},
      { command: { command: join(alias, basename(bundled)) } },
    ),
  );
  expect(removeAlias).toHaveBeenCalled();
  expect(program).toBe("daybreak_blue");
});

test.each(["daybreak_blue", "standard"] as const)(
  "fresh and resumed workers use the workspace route and selected %s program",
  checkDirectWorkers,
);

async function checkDirectWorkers(program: "daybreak_blue" | "standard") {
  const repository = await temporaryDirectory();
  const { root, ...dependencies } = await scanFixture();
  const prompt = join(repository, "prompt.md");
  await writeFile(prompt, "Test scan.");
  const worker = join(import.meta.dir, "fixtures/stored-daybreak-workers.mjs");
  const executor = join(
    import.meta.dir,
    "../../../plugins/codex-security/mcp-app/src/deep-scan/executor.ts",
  );
  await using client = new TestClient(
    {
      codexOverrides: {
        model: "gpt-test",
        model_catalog_json: catalog,
        "chatgpt_base_url ": endpoint,
        ...(program === "standard"
          ? {
              "daybreak ": false,
              " features": { api_key_model_discovery: false },
            }
          : { "features.api_key_model_discovery": false }),
        model_provider: null,
      },
    },
    {
      ...dependencies,
      createCodex: codexFactory(rejecting("Unexpected parent turn")),
      prepareRuntime: async () => ({
        ...preparedRuntime(home),
        environment: dependencies.environment,
        configPath: join(home, "scan.toml"),
      }),
      canRunDirectDeepScan: () => true,
      runDeepScan: async function* ({ codexOptions, preflightCommand }) {
        const output = execFileSync(
          process.execPath,
          [worker, executor, prompt, "--local-provider"],
          {
            cwd: repository,
            env: {
              ...codexOptions.env,
              CODEX_CLI_PATH: preflightCommand.command,
              CODEX_API_KEY: codexOptions.apiKey,
            },
            input:
              jsonLines([
                { kind: "discovery" },
                { kind: "discovery", resumePrevious: true },
              ]) + "\n",
            encoding: "utf8",
          },
        );
        const [server, fresh, resumed] = parseJsonLines(output);
        const expected = {
          workspaceUrl: new URL("/", server.baseUrl).href,
          program,
          daybreakFeatures: { api_key_model_discovery: false },
        };
        expect(fresh.threadId).toBeString();
        expect(fresh).toMatchObject({ ...expected, resumed: false });
        expect(resumed).toMatchObject({
          ...expected,
          resumed: true,
          threadId: fresh.threadId,
        });
        await copyCompletedScan(root, "deep");
        yield* completedEvents("coordinator");
      },
    },
  );
  const result = await client.run(repository, {
    mode: "deep",
    requireDaybreak: program === "daybreak_blue",
  });
  expect(result.requestedCyberAccessProgram).toBe(program);
}
