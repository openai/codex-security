import { parseJsonLines } from "./support/json.js";
import {
  mergedCodexConfig,
  EXTERNAL_CODEX_PROVIDERS,
  resolveCodexProfile,
  type JsonObject,
} from "../src/config.js";
import { nodeCommand } from "./support/shell.js";
import { existsSync } from "node:fs";
import { chmod, mkdir, readFile, stat, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";
import type { CodexOptions } from "@openai/codex-sdk";
import { afterEach, describe, expect, test, mock } from "bun:test";
import { parse as parseToml, stringify } from "smol-toml";
import { initialCredentialsAvailable } from "../src/api.js";
import { restoreProviderProfile } from "../src/provider-profile.js";
import { AuthenticationRequiredError } from "../src/errors.js";
import { setCodexSecurityCredentialLogout } from "../src/runtime.js";
import { copyCredentialTestPlugin } from "./plugin-root.js";
import { mockWorkbench, TestClient } from "./support/api-client.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { cleanup, temporaryDirectory } = createApiTestFixtures();
afterEach(cleanup);

const ambient = '{"auth_mode":"chatgpt"}\n';
const stopped = "Credentials observed";
const node = nodeCommand();

async function credentialFiles() {
  const root = await temporaryDirectory();
  const home = join(root, "model-home");
  const state = join(root, "state");
  const managed = join(state, "codex-home");
  await mkdir(home, { mode: 0o700 });
  const source = join(home, "auth.json");
  const credentials = join(managed, "auth.json");
  await writeFile(source, ambient, { mode: 0o600 });
  const environment = { CODEX_HOME: home, CODEX_SECURITY_STATE_DIR: state };
  return { root, home, source, managed, credentials, environment };
}

async function scanFixture() {
  const files = await credentialFiles();
  const repository = join(files.root, "repository");
  await mkdir(repository);
  const pluginPath = await copyCredentialTestPlugin(files.root);
  const dependencies = {
    environment: files.environment,
    resolvePluginPython: async () => "/managed/python",
    repositoryRevision: async () => "deadbeef",
  };
  return { ...files, repository, pluginPath, dependencies };
}

async function toml(file: string) {
  return parseToml(await readFile(file, "utf8"));
}

describe("CodexSecurity credentials", () => {
  const provider = "synthetic.provider";
  const base = {
    name: "Synthetic",
    base_url: "https://provider.example/v1",
    wire_api: "responses",
  };
  const original = {
    command: "./synthetic-auth",
    cwd: "helpers",
    args: ["token"],
    refresh_interval_ms: 1000,
  };
  const features = { shell_tool: false, unified_exec: false };
  const profileSettings = {
    features,
    service_tier: "fast",
    approval_policy: "on-request",
  };
  function inline(root: JsonObject, selected: JsonObject) {
    return {
      ...root,
      approval_policy: "never",
      profile: "review",
      profiles: {
        review: { model_provider: provider, ...profileSettings, ...selected },
      },
    };
  }
  const definition = {
    model_providers: { [provider]: { ...base, auth: original } },
  };
  const selection = { command: "./selected-auth", refresh_interval_ms: 2000 };
  const configs: [
    name: string,
    id: string,
    overrides: JsonObject,
    expectedAuth: JsonObject,
  ][] = [
    [
      "root, null optional fields",
      provider,
      {
        model_provider: provider,
        ...profileSettings,
        model_providers: {
          [provider]: {
            ...base,
            auth: { command: original.command, args: null, cwd: null },
          },
        },
      },
      { command: original.command, cwd: "." },
    ],
    ["inline selects root", provider, inline(definition, {}), original],
    ["inline definition", provider, inline({}, definition), original],
    [
      "inherited cwd",
      provider,
      inline(definition, {
        model_providers: { [provider]: { auth: selection } },
      }),
      { ...original, ...selection },
    ],
    [
      "overridden cwd",
      provider,
      inline(definition, {
        model_providers: { [provider]: { auth: { cwd: "selected-helpers" } } },
      }),
      { ...original, cwd: "selected-helpers" },
    ],
    ["file", provider, { profile: "review" }, original],
    ["file", "openrouter", { profile: "review" }, original],
    ["file", "fireworks", { profile: "review" }, original],
  ];
  test.each(configs)(
    "keeps %s command authentication private for %s",
    async (source, id, overrides, expectedAuth) => {
      const {
        repository,
        home,
        managed,
        pluginPath,
        dependencies,
        credentials,
      } = await scanFixture();
      const file = {
        ...profileSettings,
        model: "native-model",
        model_reasoning_effort: "high",
        model_reasoning_summary: "concise",
        experimental_compact_prompt_file: "compact.md",
        model_catalog_json: "models.json",
        agents: {
          reviewer: {
            config_file: "agents/reviewer.toml",
            description: "Synthetic reviewer",
          },
        },
        model_provider: id,
        model_providers: { [id]: { ...base, auth: original } },
      };
      if (source === "file") {
        await writeFile(join(home, "compact.md"), "Synthetic compact prompt.");
        await writeFile(join(home, "review.config.toml"), stringify(file));
      }
      const input = structuredClone(overrides);
      let recipe!: JsonObject;
      let captured!: CodexOptions & { nativeProfile?: string };
      await using client = new TestClient(
        { pluginPath, codexOverrides: input },
        {
          ...dependencies,
          environment: {
            ...dependencies.environment,
            CODEX_HOME: relative(process.cwd(), home),
            ...(source === "inline definition" ||
            source === "root, null optional fields"
              ? {}
              : {
                  OPENAI_API_KEY: "ambient-key",
                  CODEX_API_KEY: "another-ambient-key",
                }),
          },
          runWorkbench: async (_runtime, args, input) => {
            if (args[0] === "register-cli-scan")
              recipe = JSON.parse(input!).recipe;
            return mockWorkbench(args, input);
          },
          createCodex: (options) => {
            captured = options;
            throw new Error(stopped);
          },
        },
      );
      const preflight = await client.preflight(repository);
      expect(preflight.authentication).toEqual({
        method: "command",
        verified: false,
      });
      await expect(client.run(repository)).rejects.toThrow(stopped);
      expect(input).toEqual(overrides);
      expect(captured.apiKey).toBeUndefined();
      expect(captured.env).not.toHaveProperty("OPENAI_API_KEY");
      expect(captured.env).not.toHaveProperty("CODEX_API_KEY");
      expect(captured.env!["CODEX_HOME"]).toBe(managed);
      expect(existsSync(credentials)).toBe(false);
      expect(captured.config).toMatchObject({
        ...profileSettings,
        model_provider: id,
      });
      expect(captured.config).not.toHaveProperty("profile");
      expect(captured.config).not.toHaveProperty("profiles");
      const path = captured.env!["CODEX_SECURITY_CONFIG_PATH"]!;
      const projected = await toml(path);
      expect(resolveCodexProfile(projected as JsonObject)).toMatchObject({
        model_provider: id,
        features,
      });
      if (id === provider)
        expect(projected).not.toHaveProperty("model_providers");
      if (process.platform !== "win32")
        expect((await stat(path)).mode & 0o777).toBe(0o600);
      const persistent = await toml(join(managed, "config.toml"));
      for (const field of [
        "profile",
        "profiles",
        "model_providers",
        "model_provider",
      ])
        expect(persistent).not.toHaveProperty(field);
      expect(
        JSON.stringify([
          preflight,
          recipe,
          captured.config,
          projected,
          persistent,
        ]),
      ).not.toMatch(/synthetic-auth|selected-auth/);
      expect(JSON.stringify(captured.configOverrides)).not.toContain(
        "model_providers",
      );
      const auth = {
        ...expectedAuth,
        cwd: join(home, expectedAuth["cwd"] as string),
      };
      expect(
        await toml(join(managed, `${captured.nativeProfile}.config.toml`)),
      ).toEqual({ model_providers: { [id]: { ...base, auth } } });
      if (source === "file") {
        expect(preflight).toMatchObject({
          model: file.model,
          reasoningEffort: "high",
          modelProvider: id,
        });
        expect(captured.config).toMatchObject({
          model: file.model,
          model_reasoning_effort: "high",
          model_reasoning_summary: "concise",
          experimental_compact_prompt_file: join(home, "compact.md"),
          model_catalog_json: join(home, "models.json"),
          agents: {
            reviewer: {
              config_file: join(home, "agents/reviewer.toml"),
              description: "Synthetic reviewer",
            },
          },
        });
        const config = recipe["config"] as JsonObject;
        expect(config["profile"]).toBe("review");
        expect(
          resolveCodexProfile(
            await mergedCodexConfig({ codexOverrides: config }, home),
          )["model_providers"],
        ).toEqual(file.model_providers);
      }
    },
  );

  test("limits private settings to the native process and cleans up the preflight snapshot on close", async () => {
    const { repository, home, pluginPath, dependencies } = await scanFixture();
    const managed = join(
      home,
      "state",
      "plugins",
      "codex-security",
      "codex-home",
    );
    const projects = { [repository]: { trust_level: "trusted" } };
    const privateSettings = {
      mcp_servers: {
        private: {
          command: "echo",
          env: { PRIVATE_TOKEN: "private-mcp-secret" },
        },
      },
      shell_environment_policy: {
        set: { PRIVATE_TOKEN: "private-shell-secret" },
      },
    };
    const reasoning = {
      model_reasoning_summary: "detailed",
      show_raw_agent_reasoning: true,
    };
    let path!: string;
    let profilePath!: string;
    let recipe!: JsonObject;
    const environment = { CODEX_HOME: home };
    {
      let captured!: CodexOptions & { nativeProfile?: string };
      await using client = new TestClient(
        {
          pluginPath,
          codexOverrides: {
            approval_policy: "never",
            projects,
            ...privateSettings,
          },
        },
        {
          ...dependencies,
          environment,
          runWorkbench: async (_options, args, input) => {
            if (args[0] === "register-cli-scan")
              recipe = JSON.parse(input!).recipe;
            return mockWorkbench(args, input);
          },
          createCodex: (options) => {
            captured = options;
            throw new Error(stopped);
          },
        },
      );
      await expect(client.run(repository)).rejects.toThrow(stopped);
      expect(captured.env!["CODEX_HOME"]).toBe(managed);
      path = captured.env!["CODEX_SECURITY_CONFIG_PATH"]!;
      expect(relative(managed, path).startsWith("..")).toBe(true);
      expect(captured.config).toMatchObject({
        ...reasoning,
        default_permissions: "codex_security_scan",
        allow_login_shell: false,
        windows: { sandbox: "elevated" },
      });
      expect(captured.config).not.toHaveProperty("mcp_servers");
      expect(
        JSON.stringify([captured.config, captured.configOverrides]),
      ).not.toMatch(/private-(shell|mcp)-secret/u);
      profilePath = join(managed, `${captured.nativeProfile}.config.toml`);
      expect(await toml(profilePath)).toMatchObject(privateSettings);
      expect(JSON.stringify(recipe)).not.toContain("private-shell-secret");
      expect(
        await restoreProviderProfile(
          {},
          recipe["providerProfile"],
          environment,
        ),
      ).toMatchObject(privateSettings);
      if (process.platform !== "win32")
        expect((await stat(profilePath)).mode & 0o777).toBe(0o600);
      expect(captured.config).not.toHaveProperty("projects");
      expect(captured.config).not.toHaveProperty("permissions");
      const persistent = await toml(join(managed, "config.toml"));
      expect(persistent).toMatchObject({
        approval_policy: "never",
        permissions: {
          codex_security_scan: {
            filesystem: {
              ":root": "read",
              ":workspace_roots": "write",
              [managed]: { ".": "deny" },
            },
          },
        },
      });
      for (const key of Object.keys(reasoning))
        expect(persistent).not.toHaveProperty(key);
      const projected = await toml(path);
      expect(projected).toMatchObject({ projects });
      for (const key of Object.keys(privateSettings))
        expect(projected).not.toHaveProperty(key);
      expect(JSON.stringify([persistent, projected])).not.toMatch(
        /private-(shell|mcp)-secret/,
      );
    }
    expect(existsSync(path)).toBe(false);
    expect(existsSync(profilePath)).toBe(false);
    expect(existsSync(managed)).toBe(true);
  });

  test("switches between API-key and stored scans and honors another client's logout", async () => {
    const { root, repository, pluginPath, dependencies, credentials, managed } =
      await scanFixture();
    const key = "synthetic-transient-key";
    const environment = {
      ...dependencies.environment,
      HOME: root,
      USERPROFILE: root,
      CODEX_HOME: "~/model-home",
      OPENAI_API_KEY: key,
    };
    const createCodex = mock((_options: CodexOptions) => {
      throw new Error(stopped);
    });
    await using client = new TestClient(
      {
        pluginPath,
        codexOverrides: {
          cli_auth_credentials_store: "file",
          model_provider: "synthetic.account",
          model_providers: {
            "synthetic.account": {
              name: "Synthetic account",
              wire_api: "responses",
              requires_openai_auth: true,
              auth: null,
            },
          },
        },
      },
      { ...dependencies, environment, createCodex },
    );
    const onAuthentication = mock();
    for (const auth of ["auto", "chatgpt", "api-key"] as const) {
      await expect(
        client.run(repository, { auth, onAuthentication }),
      ).rejects.toThrow(stopped);
      if (auth === "auto") expect(existsSync(credentials)).toBe(false);
      else expect(await readFile(credentials, "utf8")).toBe(ambient);
    }
    const apiKey = {
      method: "api_key",
      source: "OPENAI_API_KEY",
      verified: false,
    };
    expect(onAuthentication.mock.calls.map(([selection]) => selection)).toEqual(
      [
        apiKey,
        {
          method: "stored_credentials",
          credentialType: "chatgpt",
          verified: false,
        },
        apiKey,
      ],
    );
    expect(createCodex.mock.calls.map(([options]) => options.apiKey)).toEqual([
      key,
      undefined,
      key,
    ]);
    for (const [options] of createCodex.mock.calls) {
      expect(options.env!["CODEX_HOME"]).toBe(managed);
      expect(
        Object.keys(options.env!).some((name) =>
          /^(openai|codex)_api_key$/i.test(name),
        ),
      ).toBe(false);
    }
    await using other = new TestClient({}, { environment });
    await other.logout();
    expect(existsSync(credentials)).toBe(false);
    await expect(
      client.run(repository, { auth: "chatgpt" }),
    ).rejects.toBeInstanceOf(AuthenticationRequiredError);
    expect(createCodex).toHaveBeenCalledTimes(3);
    expect(existsSync(credentials)).toBe(false);
  });

  test.each(["auto", "keyring"] as const)(
    "does not seed a stale ambient file when the %s store may hold a different login",
    async (store) => {
      const root = await temporaryDirectory();
      const ambient = join(root, "ambient");
      const managed = join(root, "managed");
      await mkdir(ambient, { mode: 0o700 });
      await mkdir(managed, { mode: 0o700 });
      await writeFile(
        join(ambient, "auth.json"),
        '{"token":"synthetic-ambient"}',
        { mode: 0o600 },
      );
      const config = `cli_auth_credentials_store = "${store}"\n`;
      await writeFile(join(managed, "config.toml"), config);
      await setCodexSecurityCredentialLogout(managed, false);
      expect(await initialCredentialsAvailable({}, ambient, managed)).toBe(
        false,
      );
      expect(existsSync(join(managed, "auth.json"))).toBe(false);
      // An explicitly file-backed destination must also check the source's active store.
      await writeFile(
        join(managed, "config.toml"),
        'cli_auth_credentials_store = "file"',
      );
      await writeFile(join(ambient, "config.toml"), config);
      expect(await initialCredentialsAvailable({}, ambient, managed)).toBe(
        false,
      );
      expect(existsSync(join(managed, "auth.json"))).toBe(false);
      // A managed file login takes priority even when the source now uses the keyring.
      await writeFile(join(managed, "auth.json"), '{"token":"managed"}', {
        mode: 0o600,
      });
      expect(await initialCredentialsAvailable({}, ambient, managed)).toBe(
        true,
      );
    },
  );

  test("clearing the logout marker allows the ambient file to be imported again", async () => {
    const { managed, home, credentials } = await credentialFiles();
    await mkdir(managed, { recursive: true, mode: 0o700 });
    await setCodexSecurityCredentialLogout(managed, true);
    expect(await initialCredentialsAvailable({}, home, managed)).toBe(false);
    expect(existsSync(credentials)).toBe(false);
    await setCodexSecurityCredentialLogout(managed, false);
    expect(await initialCredentialsAvailable({}, home, managed)).toBe(true);
    expect(await readFile(credentials, "utf8")).toBe(ambient);
  });

  test.each([
    ["inline", "account", ["login", "status"]],
    ["file", "API-key login", ["login", "--with-api-key"]],
    ["file", "logout", ["logout"]],
  ] as const)(
    "loads %s provider metadata for %s without exposing secrets on argv",
    async (source, operation, suffix) => {
      const { root, home, environment } = await credentialFiles();
      const metadata = {
        name: "Synthetic",
        wire_api: "responses",
        requires_openai_auth: true,
      };
      const config = {
        model_provider: provider,
        model_providers: {
          [provider]: {
            ...metadata,
            http_headers: { "X-Synthetic": "private-header" },
          },
        },
      };
      if (source === "file")
        await writeFile(join(home, "review.config.toml"), stringify(config));
      const log = join(root, "args.jsonl");
      const script = `
      const args=process.argv.slice(1);
      require("node:fs").appendFileSync(${JSON.stringify(log)},JSON.stringify(args)+"\\n");
      if(args.includes("--with-api-key"))process.stdin.resume();
      console.log("Logged in using ChatGPT");
    `;
      await using client = new TestClient(
        { codexOverrides: source === "file" ? { profile: "review" } : config },
        {
          environment,
          resolveCodexCommand: () => ({ ...node, args: ["-e", script, "--"] }),
        },
      );
      if (operation === "account")
        expect((await client.account()).authenticated).toBe(true);
      else if (operation === "logout") await client.logout();
      else await client.loginApiKey("private-token");
      const observed = await readFile(log, "utf8");
      expect(observed).not.toContain("private-");
      const calls = parseJsonLines<string[]>(observed);
      const args = calls.find(
        (args) => args.slice(-suffix.length).join(" ") === suffix.join(" "),
      );
      const definitions = args?.find((arg) =>
        arg.startsWith("model_providers="),
      );
      expect(definitions).toBeDefined();
      expect(parseToml(definitions!)).toEqual({
        model_providers: { [provider]: metadata },
      });
    },
  );

  test.skipIf(process.platform === "win32" || process.geteuid?.() === 0)(
    "reports unreadable ambient credentials during account()",
    async () => {
      const root = await temporaryDirectory();
      const ambientHome = join(root, "ambient-home");
      const authPath = join(ambientHome, "auth.json");
      await mkdir(ambientHome);
      await writeFile(authPath, '{"auth_mode":"chatgpt"}\n', { mode: 0o000 });
      const client = new TestClient(
        {},
        {
          environment: {
            CODEX_HOME: ambientHome,
            CODEX_SECURITY_STATE_DIR: join(root, "state"),
          },
          resolveCodexCommand: () => {
            throw new Error("Must not query Codex after an import failure");
          },
        },
      );
      try {
        await expect(client.account()).rejects.toThrow(
          "Unable to copy ambient Codex authentication.",
        );
      } finally {
        await chmod(authPath, 0o600);
        await client.close();
      }
    },
  );

  test("account imports a home-relative credential and later clients keep the managed copy", async () => {
    const { root, source, credentials, environment } = await credentialFiles();
    const script = `
      const path=require('node:path').join(process.env.CODEX_HOME, 'auth.json');
      console.log(require('node:fs').readFileSync(path,'utf8').trim());
    `;
    async function account(home: string) {
      await using client = TestClient.withDependencies({
        environment: {
          ...environment,
          HOME: root,
          USERPROFILE: root,
          CODEX_HOME: home,
        },
        resolveCodexCommand: () => ({ ...node, args: ["-e", script, "--"] }),
      });
      expect(await client.account()).toEqual({
        authenticated: true,
        details: ambient.trim(),
      });
    }
    await account("~/model-home");
    expect(await readFile(credentials, "utf8")).toBe(ambient);
    await writeFile(source, '{"token":"other"}');
    await account(environment.CODEX_HOME);
    expect(await readFile(credentials, "utf8")).toBe(ambient);
  });

  test.each([
    ["openrouter", "generated"],
    ["fireworks", "file"],
    ["openrouter", "refined"],
  ] as const)(
    "preserves %s provider settings in a %s file-profile recipe",
    async (provider, selection) => {
      const { home, repository, managed, pluginPath, dependencies } =
        await scanFixture();
      const fileProvider = {
        ...EXTERNAL_CODEX_PROVIDERS[provider],
        base_url: "https://file-provider.example.test/v1",
      };
      const explicitProvider:
        Record<string, string | Record<string, string>> | undefined =
        selection === "generated"
          ? { ...EXTERNAL_CODEX_PROVIDERS[provider] }
          : selection === "refined"
            ? {
                base_url: "https://caller-provider.example.test/v1",
                http_headers: { "X-Synthetic": "synthetic-caller-header" },
              }
            : undefined;
      await writeFile(
        join(home, "review.config.toml"),
        stringify({
          model: "synthetic-model",
          ...(selection === "generated"
            ? {}
            : {
                model_provider: provider,
                model_providers: { [provider]: fileProvider },
              }),
        }),
      );
      let recipe!: JsonObject;
      let nativeProfile!: string;
      const environment = {
        ...dependencies.environment,
        [EXTERNAL_CODEX_PROVIDERS[provider].env_key]: "synthetic-provider-key",
      };
      await using client = new TestClient(
        {
          pluginPath,
          codexOverrides: {
            profile: "review",
            model_provider: provider,
            ...(explicitProvider
              ? { model_providers: { [provider]: explicitProvider } }
              : {}),
          },
        },
        {
          ...dependencies,
          environment,
          runWorkbench: async (_options, args, input) => {
            if (args[0] === "register-cli-scan")
              recipe = JSON.parse(input!).recipe;
            return mockWorkbench(args, input);
          },
          createCodex: (options) => {
            nativeProfile = options.nativeProfile!;
            throw new Error(stopped);
          },
        },
      );
      await expect(client.run(repository)).rejects.toThrow(stopped);
      const config = recipe["config"] as JsonObject;
      expect(config["profile"]).toBe("review");
      expect(JSON.stringify(recipe)).not.toContain("synthetic-caller-header");
      const codexOverrides = await restoreProviderProfile(
        config,
        recipe["providerProfile"],
        environment,
      );
      const replay = resolveCodexProfile(
        await mergedCodexConfig({ codexOverrides }, home),
      );
      expect(replay["model_provider"]).toBe(provider);
      const providers = {
        [provider]:
          selection === "generated"
            ? explicitProvider!
            : { ...fileProvider, ...explicitProvider },
      };
      expect(replay["model_providers"]).toEqual(providers);
      expect(
        (await toml(join(managed, `${nativeProfile}.config.toml`)))[
          "model_providers"
        ],
      ).toEqual(providers);
    },
  );
});
