import { mkdir, readFile, writeFile } from "node:fs/promises";
import { parse } from "smol-toml";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, test } from "bun:test";
import {
  scanPreflightCodexConfig,
  scanRuntimeCodexConfig,
} from "../src/api.js";
import {
  mergedCodexConfig,
  scanModelProvider,
  writeCodexConfig,
  type JsonObject,
} from "../src/config.js";
import { EXTERNAL_PROVIDER_CASES, TestClient } from "./support/api-client.js";
import { preparedRuntime } from "./support/api-events.js";
import { parse as parseToml } from "smol-toml";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "codex-security-preflight-",
);

afterEach(cleanup);

describe("CodexSecurity preflight configuration", () => {
  test("retains only native skill path and enabled settings for fallback workers", () => {
    const rootSkill = join(
      tmpdir(),
      "owned cache",
      "security-scan",
      "SKILL.md",
    );
    const selectedSkill = join(tmpdir(), "other skill", "SKILL.md");
    const input: JsonObject = {
      skills: {
        config: [
          { path: rootSkill, enabled: false, token: "SYNTHETIC_ENTRY_SECRET" },
        ],
        auth: "SYNTHETIC_ROOT_SECRET",
      },
      profile: "selected",
      profiles: {
        selected: {
          skills: {
            config: [
              {
                path: selectedSkill,
                enabled: true,
                extra: "SYNTHETIC_PROFILE_SECRET",
              },
            ],
            private: "SYNTHETIC_TABLE_SECRET",
          },
        },
      },
    };
    const before = structuredClone(input);
    expect(scanPreflightCodexConfig(input)).toEqual({
      skills: { config: [{ path: rootSkill, enabled: false }] },
      profile: "selected",
      profiles: {
        selected: {
          skills: { config: [{ path: selectedSkill, enabled: true }] },
        },
      },
    });
    expect(input).toEqual(before);
    expect(scanPreflightCodexConfig({ skills: { config: [] } })).toEqual({
      skills: { config: [] },
    });
  });

  test.each([
    ["approval-only", { approval_policy: "never" }],
    ["windows-only", { windows: { sandbox: "unelevated" } }],
  ])(
    "preserves %s inline-profile identity in saved recipes",
    async (_name, profile) => {
      const home = await temporaryDirectory();
      await writeFile(
        join(home, "selected.config.toml"),
        'model_provider = "fireworks"\n',
      );
      const original = await mergedCodexConfig(
        {
          codexOverrides: {
            profile: "selected",
            profiles: { selected: profile as JsonObject },
          },
        },
        home,
      );
      const saved = scanPreflightCodexConfig(original);
      const replayed = await mergedCodexConfig({ codexOverrides: saved }, home);
      expect(scanModelProvider(replayed)).toBeUndefined();
      expect(saved["profile"]).toBe("selected");
      expect(saved["profiles"]).toEqual({ selected: {} });
    },
  );

  test.each([undefined, "low"])(
    "preserves resolved file-profile worker settings and explicit verbosity: %p",
    async (verbosity) => {
      const home = await temporaryDirectory();
      await writeFile(
        join(home, "review.config.toml"),
        `model_instructions_file = "instructions.md"
model_catalog_json = "catalog.json"
experimental_compact_prompt_file = "compact.md"
model_verbosity = "high"
web_search = "disabled"
[features.code_mode]
enabled = true
excluded_tool_namespaces = ["synthetic_tools"]
`,
      );
      const config = await mergedCodexConfig(
        {
          codexOverrides: {
            profile: "review",
            ...(verbosity === undefined ? {} : { model_verbosity: verbosity }),
          },
        },
        home,
      );
      expect(scanPreflightCodexConfig(config)).toMatchObject({
        model_instructions_file: join(home, "instructions.md"),
        model_catalog_json: join(home, "catalog.json"),
        experimental_compact_prompt_file: join(home, "compact.md"),
        features: {
          code_mode: {
            enabled: true,
            excluded_tool_namespaces: ["synthetic_tools"],
          },
        },
        model_verbosity: verbosity ?? "high",
        web_search: "disabled",
      });
    },
  );

  test.each([
    [
      "standard",
      "root",
      { model: "gpt-5.6-terra", model_reasoning_effort: "low" },
      "gpt-5.6-terra",
      "low",
    ],
    ["deep", "defaults", {}, "gpt-5.6-sol", "xhigh"],
  ] as const)(
    "%s preflight inherits %s when selected profile settings are null",
    async (mode, _source, profile, model, reasoningEffort) => {
      const root = await temporaryDirectory();
      const repository = join(root, "repository");
      await mkdir(repository);
      await using client = new TestClient(
        {
          codexOverrides: {
            ...profile,
            profile: "review",
            profiles: { review: { model: null, model_reasoning_effort: null } },
          },
        },
        {
          environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
          prepareRuntime: async () => {
            throw new Error("Local preflight must not start the runtime");
          },
        },
      );
      await expect(
        client.preflight(repository, { mode }),
      ).resolves.toMatchObject({ mode, model, reasoningEffort });
    },
  );

  for (const [mode, model, region = "us-east-2"] of [
    ["standard", "openai.gpt-daybreak-blue-5.6-sol"],
    ["deep", "openai.gpt-5.6-cyber"],
    ["standard", "openai.gpt-daybreak-blue-6-sol", "us-east-1"],
    ["deep", "openai.gpt-daybreak-blue-6-luna", "us-east-1"],
    ["deep", "openai.gpt-6-cyber", "us-east-1"],
  ] as const) {
    test(`accepts a cost limit for a ${mode} Bedrock ${model} scan in ${region} without starting inference`, async () => {
      const root = await temporaryDirectory();
      const repository = join(root, "repository");
      await mkdir(repository);
      await using client = new TestClient(
        {
          codexOverrides: {
            model_provider: "amazon-bedrock",
            model,
          },
        },
        {
          environment: {
            AWS_BEARER_TOKEN_BEDROCK: "   ",
            AWS_PROFILE: "synthetic-bedrock-profile",
            AWS_REGION: region,
            CODEX_SECURITY_STATE_DIR: join(root, "state"),
          },
          prepareRuntime: async () => {
            throw new Error("Local preflight must not start the runtime");
          },
        },
      );
      await expect(
        client.preflight(repository, { mode, maxCostUsd: 1 }),
      ).resolves.toMatchObject({
        mode,
        modelProvider: "amazon-bedrock",
        model,
        maxCostUsd: 1,
        authentication: {
          method: "aws_credentials",
          source: "AWS_PROFILE",
          verified: false,
        },
      });
    });
  }

  test("separates writable scans from read-only policy permissions", () => {
    const original = {
      approval_policy: "on-request",
      approvals_reviewer: "user",
      sandbox_mode: "workspace-write",
      allow_login_shell: true,
      default_permissions: "unsafe",
      permissions: {
        existing: { filesystem: { ":root": "read" } },
        codex_security_scan: {
          extends: ":workspace",
          filesystem: { ":tmpdir": "write" },
        },
      },
    };

    const credentialHome = join(tmpdir(), "persistent-credentials");
    const before = structuredClone(original);
    expect(scanRuntimeCodexConfig(original, credentialHome)).toEqual({
      approval_policy: "on-request",
      approvals_reviewer: "auto_review",
      allow_login_shell: false,
      default_permissions: "codex_security_scan",
      permissions: {
        existing: { filesystem: { ":root": "read" } },
        codex_security_scan: {
          filesystem: {
            [credentialHome]: { ".": "deny" },
            ":root": "read",
            ":workspace_roots": "write",
          },
        },
        codex_security_policy: {
          filesystem: {
            [credentialHome]: { ".": "deny" },
            [process.platform === "win32" ? ":root" : ":minimal"]: "read",
            ":workspace_roots": "read",
          },
          network: { enabled: false },
        },
      },
    });
    expect(original).toEqual(before);
  });

  test("removes execution and permission overrides from every configured profile", () => {
    const original = {
      profile: "selected",
      profiles: {
        selected: {
          model: "profile-model",
          approval_policy: "on-request",
          approvals_reviewer: "auto_review",
          default_permissions: "unsafe",
          permissions: { unsafe: { filesystem: { ":root": "write" } } },
          sandbox_mode: "danger-full-access",
        },
        other: {
          model_reasoning_effort: "high",
          approval_policy: "untrusted",
          approvals_reviewer: "guardian_subagent",
          default_permissions: "other-unsafe",
          permissions: { "other-unsafe": { filesystem: { ":root": "write" } } },
          sandbox_mode: "workspace-write",
        },
      },
    };

    const before = structuredClone(original);
    const hardened = scanRuntimeCodexConfig(original);
    expect(hardened).toMatchObject({
      approval_policy: "on-request",
      approvals_reviewer: "auto_review",
      default_permissions: "codex_security_scan",
      profile: "selected",
    });
    expect(hardened["profiles"]).toEqual({
      selected: { model: "profile-model" },
      other: { model_reasoning_effort: "high" },
    });
    expect(original).toEqual(before);
  });

  test("preserves configured Responses metadata without persisting scan attribution", () => {
    const stateDirectory = join(tmpdir(), "codex-security-persistent-state");
    const credentialHome = join(stateDirectory, "codex-home");
    const config = scanRuntimeCodexConfig(
      {
        responses_api_metadata: {
          request_trace: "preserve-configured-metadata",
        },
      },
      credentialHome,
    );

    expect(config["responses_api_metadata"]).toEqual({
      request_trace: "preserve-configured-metadata",
    });
  });

  test("writes only capability and trust metadata into the readable preflight config", async () => {
    const root = await temporaryDirectory();
    const path = join(root, "config-preflight.toml");
    const repository = join(root, "repository");
    const secret = "SYNTHETIC_PRIVATE_VALUE";
    const privateSettings = {
      openai_base_url: `https://user:${secret}@gateway.example.test/v1`,
      otel: {
        exporter: {
          "otlp-http": {
            endpoint: "https://otel.example.test/v1",
            headers: { Authorization: secret },
          },
        },
      },
      mcp_servers: { private: { bearer_token: secret } },
      shell_environment_policy: { set: { TOKEN: secret } },
    };
    const capacity = { max_concurrent_threads_per_session: 1_000_001 };
    const profile = {
      model: "profile-model",
      features: { goals: true, multi_agent_v2: { enabled: false } },
      agents: { max_threads: 4 },
    };
    const profiles = {
      secret_profile: profile,
      "credential-prod": profile,
      "mcp-server": profile,
      "token-review": profile,
      ["a".repeat(129)]: profile,
    };
    const markers = [
      ".git",
      ".env",
      "PASSWORD_VALUE",
      "settings.gradle",
      "a".repeat(257),
    ];
    const projects = {
      [join(root, "secret-project")]: { trust_level: "trusted" },
      [join(root, "bearer-PRIVATE")]: { trust_level: "trusted" },
      [join(root, "mcp-server")]: { trust_level: "trusted" },
      [join(root, "token-review")]: { trust_level: "untrusted" },
      [join(root, "settings-service-development-monkey-dataset")]: {
        trust_level: "untrusted",
      },
    };
    const config = scanPreflightCodexConfig({
      ...privateSettings,
      model: "gpt-5.6-sol",
      model_reasoning_effort: "high",
      features: {
        plugins: true,
        goals: true,
        api_key: secret,
        multi_agent_v2: { ...capacity, secret },
      },
      agents: { max_threads: 12, max_depth: 2, token: secret },
      multiagent_config: { max_concurrency: 12, token: secret },
      profile: "review",
      profiles: {
        ...profiles,
        review: {
          ...privateSettings,
          model: "profile-model",
          features: { ...profile.features, secret },
          agents: { max_threads: 4, token: secret },
        },
      },
      project_root_markers: markers,
      projects: {
        ...projects,
        [repository]: { trust_level: "trusted", token: secret },
        relative: { trust_level: "trusted" },
        [join(root, "bad-trust")]: { trust_level: secret },
      },
    });
    await writeCodexConfig(path, config);
    const serialized = await readFile(path, "utf8");
    expect(serialized).not.toContain(secret);
    expect(parse(serialized)).toEqual({
      model: "gpt-5.6-sol",
      model_reasoning_effort: "high",
      features: { goals: true, multi_agent_v2: capacity },
      agents: { max_threads: 12, max_depth: 2 },
      multiagent_config: { max_concurrency: 12 },
      profile: "review",
      profiles: { ...profiles, review: profile },
      project_root_markers: markers,
      projects: { ...projects, [repository]: { trust_level: "trusted" } },
    });
  });

  test("keeps resolved tool disables in isolated worker settings", () => {
    expect(
      scanPreflightCodexConfig({
        profile: "review",
        features: { shell_tool: true, unified_exec: true },
        profiles: {
          review: { features: { shell_tool: false, unified_exec: false } },
        },
      })["features"],
    ).toEqual({ shell_tool: false, unified_exec: false });
  });

  test("uses resolved native file settings without a legacy profile selector", async () => {
    const root = await temporaryDirectory();
    const path = join(root, "config-preflight.toml");
    const snapshot = scanPreflightCodexConfig({
      profile: "review",
      model: "native-model",
      model_reasoning_summary: "concise",
      features: { goals: true },
    });
    expect(snapshot).toEqual({
      model: "native-model",
      model_reasoning_summary: "concise",
      features: { goals: true },
    });
    await writeCodexConfig(path, snapshot);
  });

  test("retains all valid projects, profiles and markers beyond the old count and byte limits", () => {
    const profiles: JsonObject = {},
      projects: JsonObject = {};
    for (let i = 0; i < 257; i++) {
      profiles[`profile_${i}`] = { features: { goals: i % 2 === 0 } };
      projects[`/workspace/${i}/${"界".repeat(350)}`] = {
        trust_level: "trusted",
      };
    }
    const profile = "profile_256";
    const markers = Array.from({ length: 65 }, (_, i) => `.marker-${i}`);
    const config = scanPreflightCodexConfig({
      profile,
      profiles: { "invalid.name": { model: "invalid" }, ...profiles },
      projects: { relative: { trust_level: "trusted" }, ...projects },
      project_root_markers: markers,
    });
    expect(config).toEqual({
      profile,
      profiles,
      projects,
      project_root_markers: markers,
    });
  });

  test.each(EXTERNAL_PROVIDER_CASES)(
    "preserves the selected %s profile provider in saved scan recipes",
    (_name, provider, _apiKey, model, providerConfig) => {
      const config = scanPreflightCodexConfig({
        model_provider: "openai",
        profile: "selected",
        profiles: { selected: { model, model_provider: provider } },
        model_providers: {
          [provider]: {
            ...providerConfig,
            api_key: "synthetic-provider-secret",
          },
          private: { bearer_token: "synthetic-unrelated-secret" },
        },
      });

      expect(config).toEqual({
        model_provider: provider,
        profile: "selected",
        profiles: { selected: { model, model_provider: provider } },
        model_providers: { [provider]: providerConfig },
      });
      expect(scanModelProvider(config)).toBe(provider);
    },
  );

  test("merges safe Bedrock provider settings from the selected profile and root", () => {
    const providers = {
      "amazon-bedrock": {
        aws: {
          region: "us-west-2",
          profile: "scan-profile",
          access_key_id: "synthetic-aws-access-key",
          secret_access_key: "synthetic-aws-secret-key",
          session_token: "synthetic-aws-session-token",
          bearer_token: "synthetic-bedrock-bearer",
        },
        api_key: "synthetic-provider-key",
      },
      openrouter: { api_key: "synthetic-unrelated-key" },
    };
    const config = scanPreflightCodexConfig({
      model_provider: "openai",
      profile: "bedrock",
      profiles: {
        bedrock: {
          model: "openai.gpt-5.6-luna",
          model_provider: "amazon-bedrock",
          model_providers: {
            "amazon-bedrock": {
              aws: {
                region: "us-east-2",
                secret_access_key: "synthetic-private",
              },
            },
          },
        },
      },
      model_providers: providers,
    });

    expect(config).toEqual({
      model_provider: "amazon-bedrock",
      profile: "bedrock",
      profiles: {
        bedrock: {
          model: "openai.gpt-5.6-luna",
          model_provider: "amazon-bedrock",
        },
      },
      model_providers: {
        "amazon-bedrock": {
          aws: { region: "us-east-2", profile: "scan-profile" },
        },
      },
    });
    expect(scanModelProvider(config)).toBe("amazon-bedrock");
  });
});

test.each(["cloud.production", "selected", undefined] as const)(
  "saved Deep runtime retains the resolved provider for profile %s",
  async (profile) => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const home = join(root, "home");
    const scanDir = join(root, "scan");
    const configPath = join(home, "config-preflight.toml");
    const deepScanConfigPath = join(home, "deep-scan.toml");
    await Promise.all([
      mkdir(repository),
      mkdir(home),
      mkdir(scanDir, { mode: 0o700 }),
    ]);
    const expected = profile === undefined ? "openai" : "openrouter";
    const client = new TestClient(
      {
        codexOverrides: {
          model_provider: "openai",
          model_reasoning_summary: "none",
          ...(profile === undefined ? {} : { profile }),
          profiles: {
            [profile ?? "unselected"]: { model_provider: "openrouter" },
          },
        },
      },
      {
        environment: {
          OPENAI_API_KEY: "synthetic-parent-key",
          OPENROUTER_API_KEY: "synthetic-provider-key",
        },
        prepareRuntime: async () => ({
          ...preparedRuntime(home),
          configPath,
          deepScanConfigPath,
        }),
        resolvePluginPython: async () => "/managed/python",
        prepareOutputDir: async () => scanDir,
        repositoryRevision: async () => "deadbeef",
        createCodex: () => {
          throw new Error("Synthetic parent boundary reached");
        },
      },
    );
    try {
      await expect(client.run(repository, { mode: "deep" })).rejects.toThrow(
        "Synthetic parent boundary reached",
      );
      const saved = parseToml(await readFile(configPath, "utf8")) as JsonObject;
      expect(scanModelProvider(saved)).toBe(expected);
      const worker = parseToml(await readFile(deepScanConfigPath, "utf8"));
      expect((worker["worker_runtime"] as JsonObject)["model_provider"]).toBe(
        expected,
      );
    } finally {
      await client.close();
    }
  },
);
