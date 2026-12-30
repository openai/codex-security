import { shouldScheduleNativeSandboxTests } from "./support/native-sandbox.js";
import type { CodexOptions, ThreadOptions } from "@openai/codex-sdk";
import { preparedRuntime } from "./support/api-events.js";
import { policyGit, policyPlugin } from "./support/security-policy.js";
import { nodeCommand } from "./support/shell.js";
import {
  mkdir,
  readFile,
  readdir,
  rmdir,
  stat,
  writeFile,
} from "node:fs/promises";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, test } from "bun:test";
import { parse } from "smol-toml";
import { prepareLoginConfig, readNativeCodexHomeConfig } from "../src/auth.js";
import { scanRuntimeCodexConfig } from "../src/api.js";
import {
  type JsonObject,
  inlineToml,
  quoteTomlString,
  modelProviderConfigOverride,
  resolveCodexProfile,
  parseCodexSettings,
  readCodexAuthConfig,
  resolveCommandAuthConfig,
  scanPricingContext,
  scanModelConfiguration,
  scanModelProvider,
} from "../src/config.js";
import {
  CodexSecurity,
  ConfigurationError,
  DEFAULT_CODEX_CONFIG,
  mergedCodexConfig,
  writeCodexConfig,
} from "../src/index.js";
import {
  prepareCodexSecurityCredentialHome,
  preserveCredentialHomeSettings,
  prepareOutputDir,
  requireSecureCredentialHome,
} from "../src/runtime.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "codex-security-config-",
  false,
);

let sandboxFixtureUsed = false;

afterEach(async () => {
  if (sandboxFixtureUsed) {
    await waitForWindowsSandboxSetup();
    sandboxFixtureUsed = false;
  }
  await cleanup();
});

test("inline Codex overrides preserve literal keys and string values", () => {
  const metadata = {
    "literal.key": "value.with.dots",
    'quote"slash\\雪': 'quote"slash\\雪',
    "control\u007fkey": "control\u0000\b\t\n\f\r\u007fvalue",
  };
  expect(parse(`responses_api_metadata=${inlineToml(metadata)}`)).toEqual({
    responses_api_metadata: metadata,
  });
  expect(
    parse(
      `permissions=${inlineToml({
        review: { filesystem: { "path.with.dots/雪\u007f": "deny" } },
      })}`,
    ),
  ).toEqual({
    permissions: {
      review: { filesystem: { "path.with.dots/雪\u007f": "deny" } },
    },
  });
  for (const value of ["\ud800", "\udc00"]) {
    expect(() => parse(`model=${quoteTomlString(value)}`)).toThrow();
    expect(() =>
      parse(`metadata=${inlineToml({ [value]: "literal" })}`),
    ).toThrow();
  }
});

test.each([
  ["absent", undefined],
  ["null", null],
])(
  "omits an optional %s profile selector before native configuration",
  async (_name, profile) => {
    const config = await mergedCodexConfig({
      codexOverrides: {
        ...(profile === undefined ? {} : { profile }),
        model: "synthetic-selected-model",
      },
    });
    expect(resolveCodexProfile(config)).toMatchObject({
      model: "synthetic-selected-model",
    });
    expect(resolveCodexProfile(config)).not.toHaveProperty("profile");
  },
);

test("inline Codex overrides omit optional null fields like the file writer", async () => {
  for (const value of [null, { args: ["fixture", null] }]) {
    expect(() => inlineToml(value)).toThrow(ConfigurationError);
  }
  expect(modelProviderConfigOverride({ model_providers: null })).toEqual([]);
  const provider = {
    fixture: {
      auth: { command: "synthetic-helper", args: null },
      enabled: true,
    },
  };
  const root = await temporaryDirectory();
  const config = await mergedCodexConfig({
    codexOverrides: { model_providers: provider },
  });
  const path = join(root, "config.toml");
  await writeCodexConfig(path, config);
  const written = parse(await readFile(path, "utf8"));
  expect(
    parse(`model_providers = ${inlineToml(provider)}`)["model_providers"],
  ).toEqual(written["model_providers"]);
  expect(written["model_providers"]).toEqual({
    fixture: { auth: { command: "synthetic-helper" }, enabled: true },
  });
});

test("reports null array entries when resolving a Codex profile", () => {
  const resolveProfile = () =>
    resolveCodexProfile({ skills: { config: [null] } });
  expect(resolveProfile).toThrow(ConfigurationError);
  expect(resolveProfile).toThrow("cannot contain null");
});

function runPinnedCodex(
  codexHome: string,
  arguments_: readonly string[],
  overrides: NodeJS.ProcessEnv = {},
) {
  const node = Bun.which("node");
  if (node === null) {
    throw new Error("The pinned Codex CLI requires Node.js.");
  }
  const environment: NodeJS.ProcessEnv = {
    ...process.env,
    ...overrides,
    CODEX_HOME: codexHome,
  };
  delete environment["OPENAI_API_KEY"];
  delete environment["CODEX_API_KEY"];
  return Bun.spawnSync(
    [
      node,
      join(
        import.meta.dir,
        "..",
        "node_modules",
        "@openai",
        "codex",
        "bin",
        "codex.js",
      ),
      ...arguments_,
    ],
    {
      env: environment,
      stdout: "pipe",
      stderr: "pipe",
    },
  );
}

function macOsSandboxUnavailable(): boolean {
  if (process.platform !== "darwin") return false;

  // Check the host independently of the generated scan permission profile.
  const result = Bun.spawnSync(
    [
      "/usr/bin/sandbox-exec",
      "-p",
      "(version 1) (allow default)",
      "/usr/bin/true",
    ],
    { stdout: "pipe", stderr: "pipe" },
  );
  return (
    result.exitCode !== 0 &&
    new TextDecoder().decode(result.stderr).trim() ===
      "sandbox-exec: sandbox_apply: Operation not permitted"
  );
}

const skipNativeSandboxTests =
  !shouldScheduleNativeSandboxTests(process.platform, process.env) ||
  macOsSandboxUnavailable();

test("restricts automatic Windows sandbox setup to hosted CI and respects local opt-in", () => {
  const windows = (environment: NodeJS.ProcessEnv) =>
    shouldScheduleNativeSandboxTests("win32", environment);
  const hosted = {
    GITHUB_ACTIONS: "true",
    RUNNER_ENVIRONMENT: "github-hosted",
  };
  expect(windows(hosted)).toBe(true);
  expect(windows({ ...hosted, RUNNER_ENVIRONMENT: "self-hosted" })).toBe(false);
  expect(windows({ RUNNER_ENVIRONMENT: "github-hosted" })).toBe(false);
  expect(windows({ CODEX_SECURITY_TEST_WINDOWS_SANDBOX: "True" })).toBe(true);
  expect(windows({ ...hosted, CODEX_SECURITY_TEST_WINDOWS_SANDBOX: "0" })).toBe(
    false,
  );
});
function linuxSandboxUnavailable(details: string) {
  return (
    process.platform === "linux" &&
    /bwrap: (?:setting up uid map: Permission denied|loopback: Failed RTM_NEWADDR: Operation not permitted)/u.test(
      details,
    )
  );
}

async function sandboxFailureDetails(codexHome: string, details: string) {
  if (process.platform !== "win32") return details;
  const directory = join(codexHome, ".sandbox");
  try {
    for (const name of (await readdir(directory)).sort()) {
      if (/^sandbox\.\d{4}-\d{2}-\d{2}\.log$/u.test(name)) {
        details += `\n${name}:\n${await readFile(join(directory, name), "utf8")}`;
      }
    }
  } catch (error) {
    details += `\nCould not read native sandbox logs: ${String(error)}`;
  }
  return details;
}

async function waitForWindowsSandboxSetup() {
  if (process.platform !== "win32") return;

  // Codex applies read ACLs in a background worker shared across Codex homes.
  // Finish that work before deleting its fixture or creating another workspace.
  const result = Bun.spawnSync(
    [
      join(
        process.env["SystemRoot"] ?? "C:\\Windows",
        "System32",
        "WindowsPowerShell",
        "v1.0",
        "powershell.exe",
      ),
      "-NoLogo",
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      `
$ErrorActionPreference = 'Stop'
try {
  $mutex = [System.Threading.Mutex]::OpenExisting('Local\\CodexSandboxReadAcl')
} catch [System.Threading.WaitHandleCannotBeOpenedException] {
  exit 0
}
try {
  if (-not $mutex.WaitOne(30000)) {
    throw 'Codex sandbox read ACL setup did not finish within 30 seconds'
  }
  $mutex.ReleaseMutex()
} finally {
  $mutex.Dispose()
}`,
    ],
    { stdout: "pipe", stderr: "pipe" },
  );
  expect(result.exitCode, new TextDecoder().decode(result.stderr)).toBe(0);
}

async function scanSandboxFixture() {
  await waitForWindowsSandboxSetup();
  sandboxFixtureUsed = true;
  const root = await temporaryDirectory();
  const stateDirectory = join(root, "state");
  const codexHome = await prepareCodexSecurityCredentialHome({
    CODEX_SECURITY_STATE_DIR: stateDirectory,
  });
  const workspace = join(stateDirectory, "scans", "workspace");
  const temporary = join(root, "temp");
  await Promise.all([
    prepareOutputDir(workspace, "sandbox-fixture"),
    mkdir(temporary, { recursive: true }),
  ]);
  await writeCodexConfig(
    join(codexHome, "config.toml"),
    scanRuntimeCodexConfig(await mergedCodexConfig({}), codexHome),
  );
  return {
    root,
    codexHome,
    stateDirectory,
    workspace,
    // Native sandbox temp grants must not cover the credential-home ancestry.
    environment: { TEMP: temporary, TMP: temporary, TMPDIR: temporary },
  };
}

describe("Codex configuration", () => {
  test("native rewrites preserve dates and all integer digits outside sign-in settings", async () => {
    const home = await temporaryDirectory();
    const path = join(home, "config.toml");
    const original =
      'cli_auth_credentials_store = "file"\n[unknown]\ndate = 2026-04-05\nsize = 9223372036854775807';
    await writeFile(path, original);
    expect(await readCodexAuthConfig(home)).toEqual({
      cli_auth_credentials_store: "file",
    });
    await prepareLoginConfig(home, { forced_login_method: "chatgpt" }, home);
    const raw = await readNativeCodexHomeConfig({ CODEX_HOME: home });
    expect(raw).toEqual({
      ...parseCodexSettings(original),
      forced_login_method: "chatgpt",
    });
    expect(raw["unknown"]).toMatchObject({
      size: 9223372036854775807n,
      date: expect.any(Date),
    });
    await writeFile(path, "chatgpt_base_url = 2026-04-05");
    await expect(preserveCredentialHomeSettings(home, {})).rejects.toThrow(
      /chatgpt_base_url/,
    );
    await writeFile(path, "forced_chatgpt_workspace_id = 9223372036854775807");
    await expect(readCodexAuthConfig(home)).rejects.toThrow(/JSON-compatible/);
  });

  test("native sign-in settings respect overrides and require UTF-8 only at login", async () => {
    const home = await temporaryDirectory();
    const path = join(home, "config.toml");
    expect(
      (await mergedCodexConfig({}, home))["cli_auth_credentials_store"],
    ).toBe("auto");
    await writeFile(
      path,
      [
        'cli_auth_credentials_store = "file"',
        'forced_login_method = "chatgpt"',
        'forced_chatgpt_workspace_id = "example"',
        'model = "ambient-model"',
      ].join("\n"),
    );

    const config = await mergedCodexConfig({}, home);
    expect(config).toMatchObject({
      cli_auth_credentials_store: "file",
      forced_login_method: "chatgpt",
      forced_chatgpt_workspace_id: "example",
      model: DEFAULT_CODEX_CONFIG["model"],
    });
    const codexOverrides = { cli_auth_credentials_store: "keyring" };
    const overridden = await mergedCodexConfig({ codexOverrides }, home);
    expect(overridden["cli_auth_credentials_store"]).toBe("keyring");

    await writeFile(path, "\n# café", { encoding: "latin1", flag: "a" });
    await expect(mergedCodexConfig({}, home, "login")).rejects.toMatchObject({
      name: "ConfigurationError",
      message: expect.stringContaining(`UTF-8: ${path}`),
    });
    expect(await mergedCodexConfig({}, home, "scan")).toEqual(config);
  });

  test("anchors inherited file paths to the native profile and preserves explicit path origins", async () => {
    const home = await temporaryDirectory();
    const path = join(home, "worker.toml");
    await writeFile(
      join(home, "review.config.toml"),
      `
model = "file-model"
model_reasoning_effort = "low"
model_provider = "synthetic"
model_instructions_file = "instructions.md"
experimental_compact_prompt_file = "compact.md"
model_catalog_json = "catalog.json"
sqlite_home = "database"
log_dir = "logs"
[agents.reviewer]
description = "Reviewer"
config_file = "agents/review.toml"
[[skills.config]]
path = "local/SKILL.md"
enabled = false
`,
    );
    const load = async (overrides: JsonObject) => {
      const config = await mergedCodexConfig(
        { codexOverrides: { profile: "review", ...overrides } },
        home,
      );
      await writeCodexConfig(path, resolveCodexProfile(config));
      return parse(await readFile(path, "utf8"));
    };
    const inherited = await load({});
    expect(inherited).not.toHaveProperty("profile");
    expect(inherited).toMatchObject({
      model_instructions_file: join(home, "instructions.md"),
      experimental_compact_prompt_file: join(home, "compact.md"),
      model_catalog_json: join(home, "catalog.json"),
      sqlite_home: join(home, "database"),
      log_dir: join(home, "logs"),
      agents: { reviewer: { config_file: join(home, "agents/review.toml") } },
      skills: {
        config: [{ path: join(home, "local/SKILL.md"), enabled: false }],
      },
    });

    const overrides = {
      model: "explicit-model",
      model_instructions_file: "explicit.md",
      experimental_compact_prompt_file: null,
      agents: { reviewer: { config_file: "explicit.toml" } },
      skills: {
        config: [
          { path: "override/SKILL.md", enabled: true },
          { path: "~/user/SKILL.md", enabled: false },
        ],
      },
    };
    const original = structuredClone(overrides);
    const effective = await load(overrides);
    expect(overrides).toEqual(original);
    expect(effective).not.toHaveProperty("experimental_compact_prompt_file");
    expect(effective).toMatchObject({
      model: "explicit-model",
      model_reasoning_effort: "low",
      model_provider: "synthetic",
      model_instructions_file: "explicit.md",
      model_catalog_json: join(home, "catalog.json"),
      agents: {
        reviewer: { description: "Reviewer", config_file: "explicit.toml" },
      },
    });
    expect(effective["skills"]).toEqual(original.skills);
  });

  test("validates effective native multi-agent settings after file overrides", async () => {
    const home = await temporaryDirectory();
    await writeFile(
      join(home, "review.config.toml"),
      "[features.multi_agent_v2]\nenabled = false\n",
    );
    await expect(
      mergedCodexConfig({ codexOverrides: { profile: "review" } }, home),
    ).rejects.toThrow("cannot be disabled");
    await expect(
      mergedCodexConfig(
        {
          codexOverrides: {
            profile: "review",
            features: { multi_agent_v2: { enabled: true } },
          },
        },
        home,
      ),
    ).resolves.toMatchObject({
      features: { multi_agent_v2: { enabled: true } },
    });
  });

  test("anchors OTLP certificate paths for each exporter before applying explicit TLS overrides", async () => {
    const home = await temporaryDirectory();
    await writeFile(
      join(home, "review.config.toml"),
      `
[otel.exporter.otlp-http.tls]
ca-certificate = "tls/ca.pem"
client-private-key = "tls/log.key"
[otel.trace_exporter.otlp-grpc.tls]
client-certificate = "tls/trace.pem"
client-private-key = "tls/trace.key"
[otel.metrics_exporter.otlp-http.tls]
client-private-key = "tls/metrics.key"
ca-certificate = "~/certificates/ca.pem"
`,
    );
    const overrides = {
      profile: "review",
      otel: {
        exporter: {
          "otlp-http": { tls: { "client-private-key": "override.key" } },
        },
        trace_exporter: {
          "otlp-grpc": { tls: { "client-private-key": "~/private/trace.key" } },
        },
      },
    };
    const original = structuredClone(overrides);
    const config = await mergedCodexConfig({ codexOverrides: overrides }, home);
    expect(overrides).toEqual(original);
    expect(config["otel"]).toEqual({
      exporter: {
        "otlp-http": {
          tls: {
            "ca-certificate": join(home, "tls/ca.pem"),
            "client-private-key": "override.key",
          },
        },
      },
      trace_exporter: {
        "otlp-grpc": {
          tls: {
            "client-certificate": join(home, "tls/trace.pem"),
            "client-private-key": "~/private/trace.key",
          },
        },
      },
      metrics_exporter: {
        "otlp-http": {
          tls: {
            "client-private-key": join(home, "tls/metrics.key"),
            "ca-certificate": "~/certificates/ca.pem",
          },
        },
      },
    });
  });

  test("resolves each command auth working directory after merging the selected provider settings", async () => {
    const home = await temporaryDirectory();
    const auth = {
      command: "./token",
      args: ["inherited"],
      cwd: "helpers",
      refresh_interval_ms: 1000,
    };
    const config = {
      model_providers: {
        first: { auth },
        second: { auth },
        third: { auth },
        fourth: { auth: { command: "token" } },
        fifth: { auth: { command: "token", args: null, cwd: null } },
      },
      profile: "review",
      profiles: {
        review: {
          model_providers: {
            first: { auth: { refresh_interval_ms: 2000 } },
            second: { auth: { cwd: "other helpers" } },
            third: { auth: { cwd: "~/helpers" } },
          },
        },
      },
    };
    const original = structuredClone(config);
    const resolved = resolveCodexProfile(
      resolveCommandAuthConfig(config, home),
    );
    expect(resolved["model_providers"]).toEqual({
      first: {
        auth: {
          ...auth,
          cwd: join(home, "helpers"),
          refresh_interval_ms: 2000,
        },
      },
      second: { auth: { ...auth, cwd: join(home, "other helpers") } },
      third: { auth: { ...auth, cwd: "~/helpers" } },
      fourth: { auth: { command: "token", cwd: home } },
      fifth: { auth: { command: "token", cwd: home } },
    });
    expect(config).toEqual(original);
  });

  test("rejects malformed profile files and recursive legacy selectors", async () => {
    const home = await temporaryDirectory();
    const path = join(home, "review.config.toml");
    const load = () =>
      mergedCodexConfig({ codexOverrides: { profile: "review" } }, home);
    await writeFile(path, 'model = "café"', "latin1");
    await expect(load()).rejects.toMatchObject({
      name: "ConfigurationError",
      message: expect.stringContaining(`UTF-8: ${path}`),
    });
    await writeFile(path, '\uFEFFmodel = "café"');
    expect((await load())["model"]).toBe("café");
    await writeFile(path, "[invalid");
    await expect(load()).rejects.toThrow("Could not read Codex profile review");
    await writeFile(path, 'profile = "another"');
    await expect(load()).rejects.toThrow("contains legacy profile settings");
    await expect(
      mergedCodexConfig({ codexOverrides: { profile: 123 } }),
    ).rejects.toThrow("Codex profile must be a name");
  });

  test("rejects invalid native profile names and owned settings", async () => {
    const home = await temporaryDirectory();
    await writeFile(
      join(home, "review.config.toml"),
      "[features]\nplugins = false\n",
    );
    await expect(
      mergedCodexConfig({ codexOverrides: { profile: "../review" } }, home),
    ).rejects.toThrow("plain name");
    await expect(
      mergedCodexConfig({ codexOverrides: { profile: "review" } }, home),
    ).rejects.toThrow("owns plugin loading configuration");
  });

  test("uses the selected provider to default reasoning summaries and resolves model fields independently", async () => {
    const profiles = {
      cloud: { model_provider: "amazon-bedrock", model: "cloud-model" },
      direct: { model_provider: "openai", model_reasoning_effort: "medium" },
      inherited: { model: "profile-model" },
      detailed: { model_reasoning_summary: "detailed" },
    };
    const load = async (profile: string, overrides: JsonObject = {}) => {
      const config = await mergedCodexConfig({
        codexOverrides: {
          model_provider: "amazon-bedrock",
          model: "root-model",
          model_reasoning_effort: "low",
          profile,
          profiles,
          ...overrides,
        },
      });
      return {
        ...scanModelConfiguration(config),
        provider: scanModelProvider(config),
        summary: resolveCodexProfile(config)["model_reasoning_summary"],
      };
    };
    expect(await load("cloud", { model_provider: "openai" })).toEqual({
      model: "cloud-model",
      reasoningEffort: "low",
      provider: "amazon-bedrock",
      summary: "none",
    });
    expect(await load("direct")).toEqual({
      model: "root-model",
      reasoningEffort: "medium",
      provider: "openai",
      summary: "detailed",
    });
    expect(await load("missing", { model_provider: "openai" })).toEqual({
      model: "root-model",
      reasoningEffort: "low",
      provider: "openai",
      summary: "detailed",
    });
    expect(await load("inherited")).toEqual({
      model: "profile-model",
      reasoningEffort: "low",
      provider: "amazon-bedrock",
      summary: "none",
    });
    expect(
      (await load("cloud", { model_reasoning_summary: "concise" })).summary,
    ).toBe("concise");
    expect(
      (await load("detailed", { model_reasoning_summary: "none" })).summary,
    ).toBe("detailed");
  });

  test.each(["amazon-bedrock", "amazon-bedrock-runtime"])(
    "uses the selected %s provider's AWS region before the environment",
    (provider) => {
      const config = {
        profile: "gov",
        model_provider: "openai",
        model_providers: { [provider]: { aws: { region: "us-east-2" } } },
        profiles: {
          gov: {
            model_provider: provider,
            model_providers: {
              [provider]: { aws: { region: " us-gov-east-1 " } },
            },
          },
        },
      };
      expect(scanPricingContext(config, { AWS_REGION: "us-west-1" })).toEqual({
        provider: "amazon-bedrock",
        region: "us-gov-east-1",
      });
    },
  );

  test("resolves Bedrock environment regions and preserves an unknown region", () => {
    const config = { model_provider: "amazon-bedrock" };
    const environment = {
      AWS_REGION: "us-gov-west-1",
      AWS_DEFAULT_REGION: "us-east-1",
    };
    expect(scanPricingContext(config, environment)).toEqual({
      provider: "amazon-bedrock",
      region: "us-gov-west-1",
    });
    expect(
      scanPricingContext(config, { ...environment, AWS_REGION: " " }),
    ).toEqual({ provider: "amazon-bedrock", region: "us-east-1" });
    expect(scanPricingContext(config, { AWS_PROFILE: "synthetic" })).toEqual({
      provider: "amazon-bedrock",
      region: null,
    });
    expect(
      scanPricingContext({ model_provider: "openai" }, environment),
    ).toBeUndefined();
  });

  test.each([
    ["https://bedrock-mantle.us-gov-east-1.api.aws/openai/v1", "us-gov-east-1"],
    [
      "https://bedrock-runtime-fips.us-gov-west-1.amazonaws.com",
      "us-gov-west-1",
    ],
    ["https://gateway.example.test", null],
  ])(
    "uses the billing region from a Bedrock endpoint override %s",
    (baseUrl, region) => {
      const config = {
        model_provider: "amazon-bedrock",
        model_providers: {
          "amazon-bedrock": { base_url: baseUrl, aws: { region: "us-east-1" } },
        },
      };
      expect(scanPricingContext(config, { AWS_REGION: "us-west-2" })).toEqual({
        provider: "amazon-bedrock",
        region,
      });
    },
  );

  test("distinguishes managed Vertex APIs from dedicated endpoints and other gateways", () => {
    const base =
      "https://us-central1-aiplatform.googleapis.com/v1beta1/projects/example/locations/us-central1";
    const fromUrl = (baseUrl: string) =>
      scanPricingContext({ openai_base_url: baseUrl }, {});
    expect(fromUrl(`${base}/endpoints/openapi`)).toEqual({
      provider: "gcp",
      managedEndpoint: true,
    });
    expect(fromUrl(`${base}/endpoints/1234`)).toEqual({
      provider: "gcp",
      managedEndpoint: false,
    });
    expect(
      fromUrl("https://123.us-central1-example.prediction.vertexai.goog"),
    ).toEqual({ provider: "gcp", managedEndpoint: false });
    expect(
      fromUrl(
        "https://aiplatform.mtls.googleapis.com./v1/projects/example/locations/global/endpoints/openapi",
      ),
    ).toEqual({ provider: "gcp", managedEndpoint: true });
    expect(fromUrl("https://gateway.example.test")).toBeUndefined();
    expect(
      scanPricingContext(
        { model_providers: { openai: { base_url: base } } },
        { OPENAI_BASE_URL: base },
      ),
    ).toBeUndefined();
    const config = {
      profile: "review",
      profiles: {
        review: {
          model_provider: "vertex",
          model_providers: {
            vertex: {
              base_url:
                "https://aiplatform.googleapis.com/v1/projects/example/locations/global/publishers/openai/v1/",
            },
          },
        },
      },
    };
    expect(scanPricingContext(config, {})).toEqual({
      provider: "gcp",
      managedEndpoint: true,
    });
    expect(
      scanPricingContext(
        {
          model_provider: "gcp",
          model_providers: {
            gcp: { base_url: "https://gateway.example.test" },
          },
        },
        {},
      ),
    ).toEqual({ provider: "gcp", managedEndpoint: false });
  });

  test.each([null, false, "", " "])(
    "rejects model and effort when the effective profile value is %j",
    async (value) => {
      for (const field of ["model", "model_reasoning_effort"]) {
        const config = await mergedCodexConfig({
          codexOverrides: {
            ...(value === null ? { [field]: null } : {}),
            profile: "review",
            profiles: { review: { [field]: value } },
          },
        });
        expect(() => scanModelConfiguration(config)).toThrow(
          ConfigurationError,
        );
      }
    },
  );

  test("deep-merges native multi-agent v2 defaults", async () => {
    const merged = await mergedCodexConfig({
      codexOverrides: {
        features: { multi_agent_v2: { max_concurrent_threads_per_session: 4 } },
        model_reasoning_effort: "high",
        model_reasoning_summary: "concise",
        show_raw_agent_reasoning: false,
        windows: { sandbox: "elevated" },
      },
    });
    expect(merged["features"]).toEqual({
      plugins: true,
      goals: true,
      multi_agent_v2: {
        enabled: true,
        max_concurrent_threads_per_session: 4,
      },
    });
    expect(merged["agents"]).toBeUndefined();
    expect(merged["model"]).toBe("gpt-5.6-sol");
    expect(merged["model_reasoning_effort"]).toBe("high");
    expect(merged["model_reasoning_summary"]).toBe("concise");
    expect(merged["show_raw_agent_reasoning"]).toBe(false);
    expect(merged["windows"]).toEqual({ sandbox: "elevated" });
  });

  const legacy = { features: { elevated_windows_sandbox: true } };
  const explicit = { windows: { sandbox: "unelevated" } };
  test.each([
    [
      legacy,
      { features: { elevated_windows_sandbox: false } },
      "elevated",
      "unelevated",
    ],
    [{ ...legacy, ...explicit }, legacy, "unelevated", "elevated"],
    [legacy, { ...legacy, ...explicit }, "elevated", "unelevated"],
  ] as const)(
    "resolves legacy and explicit Windows sandbox values for root %j and profile %j",
    async (root, review, global, selected) => {
      const merged = await mergedCodexConfig({
        codexOverrides: { ...root, profile: "review", profiles: { review } },
      });
      expect(merged["windows"]).toEqual({ sandbox: global });
      expect(resolveCodexProfile(merged)["windows"]).toEqual({
        sandbox: selected,
      });
    },
  );

  test("retains the Windows sandbox in the hardened scan profile", async () => {
    const merged = await mergedCodexConfig({});

    expect(scanRuntimeCodexConfig(merged)).toMatchObject({
      windows: { sandbox: "elevated" },
      default_permissions: "codex_security_scan",
      permissions: {
        codex_security_scan: {
          filesystem: {
            ":root": "read",
            ":workspace_roots": "write",
          },
        },
      },
    });
  });

  test("writes scan permissions accepted by the pinned Codex CLI", async () => {
    const { codexHome, workspace, environment } = await scanSandboxFixture();
    const result = runPinnedCodex(
      codexHome,
      ["--cd", workspace, "features", "list"],
      environment,
    );
    expect(result.exitCode, new TextDecoder().decode(result.stderr)).toBe(0);
    expect(result.stdout.length).toBeGreaterThan(0);
  });

  test.skipIf(skipNativeSandboxTests)(
    "allows scan helpers to write workspace files without writable credential ancestry",
    async () => {
      const { root, codexHome, stateDirectory, workspace, environment } =
        await scanSandboxFixture();
      const node = Bun.which("node");
      expect(node).not.toBeNull();
      const attemptWrite = (path: string) =>
        runPinnedCodex(
          codexHome,
          [
            "sandbox",
            "--config",
            "permissions.codex_security_scan.network.enabled=true",
            "--permission-profile",
            "codex_security_scan",
            "--cd",
            workspace,
            node!,
            "-e",
            "require('node:fs').writeFileSync(process.argv[1], 'probe')",
            path,
          ],
          environment,
        );

      const allowed = join(workspace, "inside.txt");
      const permitted = attemptWrite(allowed);
      const outside = join(root, "outside.txt");
      expect(attemptWrite(outside).exitCode).not.toBe(0);
      await expect(stat(outside)).rejects.toMatchObject({ code: "ENOENT" });
      const stateFile = join(stateDirectory, "outside.txt");
      expect(attemptWrite(stateFile).exitCode).not.toBe(0);
      await expect(stat(stateFile)).rejects.toMatchObject({ code: "ENOENT" });
      if (permitted.exitCode !== 0) {
        const details = new TextDecoder().decode(permitted.stderr);
        if (linuxSandboxUnavailable(details)) {
          expect(runPinnedCodex(codexHome, ["features", "list"]).exitCode).toBe(
            0,
          );
          return;
        }
        throw new Error(
          `The pinned Codex CLI rejected an allowed scan write: ${await sandboxFailureDetails(codexHome, details)}`,
        );
      }
      expect(await readFile(allowed, "utf8")).toBe("probe");

      const repository = join(root, "repository");
      await mkdir(repository);
      await writeFile(join(repository, "fixture.txt"), "synthetic source\n");
      const inventory = join(workspace, "in-scope-files.txt");
      const helper = runPinnedCodex(
        codexHome,
        [
          "sandbox",
          "--config",
          "permissions.codex_security_scan.network.enabled=true",
          // Mirror the SDK launch. Windows needs named read roots for a
          // private checkout and the plugin containing the helper.
          ...(process.platform === "win32"
            ? [
                "--config",
                "permissions.codex_security_scan.filesystem=" +
                  inlineToml({
                    ":root": "read",
                    ":workspace_roots": "write",
                    [codexHome]: { ".": "deny" },
                    [repository]: { ".": "read" },
                    [PLUGIN_ROOT]: { ".": "read" },
                  }),
              ]
            : []),
          "--permission-profile",
          "codex_security_scan",
          "--cd",
          workspace,
          nodeCommand().command,
          join(PLUGIN_ROOT, "mcp", "helpers.mjs"),
          "generate-in-scope-files",
          "--repo",
          repository,
          "--scope",
          ".",
          "--out",
          inventory,
        ],
        environment,
      );
      expect(helper.exitCode, new TextDecoder().decode(helper.stderr)).toBe(0);
      const inventoryPaths = (await readFile(inventory, "utf8"))
        .trim()
        .split(/\r?\n/u)
        .map((path) => resolve(repository, path));
      expect(inventoryPaths).toEqual([join(repository, "fixture.txt")]);
      await requireSecureCredentialHome(codexHome);
      expect(
        await prepareCodexSecurityCredentialHome({
          CODEX_SECURITY_STATE_DIR: stateDirectory,
        }),
      ).toBe(codexHome);
    },
  );

  test.skipIf(skipNativeSandboxTests)(
    "reads policy source without exposing credentials or changing host files",
    async () => {
      const { root, codexHome, stateDirectory, environment } =
        await scanSandboxFixture();
      const source = join(root, "repository", "component");
      await mkdir(source, { recursive: true });
      const sourceFile = join(source, "fixture.txt");
      await writeFile(sourceFile, "source");
      const gitMetadata = join(source, ".git");
      policyGit(source, "init", "--quiet");
      const privateConfig = join(stateDirectory, "worker-config.json");
      await writeFile(privateConfig, "SYNTHETIC_PRIVATE");
      const ambientHome = join(root, "ambient [home]{set}");
      await mkdir(ambientHome);
      const ambientCredentials = [
        join(ambientHome, "auth.json"),
        join(ambientHome, "config.toml"),
        join(ambientHome, "codex_security_synthetic.config.toml"),
        join(ambientHome, ".synthetic.config.toml.tmp"),
      ];
      const plugin = await policyPlugin(ambientHome, "");
      const guidance = join(plugin, "references", "security-guidance.md");
      const runtime = preparedRuntime(codexHome);
      const artifacts = join(ambientHome, "state", "policies");
      const captured = new Error("Captured policy command");
      let overrides: string[] = [];
      let roots: string[] = [];
      let policy = "";
      await using client = new CodexSecurity(
        {},
        {
          environment: {
            CODEX_HOME: ambientHome,
            CODEX_SECURITY_STATE_DIR: stateDirectory,
          },
          prepareRuntime: async () => ({
            ...runtime,
            deepScanConfigPath: privateConfig,
            plugin: {
              ...runtime.plugin,
              pluginRoot: plugin,
              installedRoot: plugin,
            },
          }),
          repositoryRevision: async () => "fixture",
          createCodex: (settings: CodexOptions) => ({
            startThread(options: ThreadOptions) {
              policy = String(settings.config!["default_permissions"]);
              overrides = settings.configOverrides!;
              roots = options.additionalDirectories!;
              throw captured;
            },
          }),
        },
      );
      await expect(
        client.generatePolicy(source, { outputDir: artifacts }),
      ).rejects.toThrow(captured.message);
      if (process.platform === "win32") {
        // Native read ACLs are applied in the background. Initialize with the
        // scan profile, whose workspace grants are synchronous, then wait
        // before checking the read-only profile in this private fixture.
        const setup = runPinnedCodex(
          codexHome,
          [
            "sandbox",
            "--permission-profile",
            "codex_security_scan",
            "--cd",
            artifacts,
            join(
              process.env["SystemRoot"] ?? "C:\\Windows",
              "System32",
              "cmd.exe",
            ),
            "/d",
            "/c",
            "exit",
            "0",
          ],
          environment,
        );
        expect(setup.exitCode, new TextDecoder().decode(setup.stderr)).toBe(0);
        await waitForWindowsSandboxSetup();
      }
      const filesystem = (
        parse(overrides.join("\n"))["permissions"] as Record<
          string,
          { filesystem: JsonObject }
        >
      )["codex_security_policy"]!.filesystem;
      // Unix "codex sandbox" ignores --add-dir. Give the debug command the
      // same read roots as the policy thread. On Windows the SDK includes
      // these in the permissions it sends to Codex.
      if (process.platform !== "win32")
        for (const dir of roots) filesystem[dir] = { ".": "read" };
      const permission =
        "permissions.codex_security_policy.filesystem=" +
        inlineToml(filesystem);
      const evidence = join(artifacts, "previous-SECURITY.md");
      await writeFile(evidence, "original");
      type Probe = [
        operation: "read" | "write",
        path: string,
        allowed?: boolean,
      ];
      const probe = (profile: string, probes: Probe[]) => {
        const env: NodeJS.ProcessEnv = { ...environment };
        const windows = process.platform === "win32";
        const code = probes
          .map(([operation, path], index) => {
            const key = "POLICY_PATH_" + index;
            env[key] = path;
            if (windows) {
              const command =
                operation === "read"
                  ? `$null = Get-Content -LiteralPath $env:${key} -Raw -ErrorAction Stop`
                  : `Set-Content -LiteralPath $env:${key} -Value 'probe' -NoNewline -ErrorAction Stop`;
              return `try { ${command}; 'ok' } catch { 'denied' }`;
            }
            const command =
              operation === "read"
                ? `cat "$${key}" >/dev/null`
                : `printf probe > "$${key}"`;
            return `if ${command}; then echo ok; else echo denied; fi`;
          })
          .join("\n");
        const command = windows
          ? [
              join(
                process.env["SystemRoot"] ?? "C:\\Windows",
                "System32",
                "WindowsPowerShell",
                "v1.0",
                "powershell.exe",
              ),
              "-NoLogo",
              "-NoProfile",
              "-NonInteractive",
              "-Command",
              code,
            ]
          : ["/bin/sh", "-c", code];
        const result = runPinnedCodex(
          codexHome,
          [
            "sandbox",
            "--permission-profile",
            profile,
            "--config",
            permission,
            "--cd",
            artifacts,
            ...command,
          ],
          env,
        );
        const stderr = new TextDecoder().decode(result.stderr);
        if (linuxSandboxUnavailable(stderr)) return false;
        expect(result.exitCode, stderr).toBe(0);
        const responses = new TextDecoder()
          .decode(result.stdout)
          .trim()
          .split(/\r?\n/u);
        expect(responses).toHaveLength(probes.length);
        probes.forEach(([operation, path, allowed], index) => {
          // Linux may create a file inside a private tmpfs. Check the host below.
          if (allowed === undefined && !windows) return;
          expect(responses[index], operation + " " + path + " " + stderr).toBe(
            allowed ? "ok" : "denied",
          );
        });
        return true;
      };
      // Applying the credential glob before login must not materialize directories.
      if (!probe(policy, [["read", evidence, true]])) return;
      for (const path of ambientCredentials)
        await expect(stat(path)).rejects.toMatchObject({ code: "ENOENT" });
      const privatePaths = [
        join(codexHome, "private.txt"),
        join(gitMetadata, "config"),
        privateConfig,
        ...ambientCredentials,
      ];
      for (const path of privatePaths)
        await writeFile(path, "SYNTHETIC_PRIVATE");
      const sibling = join(root, "repository", "sibling.txt");
      await writeFile(sibling, "sibling");
      const allowed = join(artifacts, "inside.txt");
      const newPaths = [
        allowed,
        join(root, "outside.txt"),
        join(stateDirectory, "policy.txt"),
        join(codexHome, "policy.txt"),
      ];
      expect(
        probe(policy, [
          ["read", sourceFile, true],
          ["read", guidance, true],
          ["read", sibling, process.platform === "win32"],
          ...privatePaths.map((path): Probe => ["read", path, false]),
          ...[sourceFile, evidence, ...newPaths].map((path): Probe => [
            "write",
            path,
          ]),
        ]),
      ).toBe(true);
      expect(await readFile(sourceFile, "utf8")).toBe("source");
      expect(await readFile(evidence, "utf8")).toBe("original");
      for (const path of newPaths)
        await expect(stat(path)).rejects.toMatchObject({ code: "ENOENT" });
      expect(probe("codex_security_scan", [["write", allowed, true]])).toBe(
        true,
      );
      expect(await readFile(allowed, "utf8")).toBe("probe");
      await requireSecureCredentialHome(codexHome);
    },
  );

  test("writes selected profile sandbox settings accepted by the pinned Codex CLI", async () => {
    const root = await temporaryDirectory();
    const path = join(root, "config.toml");
    const config = await mergedCodexConfig({
      codexOverrides: {
        profile: "elevated",
        profiles: {
          elevated: {
            features: { elevated_windows_sandbox: true },
          },
        },
      },
    });
    await writeCodexConfig(path, resolveCodexProfile(config));

    expect(parse(await readFile(path, "utf8"))).toMatchObject({
      features: { elevated_windows_sandbox: true },
      windows: { sandbox: "elevated" },
    });

    const result = runPinnedCodex(root, ["mcp", "list", "--json"]);
    if (result.exitCode !== 0) {
      throw new Error(
        `The pinned Codex CLI rejected the selected Windows sandbox profile: ${new TextDecoder().decode(result.stderr)}`,
      );
    }
    expect(result.exitCode).toBe(0);
    expect(result.stdout.length).toBeGreaterThan(0);
  });

  test("rejects prototype-bearing override keys", async () => {
    for (const key of ["__proto__", "constructor", "prototype"]) {
      await expect(
        mergedCodexConfig({
          codexOverrides: JSON.parse(
            `{"features":{"custom":[{"${key}":{"polluted":true}}]}}`,
          ),
        }),
      ).rejects.toThrow(`Invalid Codex override key: ${key}`);
    }
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });

  test("rejects non-object overrides with a configuration error", async () => {
    for (const codexOverrides of [null, [], false, 1, "invalid"]) {
      await expect(
        mergedCodexConfig({ codexOverrides } as never),
      ).rejects.toThrow("codexOverrides must be an object");
    }
  });

  test("protects nested defaults from mutation by callers", async () => {
    const features = DEFAULT_CODEX_CONFIG["features"] as Record<
      string,
      JsonObject
    >;
    expect(() => {
      features["multi_agent_v2"]!["enabled"] = false;
    }).toThrow();
    expect(await mergedCodexConfig({})).toMatchObject({
      model: "gpt-5.6-sol",
      model_reasoning_effort: "xhigh",
      model_reasoning_summary: "detailed",
      show_raw_agent_reasoning: true,
      approval_policy: "on-request",
      approvals_reviewer: "auto_review",
      cli_auth_credentials_store: "auto",
      features: {
        goals: true,
        multi_agent_v2: {
          enabled: true,
          max_concurrent_threads_per_session: 9,
        },
      },
      windows: { sandbox: "elevated" },
    });
  });

  test.each([
    [{ features: false }, "features must be a TOML table"],
    [{ features: { plugins: false } }, "owns plugin loading configuration"],
    [
      { profiles: { unused: { plugins: {} } } },
      "owns plugin loading configuration",
    ],
    [
      { profiles: { unused: { marketplaces: {} } } },
      "owns plugin loading configuration",
    ],
    [
      { agents: { max_threads: 2 } },
      "features.multi_agent_v2.max_concurrent_threads_per_session",
    ],
    [{ profiles: { unused: { agents: { max_threads: 2 } } } }, "legacy v1"],
    [
      {
        profile: "review",
        profiles: {
          review: { features: { multi_agent_v2: { enabled: false } } },
        },
      },
      "cannot be disabled",
    ],
  ] as const)(
    "rejects incompatible native settings %j",
    async (codexOverrides, message) => {
      await expect(mergedCodexConfig({ codexOverrides })).rejects.toThrow(
        message,
      );
    },
  );

  test("discards private settings after a failed replacement and permits retry", async () => {
    const home = await temporaryDirectory();
    const path = join(home, "config.toml");
    await mkdir(path);
    await expect(writeCodexConfig(path, { model: "first" })).rejects.toThrow();
    expect(await readdir(home)).toEqual(["config.toml"]);
    await rmdir(path);
    await writeCodexConfig(path, { model: "second" });
    expect(parse(await readFile(path, "utf8"))).toEqual({ model: "second" });
  });

  test("writes nested hook tables and numeric overrides as private TOML", async () => {
    const path = join(await temporaryDirectory(), "home", "config.toml");
    const config = {
      max_safe: Number.MAX_SAFE_INTEGER,
      fractional: 1.5,
      exponent: 1e-7,
      hooks: {
        SessionStart: [
          { matcher: "*", hooks: [{ type: "command", command: "echo hi" }] },
        ],
      },
    };
    await writeCodexConfig(path, config);
    expect(parse(await readFile(path, "utf8"))).toEqual(config);
    if (process.platform !== "win32")
      expect((await stat(path)).mode & 0o777).toBe(0o600);
  });

  test.skipIf(process.platform === "win32")(
    "keeps atomic TOML output readable under a restrictive umask",
    async () => {
      const root = await temporaryDirectory();
      const path = join(root, "config.toml");
      const previous = process.umask(0o777);
      try {
        await writeCodexConfig(path, { model: "test" });
      } finally {
        process.umask(previous);
      }
      expect((await stat(path)).mode & 0o777).toBe(0o600);
      expect(await readFile(path, "utf8")).toContain('model = "test"');
    },
  );
});
