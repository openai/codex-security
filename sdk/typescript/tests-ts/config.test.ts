import type { CodexOptions, ThreadOptions } from "@openai/codex-sdk";
import { preparedRuntime } from "./support/api-events.js";
import { InternalSecurity } from "./support/internal-security.js";
import { policyGit, policyPlugin, PYTHON } from "./support/security-policy.js";
import { nodeCommand } from "./support/shell.js";
import { mkdir, readFile, readdir, stat, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, test } from "bun:test";
import { parse } from "smol-toml";
import { scanRuntimeCodexConfig } from "../src/api.js";
import {
  type JsonObject,
  inlineToml,
  quoteTomlString,
  modelProviderConfigOverride,
  resolveCodexProfile,
  resolveCommandAuthConfig,
  scanPricingContext,
  scanModelConfiguration,
  scanModelProvider,
  scanProviderEnvKey,
} from "../src/config.js";
import {
  ConfigurationError,
  DEFAULT_CODEX_CONFIG,
  mergedCodexConfig,
  writeCodexConfig,
} from "../src/index.js";
import {
  prepareCodexSecurityCredentialHome,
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

function shouldScheduleNativeSandboxTests(
  platform: NodeJS.Platform,
  environment: NodeJS.ProcessEnv,
): boolean {
  if (platform !== "win32") return true;
  const setting =
    environment["CODEX_SECURITY_TEST_WINDOWS_SANDBOX"]?.toLowerCase();
  if (setting === "1" || setting === "true") return true;
  if (setting === "0" || setting === "false") return false;
  return (
    environment["GITHUB_ACTIONS"] === "true" &&
    environment["RUNNER_ENVIRONMENT"] === "github-hosted"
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
  test("uses the sign-in settings from the user's Codex config below explicit overrides", async () => {
    const home = await temporaryDirectory();
    expect(
      (await mergedCodexConfig({}, home))["cli_auth_credentials_store"],
    ).toBe("auto");
    await writeFile(
      join(home, "config.toml"),
      [
        'cli_auth_credentials_store = "file"',
        'forced_login_method = "chatgpt"',
        'model = "ambient-model"',
      ].join("\n"),
    );

    const config = await mergedCodexConfig({}, home);
    expect(config).toMatchObject({
      cli_auth_credentials_store: "file",
      forced_login_method: "chatgpt",
    });
    expect(config["model"]).toBe(DEFAULT_CODEX_CONFIG["model"]);
    expect(
      (
        await mergedCodexConfig(
          { codexOverrides: { cli_auth_credentials_store: "keyring" } },
          home,
        )
      )["cli_auth_credentials_store"],
    ).toBe("keyring");
  });

  test("inherits model, effort and provider independently from the selected profile", () => {
    const root = {
      model: "root",
      model_reasoning_effort: "low",
      model_provider: "openai",
      profiles: {
        cloud: { model: "cloud-model", model_provider: "amazon-bedrock" },
        careful: { model_reasoning_effort: "high" },
      },
    };
    for (const [profile, model, reasoningEffort, provider] of [
      ["cloud", "cloud-model", "low", "amazon-bedrock"],
      ["careful", "root", "high", "openai"],
      ["missing", "root", "low", "openai"],
    ] as const) {
      expect(scanModelConfiguration({ ...root, profile })).toEqual({
        model,
        reasoningEffort,
      });
      expect(scanModelProvider({ ...root, profile })).toBe(provider);
    }
    expect(scanModelProvider({})).toBeUndefined();
  });

  test("loads a native profile below explicit scan overrides", async () => {
    const home = await temporaryDirectory();
    await writeFile(
      join(home, "review.config.toml"),
      'model = "profile-model"\nmodel_reasoning_effort = "high"\nmodel_provider = "synthetic"\n',
    );
    const config = await mergedCodexConfig(
      {
        codexOverrides: {
          profile: "review",
          model: "explicit-model",
        },
      },
      home,
    );

    expect(scanModelConfiguration(config)).toEqual({
      model: "explicit-model",
      reasoningEffort: "high",
    });
    expect(scanModelProvider(config)).toBe("synthetic");
    expect(resolveCodexProfile(config)).not.toHaveProperty("profile");
  });

  test("anchors inherited native profile paths before merging explicit paths and clearing nullable fields", async () => {
    const home = await temporaryDirectory();
    await writeFile(
      join(home, "review.config.toml"),
      `
model_instructions_file = "instructions.md"
experimental_compact_prompt_file = "compact.md"
model_catalog_json = "catalog.json"
sqlite_home = "db"
log_dir = "logs"
[agents.reviewer]
description = "Reviewer"
config_file = "agents/reviewer.toml"
[[skills.config]]
path = "skill/SKILL.md"
enabled = false
[[skills.config]]
path = "~/default/SKILL.md"
enabled = true
`,
    );
    const inherited = await mergedCodexConfig(
      { codexOverrides: { profile: "review" } },
      home,
    );
    expect(inherited).toMatchObject({
      model_instructions_file: join(home, "instructions.md"),
      experimental_compact_prompt_file: join(home, "compact.md"),
      model_catalog_json: join(home, "catalog.json"),
      sqlite_home: join(home, "db"),
      log_dir: join(home, "logs"),
      agents: { reviewer: { config_file: join(home, "agents/reviewer.toml") } },
      skills: {
        config: [
          { path: join(home, "skill/SKILL.md"), enabled: false },
          { path: "~/default/SKILL.md", enabled: true },
        ],
      },
    });
    const overrides = {
      profile: "review",
      model_instructions_file: "explicit.md",
      log_dir: null,
      agents: { reviewer: { config_file: "explicit.toml" } },
      skills: { config: [{ path: "explicit/SKILL.md", enabled: true }] },
    };
    const original = structuredClone(overrides);
    const config = await mergedCodexConfig({ codexOverrides: overrides }, home);
    expect(config["log_dir"]).toBeNull();
    const path = join(home, "worker.toml");
    await writeCodexConfig(path, resolveCodexProfile(config));
    const worker = parse(await readFile(path, "utf8"));
    expect(worker).not.toHaveProperty("log_dir");
    expect(worker).toMatchObject({
      model_instructions_file: "explicit.md",
      model_catalog_json: join(home, "catalog.json"),
      agents: {
        reviewer: { description: "Reviewer", config_file: "explicit.toml" },
      },
    });
    expect(worker["skills"]).toEqual(original.skills);
    expect(overrides).toEqual(original);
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

  test("anchors TLS files for each native OTEL exporter and keeps explicit key paths relative", async () => {
    const home = await temporaryDirectory();
    await writeFile(
      join(home, "review.config.toml"),
      `
[otel.exporter.otlp-http.tls]
ca-certificate = "ca.pem"
client-private-key = "default.key"
[otel.trace_exporter.otlp-grpc.tls]
client-certificate = "trace.pem"
client-private-key = "trace.key"
[otel.metrics_exporter.otlp-http.tls]
client-private-key = "metrics.key"
ca-certificate = "~/metrics-ca.pem"
`,
    );
    const overrides = {
      profile: "review",
      otel: {
        exporter: {
          "otlp-http": { tls: { "client-private-key": "explicit.key" } },
        },
      },
    };
    const config = await mergedCodexConfig({ codexOverrides: overrides }, home);
    expect(config["otel"]).toEqual({
      exporter: {
        "otlp-http": {
          tls: {
            "ca-certificate": join(home, "ca.pem"),
            "client-private-key": "explicit.key",
          },
        },
      },
      trace_exporter: {
        "otlp-grpc": {
          tls: {
            "client-certificate": join(home, "trace.pem"),
            "client-private-key": join(home, "trace.key"),
          },
        },
      },
      metrics_exporter: {
        "otlp-http": {
          tls: {
            "ca-certificate": "~/metrics-ca.pem",
            "client-private-key": join(home, "metrics.key"),
          },
        },
      },
    });
  });

  test.each([undefined, "other helpers", "~/helpers"])(
    "retains inherited command auth cwd unless the profile overrides it: %s",
    async (cwd) => {
      const home = await temporaryDirectory();
      const config: JsonObject = {
        profile: "review",
        model_provider: "synthetic",
        model_providers: {
          synthetic: {
            auth: {
              command: "./token",
              cwd: "helpers",
              refresh_interval_ms: 1000,
            },
          },
        },
        profiles: {
          review: {
            model_providers: {
              synthetic: {
                auth: {
                  refresh_interval_ms: 2000,
                  ...(cwd === undefined ? {} : { cwd }),
                },
              },
            },
          },
        },
      };
      const saved = structuredClone(config);
      expect(
        resolveCodexProfile(resolveCommandAuthConfig(config, home)),
      ).toMatchObject({
        model_providers: {
          synthetic: {
            auth: {
              command: "./token",
              cwd: cwd?.startsWith("~") ? cwd : join(home, cwd ?? "helpers"),
              refresh_interval_ms: 2000,
            },
          },
        },
      });
      expect(config).toEqual(saved);
    },
  );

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

  test("rejects invalid model settings from the selected Codex profile", async () => {
    for (const [profile, message] of [
      [{ model: " " }, "model must be a nonempty string"],
      [{ model: 12 }, "model must be a nonempty string"],
      [
        { model_reasoning_effort: " " },
        "reasoning effort must be a nonempty string",
      ],
      [
        { model_reasoning_effort: false },
        "reasoning effort must be a nonempty string",
      ],
    ] as const) {
      const config = await mergedCodexConfig({
        codexOverrides: { profile: "review", profiles: { review: profile } },
      });

      expect(() => scanModelConfiguration(config)).toThrow(message);
    }
  });

  test("still requires root model and effort when the profile omits them", async () => {
    for (const field of ["model", "model_reasoning_effort"]) {
      const config = await mergedCodexConfig({
        codexOverrides: {
          [field]: null,
          profile: "review",
          profiles: { review: { model: null, model_reasoning_effort: null } },
        },
      });
      expect(() => scanModelConfiguration(config)).toThrow(ConfigurationError);
    }
  });

  const cloud = { model_provider: "amazon-bedrock" };
  const direct = { model_provider: "openai" };
  test.each([
    [direct, cloud, "none"],
    [cloud, { model: "provider-model" }, "none"],
    [cloud, direct, "detailed"],
    [{ ...direct, model_reasoning_summary: "concise" }, cloud, "concise"],
    [
      { ...cloud, model_reasoning_summary: "none" },
      { model_reasoning_summary: "auto" },
      "auto",
    ],
  ] as const)(
    "resolves reasoning summaries for root %j and profile %j",
    async (root, review, expected) => {
      const config = await mergedCodexConfig({
        codexOverrides: { ...root, profile: "review", profiles: { review } },
      });
      expect(resolveCodexProfile(config)).toMatchObject({
        model_reasoning_summary: expected,
        model_reasoning_effort: "xhigh",
      });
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
      await using client = new InternalSecurity(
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
          resolvePluginPython: async () => PYTHON,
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

test("HF defaults disable hosted search without overriding explicit settings", async () => {
  const config = await mergedCodexConfig({
    codexOverrides: { model_provider: "huggingface" },
  });
  expect(config["web_search"]).toBe("disabled");
  expect(config["model_reasoning_summary"]).toBe("none");
  expect(scanProviderEnvKey(config)).toBe("HF_TOKEN");
  const alternate = resolveCodexProfile(
    await mergedCodexConfig({
      codexOverrides: {
        model_provider: "openrouter",
        model_providers: { huggingface: { env_key: "WORKER_TOKEN" } },
      },
    }),
  );
  expect(alternate["model_providers"]).toMatchObject({
    huggingface: {
      wire_api: "responses",
      base_url: "https://router.huggingface.co/v1",
      env_key: "WORKER_TOKEN",
    },
  });
  expect(alternate["web_search"]).toBeUndefined();
  expect(config["model_providers"]).toMatchObject({
    huggingface: {
      name: "Hugging Face",
      base_url: "https://router.huggingface.co/v1",
      env_key: "HF_TOKEN",
      wire_api: "responses",
    },
  });
  const selected = resolveCodexProfile(
    await mergedCodexConfig({
      codexOverrides: {
        profile: "selected",
        profiles: {
          selected: {
            model_provider: "huggingface",
            web_search: "live",
            model_reasoning_summary: "auto",
            model_providers: {
              huggingface: {
                base_url: "https://private.example.test/v1",
                auth: { command: "private-token" },
              },
            },
          },
        },
      },
    }),
  );
  expect(selected["web_search"]).toBe("live");
  expect(selected["model_reasoning_summary"]).toBe("auto");
  expect(scanProviderEnvKey(selected)).toBeUndefined();
  expect(selected["model_providers"]).toEqual({
    huggingface: {
      base_url: "https://private.example.test/v1",
      auth: { command: "private-token" },
    },
  });
});

test.each(["https://custom.example.test/v1", undefined])(
  "native Hugging Face gateways keep their declared authentication with endpoint %s",
  async (url) => {
    for (const key of [undefined, "HF_TOKEN", "CUSTOM_TOKEN"]) {
      const provider: JsonObject = {
        name: "Custom gateway",
        wire_api: "responses",
      };
      if (url !== undefined) provider["base_url"] = url;
      if (key !== undefined) provider["env_key"] = key;
      const config = await mergedCodexConfig({
        codexOverrides: {
          model_provider: "huggingface",
          model_providers: { huggingface: provider },
        },
      });
      expect(config["model_providers"]).toEqual({ huggingface: provider });
      expect(scanProviderEnvKey(config)).toBe(key);
    }
  },
);

test.each([
  "model_providers.huggingface.base_url",
  "model_providers.huggingface",
  " model_providers.huggingface.base_url ",
  "\u0085model_providers.huggingface.base_url",
  "model_providers=",
])(
  "rejects an ambiguous Hugging Face override %s before launch",
  async (key) => {
    const selected = {
      model_provider: "huggingface",
      [key]: "https://custom.example.test/v1",
    };
    for (const codexOverrides of [
      selected,
      { profile: "review", profiles: { review: selected } },
    ] as JsonObject[]) {
      await expect(mergedCodexConfig({ codexOverrides })).rejects.toThrow(
        "nested model_providers table",
      );
    }
  },
);
