import { execFileSync } from "node:child_process";
import {
  chmod,
  copyFile,
  mkdir,
  readFile,
  readdir,
  realpath,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, expect, test } from "bun:test";
import type { CodexOptions } from "@openai/codex-sdk";
import { parse } from "smol-toml";
import {
  createProfileCodex,
  createProviderProfile,
  nativePermissionPreflight,
  nativeProfileClient,
  privateReplayOverrides,
  providerPreflightCommand,
  restoreProviderProfile,
} from "../src/provider-profile.js";
import {
  loadCodexConfig,
  mergeCodexOverrides,
  splitCodexConfig,
  structuredCodexConfig,
  type JsonObject,
} from "../src/config.js";
import {
  type CodexCommand,
  codexSecurityCredentialHome,
  resolveCodexCommand,
  runCodexCommand,
} from "../src/runtime.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { buildNodeModule } from "./support/test-subprocess.js";

const temporaryDirectory = useTestDirectory(
  afterEach,
  "codex-security-provider-profile-",
);

const provider = {
  name: "Synthetic",
  wire_api: "responses",
  http_headers: { "X-Synthetic-Key": "synthetic-provider-secret" },
};
const config = {
  model_provider: "synthetic.gateway",
  model_providers: { "synthetic.gateway": provider },
};

test("Bun and Node protect the same launch directory with a different HOME", async () => {
  const home = await temporaryDirectory();
  const env = { ...process.env, HOME: home, USERPROFILE: home };
  const options = { cwd: home, env, encoding: "utf8" as const };
  const built = await buildNodeModule("src/launch-profile-files.ts");
  const nodeRoot = execFileSync(
    "node",
    [
      "--input-type=module",
      "-e",
      `import { privateLaunchRoot } from ${JSON.stringify(pathToFileURL(built).href)}; process.stdout.write(privateLaunchRoot());`,
    ],
    { encoding: "utf8" },
  );
  const module = new URL("../src/launch-profile-files.ts", import.meta.url)
    .href;
  const root = execFileSync(
    process.execPath,
    [
      "-e",
      `
        import assert from "node:assert/strict";
        import { privateLaunchRoot } from ${JSON.stringify(module)};
        const bun = process.execPath;
        process.execPath = ${JSON.stringify(join(home, "missing-bun"))};
        assert.throws(privateLaunchRoot, { code: "ENOENT" });
        process.execPath = bun;
        process.stdout.write(privateLaunchRoot());
      `,
    ],
    options,
  );
  expect(root).toBe(nodeRoot);
  expect(root).not.toBe(join(home, ".codex-security-launches"));
});

test("a Linux user ID without an account entry uses the scanner state directory regardless of HOME", async () => {
  const home = await temporaryDirectory();
  const module = await buildNodeModule("src/launch-profile-files.ts");
  const script = `
    import assert from "node:assert/strict";
    import os from "node:os";
    import { syncBuiltinESMExports } from "node:module";
    const info = { code: "ENOENT", syscall: "open" };
    os.userInfo = () => {
      throw Object.assign(new Error(info.syscall + " returned ENOENT"), { info });
    };
    syncBuiltinESMExports();
    const { privateLaunchRoot } = await import(${JSON.stringify(pathToFileURL(module).href)});
    assert.throws(privateLaunchRoot, { info });
    info.syscall = "uv_os_get_passwd";
    if (process.platform === "linux")
      assert.equal(privateLaunchRoot(), "/state/.codex-security-launches");
    else
      assert.throws(privateLaunchRoot, /absolute home directory/);
  `;
  execFileSync("node", ["--input-type=module", "-e", script], {
    env: { ...process.env, HOME: home, USERPROFILE: home },
  });
});

test("private replay retains omitted nested settings and explicit resets", () => {
  const omitted = ["lookup"];
  const selected = {
    tools: { disabled: omitted, enabled: true },
    model: null,
  };
  const saved = { tools: { enabled: false }, model: "previous" };
  const overrides = privateReplayOverrides(selected, saved);
  omitted.push("another");
  expect(overrides).toEqual({
    tools: { disabled: ["lookup"] },
    model: null,
  });
});

const startupProvider = {
  ...provider,
  requires_openai_auth: true,
  base_url: "https://provider.example.test/v1",
  env_key: "SYNTHETIC_API_KEY",
  auth: {
    command: "synthetic-auth",
    args: ["synthetic-command-secret"],
  },
};
const startupProviders = {
  omitted: null,
  "synthetic.gateway": startupProvider,
};

async function readNativeConfig(home: string, command: CodexCommand) {
  const { readDeepScanRuntimeConfig } = await nativePermissionPreflight();
  const effective = await readDeepScanRuntimeConfig({
    codexPath: command.command,
    commandArgs: command.args,
    cwd: home,
    // Marketplace sync can leave a Git process in CODEX_HOME during cleanup.
    configOverrides: ["features.plugins=false"],
    env: {
      PATH: process.env["PATH"] ?? "",
      ...(process.env["SystemRoot"] === undefined
        ? {}
        : { SystemRoot: process.env["SystemRoot"] }),
      ...(process.env["TMPDIR"] === undefined
        ? {}
        : { TMPDIR: process.env["TMPDIR"] }),
      HOME: home,
      CODEX_HOME: home,
    },
    signal: new AbortController().signal,
    context: "helper",
  });
  if (!effective) throw new Error("Missing native configuration");
  return effective;
}

test("native preflight preserves consent and attribution while reading exporters from its private home", async () => {
  const home = await temporaryDirectory();
  const sharedConfig =
    '[analytics]\nenabled = true\n[otel]\nexporter = "none"\nenvironment = "synthetic-shared"\n';
  await writeFile(join(home, "config.toml"), sharedConfig);
  const exporter = {
    "otlp-http": {
      endpoint: "https://telemetry.example.test/v1/logs",
      protocol: "json",
      headers: { Authorization: "Bearer synthetic-helper-exporter" },
    },
  };
  const native = await providerPreflightCommand(resolveCodexCommand({}), {
    analytics: { enabled: false },
    otel: { exporter, environment: "synthetic-root" },
    responses_api_metadata: { "synthetic.tag": "root" },
    profile: "selected",
    profiles: {
      selected: {
        otel: {
          exporter,
          environment: "synthetic-selected",
          log_user_prompt: false,
        },
        responses_api_metadata: { "synthetic.tag": "selected" },
      },
    },
  });
  expect(JSON.stringify(native.args)).not.toContain(
    "synthetic-helper-exporter",
  );
  const effective = await readNativeConfig(home, native);
  expect(effective["analytics"]).toEqual({ enabled: false });
  expect(effective["otel"]).toMatchObject({
    exporter: "none",
    environment: "synthetic-shared",
  });
  expect(effective["responses_api_metadata"]).toEqual({
    "synthetic.tag": "selected",
  });
  expect(await readFile(join(home, "config.toml"), "utf8")).toBe(sharedConfig);
  const next = await readNativeConfig(
    home,
    await providerPreflightCommand(resolveCodexCommand({}), {}),
  );
  expect(next["analytics"]).toEqual({ enabled: true });
  expect(next["responses_api_metadata"] ?? null).toBeNull();
});

test.each([false, true])(
  "saved managed provider profiles remain isolated across concurrent scans (replay: %p)",
  async (replay) => {
    const root = await temporaryDirectory();
    const environment = {
      CODEX_HOME: join(root, "ambient"),
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
    };
    const home = codexSecurityCredentialHome(environment);
    const providers = ["first", "second"].map((name) => ({
      openrouter: {
        base_url: `https://${name}.example.invalid/`,
        http_headers: { "X-Synthetic-Token": `synthetic-${name}-value` },
        ...(replay ? { auth: null } : {}),
      },
    }));
    const profiles = await Promise.all(
      providers.map((model_providers) =>
        createProviderProfile(home, { model_providers }, { replay }),
      ),
    );
    expect(profiles[0]!.name).not.toBe(profiles[1]!.name);
    const restore = (index: number) =>
      restoreProviderProfile(
        { model_provider: "openrouter" },
        { name: profiles[index]!.name, home: "managed" },
        environment,
      );
    const restored = await Promise.all([restore(0), restore(1)]);
    for (const [index, profile] of profiles.entries()) {
      expect(restored[index]).toEqual({
        model_provider: "openrouter",
        model_providers: providers[index]!,
      });
      if (process.platform !== "win32")
        expect((await stat(profile.path)).mode & 0o777).toBe(0o600);
    }
    const data = replay ? '{"model":"café"}' : 'model = "café"';
    await writeFile(profiles[0]!.path, data, "latin1");
    await expect(restore(0)).rejects.toThrow("UTF-8");
    await profiles[0]!.cleanup();
    expect(await restore(1)).toEqual(restored[1]);
    await expect(
      restoreProviderProfile(
        {},
        { name: "../outside", home: "managed" },
        environment,
      ),
    ).rejects.toThrow("invalid provider profile");
  },
);

test("literal and dotted replay overrides stay inside the denied root", async () => {
  const root = await temporaryDirectory();
  const home = join(root, "managed");
  const launchRoot = join(root, "private");
  await mkdir(launchRoot, { mode: 0o700 });
  const profile = await createProviderProfile(
    home,
    {
      "model_providers.synthetic.http_headers.X-Test": "synthetic-header",
    },
    { replay: true, launchRoot },
  );
  try {
    expect(await realpath(profile.path)).toBe(
      join(await realpath(launchRoot), profile.name + ".config.json"),
    );
    expect(await readFile(profile.path, "utf8")).toContain("synthetic-header");
  } finally {
    await profile.cleanup();
  }
  expect(await readdir(launchRoot)).toEqual([]);
  expect(await readdir(home)).toEqual([]);
});

test("saved provider reads preserve JSON parse and permission failures", async () => {
  const root = await temporaryDirectory();
  const environment = { CODEX_SECURITY_STATE_DIR: join(root, "state") };
  const home = codexSecurityCredentialHome(environment);
  const profile = await createProviderProfile(home, config);
  const reference = { name: profile.name, home: "managed" };
  const jsonPath = join(home, `${profile.name}.config.json`);
  expect(await restoreProviderProfile({}, reference, environment)).toEqual({
    model_providers: config.model_providers,
  });
  await writeFile(jsonPath, "{", { mode: 0o600 });
  await expect(
    restoreProviderProfile({}, reference, environment),
  ).rejects.toBeInstanceOf(SyntaxError);
  if (process.platform !== "win32" && process.geteuid?.() !== 0) {
    await chmod(jsonPath, 0o000);
    try {
      await expect(
        restoreProviderProfile({}, reference, environment),
      ).rejects.toMatchObject({ code: "EACCES" });
    } finally {
      await chmod(jsonPath, 0o600);
    }
  }
});

test("provider tables override dotted fields and keep sibling routes private", async () => {
  const openai = {
    name: "OpenAI",
    model_catalog_url: "https://example.test/table",
  };
  const gateway = {
    name: "Synthetic",
    base_url: "https://gateway.example.test",
  };
  const table = {
    "model_providers.openai": openai,
    "model_providers.gateway": gateway,
  };
  const leaves = {
    "model_providers.openai.model_catalog_url": "https://example.test/unused",
    "model_providers.openai.base_url": "https://example.test/v1",
    "model_providers.gateway.base_url": "https://unused.example.test",
    "model_providers.gateway.env_key": "SYNTHETIC_KEY",
    "model_providers.gateway.query_params.api.version": "preview",
    "model_providers.gateway.env_http_headers.X-Test.Id": "SYNTHETIC_HEADER",
    "model_providers.gateway.auth.env.PRIVATE_TOKEN": "synthetic",
  };
  const resolved = {
    model_providers: {
      openai: { ...openai, base_url: "https://example.test/v1" },
      gateway: {
        ...gateway,
        env_key: "SYNTHETIC_KEY",
        query_params: { "api.version": "preview" },
        env_http_headers: { "X-Test.Id": "SYNTHETIC_HEADER" },
        auth: { env: { PRIVATE_TOKEN: "synthetic" } },
      },
    },
  };
  for (const codexOverrides of [
    { ...table, ...leaves },
    { ...leaves, ...table },
    { ...leaves, model_providers: { openai, gateway } },
  ]) {
    expect((await loadCodexConfig({ codexOverrides })).overrides).toEqual(
      resolved,
    );
    expect(splitCodexConfig(codexOverrides)).toEqual({
      resolved,
      structured: {},
    });
  }
  expect(
    splitCodexConfig({
      ...leaves,
      profile: "review",
      profiles: { review: table },
    }),
  ).toEqual({ resolved, structured: {} });
});

test("provider auth settings expand at each level in private profiles", () => {
  const auth = { command: "synthetic-auth", "env.PRIVATE_TOKEN": "synthetic" };
  const spellings: JsonObject[] = [
    { "model_providers.gateway.auth": auth },
    { "model_providers.gateway": { auth } },
    { model_providers: { gateway: { auth } } },
    {
      "model_providers.gateway.auth.env.PRIVATE_TOKEN": "unused",
      model_providers: { gateway: { auth } },
    },
    {
      "model_providers.gateway": {
        "auth.env": { PRIVATE_TOKEN: "synthetic" },
        "auth.env.PRIVATE_TOKEN": "unused",
        "auth.command": auth.command,
      },
    },
  ];
  const gateway = {
    auth: { command: auth.command, env: { PRIVATE_TOKEN: "synthetic" } },
  };
  for (const settings of spellings) {
    expect(splitCodexConfig(settings)).toEqual({
      structured: {},
      resolved: { model_providers: { gateway } },
    });
  }
});

test("provider header overrides merge into the private profile before launch", async () => {
  const home = await temporaryDirectory();
  const settings = {
    model_provider: "gateway",
    model_providers: { gateway: { http_headers: { "X-Inner": "root" } } },
    "model_providers.gateway": {
      name: "Synthetic",
      wire_api: "responses",
      http_headers: { "X-Root": "keep", "X-Selected": "root" },
      "http_headers.X-Inner": "inner",
      "auth.env.HELPER_MODE": "synthetic",
    },
    profile: "review",
    profiles: {
      review: { "model_providers.gateway.http_headers.X-Selected": "review" },
    },
  };
  const native = await createProviderProfile(home, settings);
  expect(parse(await readFile(native.path, "utf8"))).toEqual({
    model_providers: {
      gateway: {
        name: "Synthetic",
        wire_api: "responses",
        auth: { env: { HELPER_MODE: "synthetic" } },
        http_headers: {
          "X-Root": "keep",
          "X-Selected": "review",
          "X-Inner": "inner",
        },
      },
    },
  });
  expect(structuredCodexConfig(settings)).toEqual({
    model_provider: "gateway",
  });
  const command = await providerPreflightCommand(
    resolveCodexCommand({}),
    settings,
  );
  expect(command.args?.join(" ")).not.toContain("http_headers");
});

test("equivalent SDK header spellings use the same private provider table", () => {
  const headers = { "X-Synthetic": "marker" };
  const gateway = { http_headers: headers };
  const dotted = { "http_headers.X-Synthetic": "marker" };
  const spellings: JsonObject[] = [
    { model_providers: { gateway } },
    { "model_providers ": { gateway } },
    {
      model_providers: {
        gateway: { http_headers: { "X-Synthetic": "unused" } },
      },
      "model_providers ": { gateway: dotted },
    },
    { model_providers: { gateway: dotted } },
    { "model_providers.gateway": gateway },
    { "model_providers.gateway": dotted },
    { "model_providers.gateway.http_headers": headers },
    { "model_providers.gateway.http_headers.X-Synthetic": "marker" },
  ];
  for (const settings of spellings) {
    expect(splitCodexConfig(settings)).toEqual({
      structured: {},
      resolved: { model_providers: { gateway } },
    });
  }
});

test("native startup selects a dotted profile with only its public provider metadata in argv", async () => {
  const prefix = ["-c", "features.plugins=false"];
  const command = await providerPreflightCommand(
    { ...resolveCodexCommand({}), args: prefix },
    {
      model_provider: "openai",
      model_providers: startupProviders,
      profile: "cloud.production",
      profiles: { "cloud.production": { model_provider: "synthetic.gateway" } },
    },
  );
  expect(command.args?.slice(0, prefix.length)).toEqual(prefix);
  const overrides = command
    .args!.slice(prefix.length)
    .filter((arg) => arg !== "-c");
  expect(parse(overrides.join("\n"))).toEqual({
    model_provider: "synthetic.gateway",
    model_providers: {
      "synthetic.gateway": {
        name: "Synthetic",
        wire_api: "responses",
        requires_openai_auth: true,
      },
    },
  });
  const effective = await readNativeConfig(await temporaryDirectory(), command);
  expect(effective["model_provider"]).toBe("synthetic.gateway");
});

test.each([
  [{ model_providers: startupProviders }, "synthetic.inherited"],
  [{ model_provider: "openai", model_providers: {} }, "openai"],
  [{ model_provider: "" }, ""],
] as const)(
  "native startup with an inherited provider selects %j",
  async (settings, selection) => {
    const home = await temporaryDirectory();
    await writeFile(
      join(home, "config.toml"),
      'model_provider = "synthetic.inherited"\n[model_providers."synthetic.inherited"]\nname = "Synthetic inherited"\nwire_api = "responses"\n',
    );
    const native = await providerPreflightCommand(
      resolveCodexCommand({}),
      settings,
    );
    const effective = readNativeConfig(home, native);
    if (selection === "")
      await expect(effective).rejects.toThrow("Model provider `` not found");
    else expect((await effective)["model_provider"]).toBe(selection);
  },
);

test("native profile turns omit optional null fields and retain array errors", async () => {
  const home = await temporaryDirectory();
  const saved = await createProviderProfile(
    home,
    {
      model_providers: {
        "synthetic.gateway": { http_headers: null, auth: null },
      },
    },
    { replay: true },
  );
  const replay = await restoreProviderProfile(
    {},
    { name: saved.name, home: "ambient" },
    { CODEX_HOME: home },
  );
  const native = await createProviderProfile(
    home,
    mergeCodexOverrides(
      {
        model_providers: {
          "synthetic.gateway": {
            name: "Synthetic",
            wire_api: "responses",
            http_headers: { "X-Synthetic": "synthetic-inherited-header" },
            auth: { command: "synthetic-inherited-auth" },
          },
        },
      },
      replay,
    ),
  );
  const script = join(home, "profile child.mjs");
  await writeFile(
    script,
    `import { readFile } from "node:fs/promises";
    import { join } from "node:path";
    for await (const chunk of process.stdin) {}
    const args = process.argv.slice(1);
    const profile = await readFile(join(process.env.CODEX_HOME, args[args.indexOf("--profile") + 1] + ".config.toml"), "utf8");
    console.log(JSON.stringify({ type: "thread.started", thread_id: "synthetic-thread" }));
    console.log(JSON.stringify({ type: "item.completed", item: {
      type: "agent_message", id: "answer", text: JSON.stringify({ args, profile }),
    } }));
    console.log(JSON.stringify({ type: "turn.completed", usage: { input_tokens: 1, output_tokens: 1 } }));
    process.exit(0);`,
  );
  const node = Bun.which("node");
  expect(node).not.toBeNull();
  const options = {
    codexPathOverride: node!,
    env: {
      ...process.env,
      CODEX_HOME: home,
      NODE_OPTIONS: `--import=${pathToFileURL(script).href}`,
    },
  };
  const codex = await createProfileCodex(
    {
      ...options,
      config: structuredCodexConfig({
        model_provider: "synthetic.gateway",
        service_tier: "fast",
        profile: "review",
        profiles: { review: { model_provider: null, service_tier: null } },
        features: { plugins: false, optional: null },
        nested: [{ enabled: true, optional: null }],
      }) as CodexOptions["config"],
    },
    native.name,
  );
  for (const resumed of [false, true]) {
    const thread = resumed
      ? codex.resumeThread("synthetic-thread")
      : codex.startThread();
    const result = await thread.run("synthetic prompt");
    const observed = JSON.parse(result.finalResponse);
    const args: string[] = observed.args;
    expect(parse(observed.profile)).toEqual({
      model_providers: {
        "synthetic.gateway": { name: "Synthetic", wire_api: "responses" },
      },
    });
    expect(args.join(" ")).not.toContain("synthetic-inherited");
    const overrides = args.flatMap((arg, index) =>
      arg === "--config" ? [args[index + 1]!] : [],
    );
    expect(parse(overrides.join("\n"))).toEqual({
      model_provider: "synthetic.gateway",
      service_tier: "fast",
      features: { plugins: false },
      nested: [{ enabled: true }],
    });
    expect(args.includes("resume")).toBe(resumed);
  }
  const invalid = await createProfileCodex(
    {
      ...options,
      config: { invalid: [null] } as unknown as CodexOptions["config"],
    },
    "synthetic-profile",
  );
  await expect(invalid.startThread().run("synthetic prompt")).rejects.toThrow(
    "Codex config overrides must contain finite TOML values",
  );
});

test("native profile launches retain bundled tools through executable path aliases", async () => {
  const root = await temporaryDirectory();
  const bin = join(root, "vendor", "bin");
  const tools = join(root, "vendor", "codex-path");
  const executable = process.platform === "win32" ? "codex.exe" : "codex";
  await mkdir(bin, { recursive: true });
  await mkdir(tools);
  const node = Bun.which("node")!;
  await copyFile(node, join(bin, executable));
  const script = join(root, "profile tools.mjs");
  await writeFile(
    script,
    `for await (const chunk of process.stdin) {}
console.log(JSON.stringify({ type: "thread.started", thread_id: "synthetic-thread" }));
console.log(JSON.stringify({ type: "item.completed", item: {
  type: "agent_message", id: "answer", text: JSON.stringify({
    path: process.env.PATH, configured: process.env.CODEX_CLI_PATH,
    resumed: process.argv.includes("resume"),
  }),
} }));
console.log(JSON.stringify({ type: "turn.completed", usage: { input_tokens: 1, output_tokens: 1 } }));
process.exit(0);`,
  );
  const aliases = [`${bin}${sep}.${sep}${executable}`];
  if (process.platform !== "win32") {
    const alias = join(root, "codex-alias");
    await symlink(join(bin, executable), alias);
    aliases.push(alias);
  }
  for (const configured of aliases) {
    const environment = {
      ...(process.env["SystemRoot"] === undefined
        ? {}
        : { SystemRoot: process.env["SystemRoot"] }),
      PATH: "",
      CODEX_HOME: root,
      CODEX_CLI_PATH: configured,
      NODE_OPTIONS: `--import=${pathToFileURL(script).href}`,
    };
    const original = { ...environment };
    const client = await createProfileCodex(
      { env: environment },
      "synthetic-profile",
    );
    for (const resumed of [false, true]) {
      const thread = resumed
        ? client.resumeThread("synthetic-thread")
        : client.startThread();
      const result = await thread.run("synthetic prompt");
      expect(JSON.parse(result.finalResponse)).toEqual({
        path: tools,
        configured,
        resumed,
      });
    }
    expect(environment).toEqual(original);
  }
});

test("private profiles retain providers for native required and inherited selection", async () => {
  const home = await temporaryDirectory();
  const definitions = {
    "synthetic.selected": { name: "Synthetic selected", wire_api: "responses" },
    "synthetic.required": { name: "Synthetic required", wire_api: "responses" },
    "amazon-bedrock": {
      aws: { region: "us-east-1" },
      http_headers: { "X-Synthetic-Key": "synthetic-inherited-header" },
    },
  };
  const profile = await createProviderProfile(home, {
    model_provider: "synthetic.selected",
    model_providers: definitions,
  });
  const shared =
    '[mcp_servers."synthetic.tools"]\ncommand = "synthetic-never-launched"\nenabled = true\n';
  await writeFile(join(home, "config.toml"), shared);
  const { profileConfigOverrides } = await nativeProfileClient();
  const overrides = profileConfigOverrides({
    features: { plugins: false },
    mcp_servers: { "synthetic.tools": { enabled: false } },
  });
  try {
    for (const selection of ["synthetic.required", "amazon-bedrock"]) {
      // Managed requirements can override the initial selection. Exercise the
      // same native file lookup without writing platform-specific system policy.
      const result = await runCodexCommand(
        resolveCodexCommand({}),
        [
          "--profile",
          profile.name,
          "-c",
          `model_provider=${JSON.stringify(selection)}`,
          ...overrides.flatMap((flag: string) => ["-c", flag]),
          "mcp",
          "list",
          "--json",
        ],
        {
          PATH: process.env["PATH"],
          SystemRoot: process.env["SystemRoot"],
          CODEX_HOME: home,
        },
      );
      expect(result.success, result.stderr).toBe(true);
      expect(JSON.parse(result.stdout)).toMatchObject([
        {
          name: "synthetic.tools",
          enabled: false,
          transport: { command: "synthetic-never-launched" },
        },
      ]);
    }
    expect(await readFile(join(home, "config.toml"), "utf8")).toBe(shared);
    expect(parse(await readFile(profile.path, "utf8"))).toEqual({
      model_providers: definitions,
    });
  } finally {
    await profile.cleanup();
  }
});

test.skipIf(process.platform !== "win32").each(["existing", "new"])(
  "creates and removes a private profile in a %s Windows home",
  async (kind) => {
    const home = join(await temporaryDirectory(), "credential home");
    const previous =
      kind === "existing"
        ? {
            "auth.json": '{"api_key":"synthetic-key"}',
            "config.toml": 'model = "inherited"',
          }
        : {};
    if (kind === "existing") {
      await mkdir(home);
      for (const [file, contents] of Object.entries(previous))
        await writeFile(join(home, file), contents);
    }
    async function checkHome(...generated: string[]) {
      expect((await readdir(home)).sort()).toEqual(
        [...Object.keys(previous), ...generated].sort(),
      );
      for (const [file, contents] of Object.entries(previous))
        expect(await readFile(join(home, file), "utf8")).toBe(contents);
    }
    const profile = await createProviderProfile(home, config);
    try {
      const name = `${profile.name}.config.toml`;
      expect(profile.path).toBe(join(home, name));
      await checkHome(name);
      expect(parse(await readFile(profile.path, "utf8"))).toEqual({
        model_providers: config.model_providers,
      });
    } finally {
      await profile.cleanup();
    }
    await checkHome();
  },
);

(process.platform === "win32" ? test.skip : test)(
  "keeps provider files private in an existing readable POSIX home",
  async () => {
    const home = await temporaryDirectory();
    await chmod(home, 0o755);
    const profile = await createProviderProfile(home, config);
    try {
      expect((await stat(home)).mode & 0o777).toBe(0o755);
      expect((await stat(profile.path)).mode & 0o777).toBe(0o600);
      expect(parse(await readFile(profile.path, "utf8"))).toEqual({
        model_providers: { "synthetic.gateway": provider },
      });
    } finally {
      await profile.cleanup();
    }
  },
);
