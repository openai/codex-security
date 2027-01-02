import { mkdir, readFile, rename, symlink, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";
import { afterEach, expect, test } from "bun:test";
import type { CodexOptions } from "@openai/codex-sdk";
import { parse } from "smol-toml";
import type { JsonObject, JsonValue } from "../src/config.js";
import {
  deepScanParentToolOverrides,
  readDeepScanParentConfig,
  windowsDeepScanServer,
} from "../src/deep-scan.js";
import { localFetchProtectionRoots } from "../src/local-git-metadata.js";
import { resolveCodexCommand } from "../src/runtime.js";
import { withProtectedExecutableRoots } from "../src/trusted-executable.js";
import { git } from "./git-fixture.js";
import { observeDeepRoute, prepareScanCaller } from "./support/scan-launch.js";
import { preparedRuntime } from "./support/api-events.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach);

test("Windows routes only the installed Deep coordinator's stdio server through the sandbox executor", async () => {
  const root = await temporaryDirectory();
  const plugin = preparedRuntime(root).plugin;
  plugin.installedRoot = join(root, "installed");
  const owner = "codex-security";
  const server = {
    command: "./scripts/launch_codex_security_mcp_sdk",
    cwd: ".",
    env_vars: ["CODEX_HOME", "CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH"],
    disabled_tools: ["disabled"],
  };
  const route = (config: JsonObject, settings: JsonObject = {}) =>
    windowsDeepScanServer(
      config,
      { [owner]: { ...server, ...settings }, peer: { command: "peer" } },
      plugin,
      "windows",
    );
  expect(route({ mcp_servers: { peer: { command: "other" } } })).toEqual({
    [owner]: {
      ...server,
      command: join(
        plugin.installedRoot,
        "scripts",
        "launch_codex_security_mcp_sdk.cmd",
      ),
      cwd: plugin.installedRoot,
      environment_id: "windows",
    },
  });
  expect(
    route({ mcp_servers: { [owner]: { command: "custom" } } }),
  ).toBeUndefined();
  expect(route({ features: { plugins: false } })).toBeUndefined();
  expect(
    route({
      plugins: { [`${owner}@${plugin.marketplaceName}`]: { enabled: false } },
    }),
  ).toBeUndefined();
  expect(route({}, { enabled: false })).toBeUndefined();
  expect(route({}, { environment_id: "other" })).toBeUndefined();
  expect(route({}, { cwd: ".." })).toBeUndefined();
  expect(route({}, { command: "../other" })).toBeUndefined();
});

test("a colliding MCP server leaves only the original coordinator's namespace direct", () => {
  const owner = "codex-security";
  const alias = "codex.security";
  const bare = "codex_security";
  const prefixed = "mcp__codex_security";
  const servers = { [owner]: { enabled: true }, [alias]: { enabled: true } };
  const selected = (...names: string[]) => ({
    enabled: true,
    server_names: names,
  });
  const direct = (...names: string[]) => ({
    direct_only_tool_namespaces: names,
  });
  const overrides = (
    prefix?: JsonValue,
    existing: string[] = ["audit"],
    registrations: JsonObject = servers,
  ) => {
    const config = {
      mcp_servers: registrations,
      features: {
        ...(prefix === undefined
          ? {}
          : { non_prefixed_mcp_tool_names: prefix }),
        code_mode: direct(...existing),
      },
    };
    return parse(deepScanParentToolOverrides(config, {}).join("\n"))[
      "features"
    ];
  };

  expect(overrides()).toEqual({
    non_prefixed_mcp_tool_names: selected(owner),
    code_mode: direct("audit", bare),
  });
  expect(overrides(selected("retained-tools"))).toEqual({
    non_prefixed_mcp_tool_names: selected("retained-tools", owner),
    code_mode: direct("audit", bare),
  });
  expect(overrides(selected(alias))).toEqual({
    code_mode: direct("audit", prefixed),
  });
  expect(overrides(selected(owner))).toEqual({
    code_mode: direct("audit", bare),
  });
  expect(
    overrides(undefined, ["audit"], {
      ...servers,
      [alias]: { enabled: false },
    }),
  ).toEqual({
    code_mode: direct("audit", prefixed, bare),
  });

  expect(
    overrides(false, ["audit"], { ...servers, [alias]: { enabled_tools: [] } }),
  ).toEqual({ code_mode: direct("audit", prefixed, bare) });
  expect(
    overrides(false, ["audit"], {
      ...servers,
      [alias]: { enabled_tools: ["peer_ping"] },
    }),
  ).toBeUndefined();
  expect(overrides(false)).toBeUndefined();
  expect(overrides(true)).toBeUndefined();
  expect(overrides(undefined, [prefixed])).toBeUndefined();
  const guardedPeer = `${prefixed}_9721dc6aa9d2`;
  expect(overrides(undefined, [guardedPeer])).toBeUndefined();
  expect(
    deepScanParentToolOverrides(
      { features: { code_mode: { excluded_tool_namespaces: [guardedPeer] } } },
      servers,
    ),
  ).toEqual([]);
  expect(
    overrides(undefined, [], { ...servers, [owner]: { enabled: false } }),
  ).toBeUndefined();
  expect(
    overrides(selected(bare), [], { ...servers, [bare]: { enabled: true } }),
  ).toBeUndefined();
});

test("a configured owner stays direct across native tool filtering without changing a sibling's routing", () => {
  const owner = "codex-security";
  const peer = "codex_security";
  const guarded = "mcp__codex_security_9721dc6aa9d2";
  const overrides = (transport: JsonObject, selected: string[]) =>
    parse(
      deepScanParentToolOverrides(
        {
          mcp_servers: {
            [owner]: transport,
            [peer]: { command: "peer", enabled_tools: selected },
          },
          features: {
            non_prefixed_mcp_tool_names: false,
            code_mode: { direct_only_tool_namespaces: [guarded] },
          },
        },
        {},
      ).join("\n"),
    );
  const expected = {
    mcp_servers: { [owner]: { omit_tools_from: ["code_mode", "deferred"] } },
  };
  expect(overrides({ command: "coordinator" }, ["peer_ping"])).toEqual(
    expected,
  );
  expect(
    overrides({ omit_tools_from: ["code_mode", "deferred"] }, ["peer_ping"]),
  ).toEqual({});
  expect(overrides({ omit_tools_from: ["code_mode"] }, ["peer_ping"])).toEqual(
    expected,
  );
  expect(
    overrides({ url: "https://coordinator.example/mcp" }, ["absent"]),
  ).toEqual(expected);
  expect(
    overrides({ command: "coordinator", omit_tools_from: ["direct"] }, [
      "absent",
    ]),
  ).toEqual({});
});

test("native MCP registrations take precedence over the selected plugin's names and opt-outs", () => {
  const owner = "codex-security";
  const alias = "codex.security";
  const plugin = { [owner]: {}, [alias]: {} };
  const noDirect = { omit_tools_from: ["direct"] };
  const overrides = (servers: JsonObject, selected: JsonObject) =>
    parse(
      deepScanParentToolOverrides({ mcp_servers: servers }, selected).join(
        "\n",
      ),
    )["features"];
  const isolated = {
    non_prefixed_mcp_tool_names: { enabled: true, server_names: [owner] },
    code_mode: { direct_only_tool_namespaces: ["codex_security"] },
  };

  expect(overrides({}, plugin)).toEqual(isolated);
  expect(overrides({ [alias]: { enabled: false } }, plugin)).toEqual({
    code_mode: {
      direct_only_tool_namespaces: ["mcp__codex_security", "codex_security"],
    },
  });
  expect(overrides({}, { [alias]: {} })).toBeUndefined();
  expect(overrides({}, { ...plugin, [owner]: noDirect })).toBeUndefined();
  expect(overrides({ [owner]: noDirect }, plugin)).toBeUndefined();
  expect(overrides({ [owner]: {} }, { ...plugin, [owner]: noDirect })).toEqual(
    isolated,
  );
});

const owner = "codex-security";
const allowed = { [owner]: { command: "fixture" } };
const excluded = {
  [owner]: { command: "fixture", omit_tools_from: ["direct"] },
};
const namespaces = {
  features: {
    code_mode: {
      direct_only_tool_namespaces: [
        "existing_tools",
        "mcp__codex_security",
        "codex_security",
      ],
    },
  },
};
const transport = {
  mcp_servers: { [owner]: { omit_tools_from: ["code_mode", "deferred"] } },
};

test.each([
  { name: "installed default", defaults: excluded, expected: {} },
  {
    name: "configured transport overriding the plugin",
    defaults: excluded,
    configured: allowed,
    expected: transport,
  },
  {
    name: "configured direct exclusion",
    defaults: allowed,
    configured: excluded,
    expected: {},
  },
  {
    name: "inline manifest declaration",
    defaults: excluded,
    selector: allowed,
    expected: namespaces,
  },
  {
    name: "alternate manifest declaration",
    defaults: excluded,
    selector: "./routing/servers.json",
    alternate: allowed,
    expected: namespaces,
  },
  {
    name: "default after an invalid selector",
    defaults: allowed,
    selector: "./routing/nested/../servers.json",
    alternate: excluded,
    expected: namespaces,
  },
  {
    name: "linked file outside the plugin",
    defaults: allowed,
    selector: "./routing/servers.json",
    alternate: allowed,
    linked: true,
    expected: {},
  },
  { name: "invalid code mode", defaults: allowed, invalid: true, expected: {} },
])("Deep Scan routes coordinator tools with $name", async (scenario) => {
  const caller = await prepareScanCaller(await temporaryDirectory());
  const { root, home: codexHome, scanDir } = caller;
  const installed = join(root, "installed-plugin");
  await mkdir(join(installed, ".codex-plugin"), { recursive: true });
  await writeFile(
    join(installed, ".codex-plugin", "plugin.json"),
    JSON.stringify({ mcpServers: scenario.selector }),
  );
  await writeFile(
    join(installed, ".mcp.json"),
    JSON.stringify({ mcpServers: scenario.defaults }),
  );
  if (scenario.alternate) {
    const directory = join(scenario.linked ? root : installed, "routing");
    await mkdir(join(directory, "nested"), { recursive: true });
    if (scenario.linked)
      await symlink(directory, join(installed, "routing"), "junction");
    await writeFile(
      join(directory, "servers.json"),
      JSON.stringify({ mcpServers: scenario.alternate }),
    );
  }
  const runtime = preparedRuntime(codexHome);
  runtime.plugin.installedRoot = installed;
  const node = join(root, "selected runtime", "node");
  const environment = { CODEX_MCP_NODE_PATH: node };
  const features = {
    shell_tool: false,
    code_mode: scenario.invalid
      ? "mistyped"
      : { direct_only_tool_namespaces: ["existing_tools"] },
  };
  const model = { model: "gpt-6.1-sol", model_reasoning_effort: "high" };
  const { route, codex: selected } = await observeDeepRoute(
    caller,
    {
      codexOverrides: {
        ...model,
        features,
        ...(scenario.configured && { mcp_servers: scenario.configured }),
      },
    },
    {
      canRunDirectDeepScan: () => true,
      environment: {
        CODEX_API_KEY: "synthetic-routing-key",
        CODEX_SECURITY_STATE_DIR: join(root, "state"),
        CODEX_MCP_NODE_PATH: join(root, "ambient runtime", "node"),
      },
      prepareRuntime: async () => ({ ...runtime, environment }),
    },
  );
  expect(route).toBe("parent");
  expect(selected.apiKey).toBe("synthetic-routing-key");
  expect(selected.env).toMatchObject({
    CODEX_MCP_NODE_PATH: node,
    CODEX_SECURITY_SCAN_DIR: scanDir,
  });
  expect(selected.config).toMatchObject({ ...model, features });
  const rules = selected.configOverrides!.filter(
    (value) =>
      value.startsWith("features.code_mode.") ||
      value.startsWith("mcp_servers.codex-security."),
  );
  expect(parse(rules.join("\n"))).toEqual(scenario.expected);
  expect(environment).toEqual({ CODEX_MCP_NODE_PATH: node });
});

test.skipIf(process.platform === "win32")(
  "the native app-server filters packaged tool aliases added during a campaign",
  async () => {
    const home = await temporaryDirectory();
    const source = join(home, "source");
    const bin = join(home, "vendor", "bin");
    const tools = join(home, "vendor", "codex-path");
    await Promise.all(
      [source, bin, tools].map((path) => mkdir(path, { recursive: true })),
    );
    git(source, "init", "-q");
    const objects = join(home, "objects");
    const entry = join(source, ".git", "objects");
    await rename(entry, objects);
    await symlink(objects, entry);
    const marker = join(home, "source-shell-ran");
    await writeFile(
      join(objects, "sh"),
      '#!/bin/sh\n: > "$SHELL_MARKER"\nexec /bin/sh "$@"\n',
      { mode: 0o700 },
    );
    await symlink(join(objects, "sh"), join(tools, "sh"));
    const command = join(bin, "codex");
    await writeFile(
      command,
      '#!/usr/bin/env sh\ncase "$*" in *--help*) printf "  --cd <PATH>\\n" ;; *) exit 43 ;; esac\n',
      { mode: 0o700 },
    );
    const roots = await localFetchProtectionRoots(source);
    await withProtectedExecutableRoots(roots, async () => {
      await expect(
        readDeepScanParentConfig({
          codexOptions: {
            env: {
              PATH: "/usr/bin:/bin",
              CODEX_HOME: home,
              SHELL_MARKER: marker,
            },
          },
          preflightCommand: { command },
          scanDir: home,
          signal: new AbortController().signal,
        }),
      ).rejects.toThrow(/configuration read completed with code 43/u);
    });
    await expect(readFile(marker)).rejects.toMatchObject({ code: "ENOENT" });
  },
);

// These stock routing tests disable plugins so a background marketplace fetch
// cannot hold the temporary Codex home open after the app-server exits.
test("stock Codex resolves ordered profile overrides and inherited transport policy in the scan", async () => {
  const home = await temporaryDirectory();
  const scanDir = await temporaryDirectory();
  await writeFile(
    join(scanDir, "instructions.md"),
    "Synthetic scan instructions.",
  );
  const owner = "codex-security";
  const read = () =>
    readDeepScanParentConfig({
      codexOptions: {
        nativeProfile: "fixture",
        env: { CODEX_HOME: relative(process.cwd(), home) },
        config: {
          "features.code_mode.enabled": true,
          features: {
            plugins: false,
            code_mode: {
              enabled: true,
              direct_only_tool_namespaces: ["audit"],
            },
          },
          model_instructions_file: "instructions.md",
          mcp_servers: { [owner]: { command: "fixture" } },
        },
      },
      preflightCommand: resolveCodexCommand({}),
      scanDir,
      signal: new AbortController().signal,
    });
  const overrides = async () => {
    const config = await read();
    expect(config?.["features"]).toMatchObject({
      code_mode: { enabled: true, direct_only_tool_namespaces: ["audit"] },
    });
    return deepScanParentToolOverrides(config!, {});
  };
  expect(await overrides()).toEqual([
    'mcp_servers.codex-security.omit_tools_from=["code_mode","deferred"]',
  ]);
  await writeFile(
    join(home, "config.toml"),
    '[mcp_servers.codex-security]\ncommand="fixture"\nomit_tools_from=["direct"]\n',
  );
  expect(await overrides()).toEqual([]);
});

test("stock Codex counts only admitted tools from a colliding MCP server", async () => {
  const home = await temporaryDirectory();
  const scanDir = await temporaryDirectory();
  const script = join(home, "peer.mjs");
  await writeFile(
    script,
    `import { createInterface } from "node:readline";
for await (const line of createInterface({ input: process.stdin })) {
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) continue;
  const result = method === "initialize" ? {
    protocolVersion: params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "fixture", version: "1" },
  } : method === "tools/list" ? { tools: [{ name: "peer_ping", inputSchema: { type: "object" } }] } : {};
  console.log(JSON.stringify({ jsonrpc: "2.0", id, result }));
}`,
  );
  const pluginServers = { "codex-security": {} };
  const routes = async (allowed: string) => {
    const config = await readDeepScanParentConfig({
      codexOptions: {
        env: { CODEX_HOME: home },
        config: {
          features: {
            plugins: false,
            code_mode: {
              enabled: true,
              direct_only_tool_namespaces: ["audit"],
            },
            non_prefixed_mcp_tool_names: false,
          },
          mcp_servers: {
            codex_security: {
              command: process.execPath,
              args: [script],
              enabled_tools: [allowed],
            },
          },
        },
      },
      preflightCommand: resolveCodexCommand({}),
      pluginServers,
      scanDir,
      signal: new AbortController().signal,
    });
    return deepScanParentToolOverrides(config!, pluginServers);
  };
  expect(await routes("absent")).toEqual([
    'features.code_mode.direct_only_tool_namespaces=["audit","mcp__codex_security","codex_security"]',
  ]);
  expect(await routes("peer_ping")).toEqual([]);
});

test("an older custom launcher retains supplied routing without starting in the caller project", async () => {
  const home = await temporaryDirectory();
  const scanDir = await temporaryDirectory();
  await writeFile(
    join(home, "config.toml"),
    '[features.code_mode]\ndirect_only_tool_namespaces = ["inherited_tools"]\n',
  );
  const read = (
    config: CodexOptions["config"],
    configOverrides: string[] = [],
  ) =>
    readDeepScanParentConfig({
      codexOptions: { config, configOverrides, env: { CODEX_HOME: home } },
      preflightCommand: {
        command: process.execPath,
        args: [
          "-e",
          "process.exit(process.argv.includes('--help') ? 0 : 1)",
          "--",
        ],
      },
      scanDir,
      signal: new AbortController().signal,
    });
  const expected = (name: string) => ({
    features: { code_mode: { direct_only_tool_namespaces: [name] } },
  });
  expect(
    await read({ model_instructions_file: "missing-in-caller.md" }),
  ).toEqual({});
  expect(
    await read({
      features: { "code_mode.direct_only_tool_namespaces": ["first"] },
      "features.code_mode.direct_only_tool_namespaces": ["last"],
      model_auto_compact_token_limit: 2 ** 53,
    }),
  ).toEqual(expected("last"));
  expect(await read({ "features.code_mode": "invalid" })).toEqual({
    features: { code_mode: "invalid" },
  });
  expect(
    await read({}, [
      "features.code_mode=false",
      'features.code_mode.direct_only_tool_namespaces=["audit"]',
      "features.code_mode=true",
    ]),
  ).toEqual({
    features: {
      code_mode: { enabled: true, direct_only_tool_namespaces: ["audit"] },
    },
  });
  expect(
    await read({}, [
      "features.code_mode.enabled=false",
      'features={code_mode={enabled=true,direct_only_tool_namespaces=["audit"]}}',
    ]),
  ).toEqual({
    features: {
      code_mode: { enabled: true, direct_only_tool_namespaces: ["audit"] },
    },
  });
  const owner = { command: "fixture" };
  const explicit = { mcp_servers: { "codex-security": owner } };
  expect(await read(explicit)).toBeUndefined();
  expect(
    await read(explicit, [
      'mcp_servers.codex-security.omit_tools_from=["direct"]',
      "mcp_servers.codex-security.omit_tools_from=[]",
    ]),
  ).toEqual({
    mcp_servers: { "codex-security": { ...owner, omit_tools_from: [] } },
  });
  const leaf = await read({}, [
    "mcp_servers.codex-security.omit_tools_from=[]",
  ]);
  expect(deepScanParentToolOverrides(leaf!, {})).toEqual([
    'mcp_servers.codex-security.omit_tools_from=["code_mode","deferred"]',
  ]);
});

test("a capable app-server launches from the caller and reads the scan settings and selected plugin", async () => {
  const home = await temporaryDirectory();
  const scanDir = await temporaryDirectory();
  const script = join(home, "config-reader.mjs");
  const log = join(home, "requests.json");
  await writeFile(
    script,
    `import { writeFileSync } from "node:fs";
import { createInterface } from "node:readline";
if (process.argv.includes("--help")) { console.log("  -C, --cd <DIR>"); process.exit(0); }
const startupCwd = process.argv[process.argv.indexOf("--cd") + 1];
const [log, replies] = process.argv.slice(2);
const responses = JSON.parse(replies);
const calls = [];
for await (const line of createInterface({ input: process.stdin })) {
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) continue;
  if (method !== "initialize") {
    calls.push({ method, params });
    writeFileSync(log, JSON.stringify({ cwd: process.cwd(), startupCwd, calls }));
  }
  console.log(JSON.stringify({ id, ...(responses[method] ?? { result: {} }) }));
}`,
  );
  const plugin = {
    marketplacePath: join(home, "marketplace.json"),
    pluginName: "selected-security",
  };
  const owner = "codex-security";
  const alias = "codex.security";
  const noDirect = { omit_tools_from: ["direct"] };
  const config = { mcp_servers: { [owner]: noDirect } };
  const read = (
    detail: JsonObject,
    settings: JsonObject = { result: { config } },
    pluginServers?: JsonObject,
  ) =>
    readDeepScanParentConfig({
      codexOptions: { env: { CODEX_HOME: home } },
      preflightCommand: {
        command: process.execPath,
        args: [
          script,
          log,
          JSON.stringify({ "config/read": settings, "plugin/read": detail }),
        ],
      },
      scanDir,
      signal: new AbortController().signal,
      ...(pluginServers ? { pluginServers } : { plugin }),
    });
  const requests = async () => JSON.parse(await readFile(log, "utf8"));
  const configRead = {
    method: "config/read",
    params: { cwd: scanDir, includeLayers: false },
  };
  const detail = {
    result: {
      plugin: {
        summary: { installed: true, enabled: true },
        mcpServers: [owner, alias],
      },
    },
  };
  expect(await read(detail)).toEqual({
    mcp_servers: { [owner]: noDirect, [alias]: {} },
  });
  expect(await requests()).toEqual({
    cwd: process.cwd(),
    startupCwd: scanDir,
    calls: [configRead, { method: "plugin/read", params: plugin }],
  });
  expect(
    await read({ error: { code: -32601, message: "Method not found" } }),
  ).toBeUndefined();
  await expect(
    read(detail, { error: { code: -32602, message: "invalid configuration" } }),
  ).rejects.toThrow(
    /Could not read the Deep Scan parent configuration[\s\S]*invalid configuration/u,
  );
  expect((await requests()).calls).toEqual([configRead]);

  // An installed coordinator can opt out in its own manifest. No other
  // server's tool catalog is needed to honor that choice.
  const filteredPeer = {
    mcp_servers: { [alias]: { enabled_tools: ["peer_ping"] } },
  };
  await read(
    detail,
    { result: { config: filteredPeer } },
    { [owner]: noDirect },
  );
  expect((await requests()).calls).toEqual([configRead]);
});
