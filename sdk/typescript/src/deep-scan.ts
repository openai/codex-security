import type { z } from "zod";
import {
  sessionSchema,
  type engineInputSchema,
} from "./deep-scan/session-schema.js";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { isAbsolute, join, resolve } from "node:path";
import type { CodexOptions } from "@openai/codex-sdk";
import { parse } from "smol-toml";
import {
  isBundledExecutable,
  nativeCodexLaunch,
} from "./codex-sdk-environment.js";
import { CodexSecurityError, errorMessage } from "./errors.js";
import {
  deepMerge,
  inlineToml,
  isConfigTable,
  isJsonSetting,
  type JsonObject,
  type JsonValue,
} from "./config.js";
import { asRecord, isArray, isRecord } from "./record.js";
import { notify } from "./value.js";
import {
  captureCommandOutput,
  executablePathForSpawn,
  PLUGIN_NAME,
  runCodexCommand,
  type CodexCommand,
  type PluginInstall,
} from "./runtime.js";
import { isWithin, resolveTrustedExecutable } from "./trusted-executable.js";
import {
  nativePermissionPreflight,
  nativeProfileClient,
  preflightConfigOverrides,
  withCodexPreflightLock,
} from "./provider-profile.js";

type DiagnosticFields = Record<string, string | number | boolean>;
export type DeepScanDiagnostic = Readonly<DiagnosticFields>;

export interface DirectDeepScanOptions {
  onDiagnostic?: (event: DeepScanDiagnostic) => void;
  codexOptions: CodexOptions & { nativeProfile?: string };
  preflightCommand: CodexCommand;
  pluginRoot: string;
  repository: string;
  scanDir: string;
  scanId: string;
  prompt: string;
  signal: AbortSignal;
}

// An older custom launcher must start in the caller's directory. Only use
// supplied routing when its app-server cannot read the scan at startup.
function suppliedParentRouting(
  overrides: readonly string[],
): JsonObject | undefined {
  try {
    const config: JsonObject = { __proto__: null };
    for (const override of overrides) {
      const equals = override.indexOf("=");
      const key = override.slice(0, equals).trim();
      if (!/^(?:features|mcp_servers)(?:\.|$)/u.test(key)) continue;
      const path = key.split(".");
      const leaf = path.pop()!;
      let table = config;
      for (const part of path) {
        const next = Object.hasOwn(table, part) ? table[part] : undefined;
        const child =
          table === config["features"] && part === "code_mode"
            ? codeModeTable(next)
            : next;
        table = table[part] = Object.assign(
          { __proto__: null },
          isRecord(child) ? child : {},
        );
      }
      const value = parse(`value=${override.slice(equals + 1)}`)[
        "value"
      ] as JsonValue;
      const priorMode =
        key === "features.code_mode" ? codeModeTable(table[leaf]) : undefined;
      const newMode = priorMode && codeModeTable(value);
      table[leaf] =
        priorMode && newMode ? deepMerge({ ...priorMode }, newMode) : value;
    }
    const servers = config["mcp_servers"];
    const owner = isRecord(servers) ? servers[PLUGIN_NAME] : undefined;
    // Even a supplied transport can inherit a machine-level direct opt-out.
    if (isRecord(owner) && !Array.isArray(owner["omit_tools_from"])) return;
    return config;
  } catch {
    // Leave malformed settings for exec's own parser.
    return undefined;
  }
}

// Codex merges a structured Code Mode setting with its boolean shorthand.
function codeModeTable(value: JsonValue | undefined): JsonObject | undefined {
  if (typeof value === "boolean") return { enabled: value };
  return isRecord(value) ? value : undefined;
}

async function deepScanLaunch({
  codexOptions,
  preflightCommand: command,
}: Pick<DirectDeepScanOptions, "codexOptions" | "preflightCommand">) {
  const launch = await nativeCodexLaunch(command.command, {
    ...codexOptions.env,
    ...(codexOptions.apiKey === undefined
      ? {}
      : { CODEX_API_KEY: codexOptions.apiKey }),
  });
  return {
    command: { ...command, command: launch.command },
    environment: launch.environment!,
  };
}

/** Read the same native layers and CLI overrides as the parent before adding its tool. */
export async function readDeepScanParentConfig(
  options: Pick<
    DirectDeepScanOptions,
    "codexOptions" | "preflightCommand" | "scanDir" | "signal"
  > & {
    plugin?: { marketplacePath: string; pluginName: string };
    pluginServers?: Record<string, unknown>;
  },
): Promise<Record<string, unknown> | undefined> {
  const { codexOptions } = options;
  const config = codexOptions.config ?? {};
  const overrides = await preflightConfigOverrides(
    config,
    codexOptions.nativeProfile !== undefined,
  );
  const { command, environment } = await deepScanLaunch(options);
  const configOverrides = [
    ...overrides,
    ...(codexOptions.configOverrides ?? []),
  ];
  // Subcommand help does not load a project. A global --cd is ignored by
  // older app-servers, so require support on the subcommand itself.
  const help = await runCodexCommand(
    command,
    ["app-server", "--cd", options.scanDir, "--help"],
    environment,
    undefined,
    options.signal,
  );
  const supportsCd =
    help.success && /^\s*(?:-C,\s*)?--cd\s+<[^>\n]+>/mu.test(help.stdout);
  if (!supportsCd) {
    // The bundled command is the native executable itself. A custom launcher
    // can use its own working directory to resolve scripts and other inputs.
    if (
      resolve(options.scanDir) !== process.cwd() &&
      !isBundledExecutable(command.command)
    )
      return options.plugin
        ? undefined
        : suppliedParentRouting(configOverrides);
    if (environment["CODEX_HOME"])
      environment["CODEX_HOME"] = resolve(environment["CODEX_HOME"]);
  }

  const native = await nativePermissionPreflight();
  return withCodexPreflightLock(environment, options.signal, () =>
    native.readDeepScanRuntimeConfig(
      {
        codexPath: command.command,
        commandArgs: command.args,
        cwd: supportsCd ? process.cwd() : options.scanDir,
        ...(supportsCd && { configCwd: options.scanDir }),
        configOverrides,
        env: environment,
        signal: options.signal,
        context: "parent-config",
        plugin: options.plugin,
      },
      (config, hasEmptyCatalog) =>
        inspectFilteredPeers(config, options.pluginServers, hasEmptyCatalog),
    ),
  );
}

const bareNamespace = normalizedServerName(PLUGIN_NAME);
const prefixedNamespace = `mcp__${bareNamespace}`;

/**
 * @internal The managed Windows executor replaces "local", the default for
 * stdio MCP. A native registration takes precedence over the plugin and must
 * supply its entire transport. Keep the launcher, allowlist and tool policy.
 */
export function windowsDeepScanServer(
  config: Record<string, unknown>,
  pluginServers: Record<string, unknown>,
  { installedRoot, marketplaceName }: PluginInstall,
  environmentId: string,
): JsonObject | undefined {
  const server = pluginServers[PLUGIN_NAME];
  const plugin = asRecord(config["plugins"])?.[
    `${PLUGIN_NAME}@${marketplaceName}`
  ];
  if (
    asRecord(config["features"])?.["plugins"] === false ||
    asRecord(plugin)?.["enabled"] === false ||
    Object.hasOwn(asRecord(config["mcp_servers"]) ?? {}, PLUGIN_NAME) ||
    !isConfigTable(server) ||
    server["enabled"] === false ||
    server["environment_id"] !== undefined ||
    typeof server["command"] !== "string" ||
    (server["cwd"] !== undefined && typeof server["cwd"] !== "string")
  )
    return;
  const cwd = resolve(installedRoot, server["cwd"] ?? ".");
  if (!isWithin(installedRoot, cwd)) return;
  let command = server["command"];
  if (!isAbsolute(command) && /[\\/]/u.test(command)) {
    if (command === "./scripts/launch_codex_security_mcp_sdk")
      command += ".cmd";
    command = resolve(installedRoot, command);
    if (!isWithin(installedRoot, command)) return;
  }
  return {
    [PLUGIN_NAME]: { ...server, command, cwd, environment_id: environmentId },
  };
}

function* competingPeers(servers: Record<string, unknown>) {
  for (const [name, settings] of Object.entries(servers)) {
    if (
      name === PLUGIN_NAME ||
      !isRecord(settings) ||
      settings["enabled"] === false
    )
      continue;
    const normalized = normalizedServerName(name);
    if (normalized !== bareNamespace && normalized !== prefixedNamespace)
      continue;
    const enabled = settings["enabled_tools"];
    if (Array.isArray(enabled) && !enabled.length) continue;
    const disabled = settings["disabled_tools"];
    const filtered =
      Array.isArray(enabled) ||
      (Array.isArray(disabled) && disabled.length > 0);
    yield { name, filtered };
  }
}

function parentRegistrations(
  config: Record<string, unknown>,
  pluginServers?: Record<string, unknown>,
) {
  // Native registrations take precedence over the selected plugin's entries.
  const configured = isRecord(config["mcp_servers"])
    ? config["mcp_servers"]
    : {};
  const servers = { ...pluginServers, ...configured };
  const ownerConfig = servers[PLUGIN_NAME];
  if (!isRecord(ownerConfig) || ownerConfig["enabled"] === false) return;
  const omitted = ownerConfig["omit_tools_from"];
  if (Array.isArray(omitted) && omitted.includes("direct")) return;
  // Only edit a native transport or an existing omission leaf in place.
  // Adding an owner here would shadow the plugin's transport and policy.
  const editable =
    Object.hasOwn(configured, PLUGIN_NAME) &&
    (Array.isArray(omitted) ||
      typeof ownerConfig["command"] === "string" ||
      typeof ownerConfig["url"] === "string");
  return { configured, peers: competingPeers(servers), omitted, editable };
}

async function inspectFilteredPeers(
  config: Record<string, unknown>,
  pluginServers: Record<string, unknown> | undefined,
  hasEmptyCatalog: (server: string) => Promise<boolean>,
): Promise<Record<string, unknown>> {
  const registrations = parentRegistrations(config, pluginServers);
  if (!registrations || registrations.editable) return config;
  const { configured, peers } = registrations;
  const routing = { ...configured };
  for (const { name, filtered } of peers) {
    if (filtered && (await hasEmptyCatalog(name))) {
      // This view is used only to select a namespace. Never change the peer's config.
      routing[name] = { enabled_tools: [] };
    }
  }
  return { ...config, mcp_servers: routing };
}

function isJsonArray(value: unknown): value is JsonValue[] {
  return isArray(value) && value.every(isJsonSetting);
}

function normalizedServerName(server: string): string {
  return server.replace(/[-.:@/]/gu, "_");
}

/** Keep direct dispatch scoped to the original SDK coordinator turn and MCP server. */
export function deepScanParentToolOverrides(
  config: Record<string, unknown>,
  pluginServers: Record<string, unknown>,
): string[] {
  const features = config["features"] ?? {};
  if (!isRecord(features)) return [];
  const mode = features["code_mode"];
  if (mode !== undefined && typeof mode !== "boolean" && !isRecord(mode))
    return [];
  const direct =
    (isRecord(mode) ? mode["direct_only_tool_namespaces"] : undefined) ?? [];
  if (!isJsonArray(direct)) return [];

  const owner = PLUGIN_NAME;
  let required = [prefixedNamespace, bareNamespace];
  const overrides: string[] = [];
  const registrations = parentRegistrations(config, pluginServers);
  if (!registrations) return [];
  const { peers, omitted, editable } = registrations;
  if (editable) {
    if (omitted != null && !isJsonArray(omitted)) return [];
    const surfaces = omitted ?? [];
    if (surfaces.includes("code_mode") && surfaces.includes("deferred"))
      return [];
    return [
      `mcp_servers.${owner}.omit_tools_from=${inlineToml([...new Set([...surfaces, "code_mode", "deferred"])])}`,
    ];
  }
  const option = features["non_prefixed_mcp_tool_names"];
  const enabled =
    option === true || (isRecord(option) && option["enabled"] === true);
  const selected = isRecord(option) ? option["server_names"] : undefined;
  function namespace(server: string): string {
    const name = normalizedServerName(server);
    const omitPrefix =
      enabled && (!Array.isArray(selected) || selected.includes(server));
    return omitPrefix || name.startsWith("mcp__") ? name : `mcp__${name}`;
  }
  const occupied = new Set(Array.from(peers, ({ name }) => namespace(name)));
  const current = namespace(owner);
  if (occupied.has(current)) {
    const excluded = isRecord(mode) ? mode["excluded_tool_namespaces"] : null;
    const routed = isArray(excluded) ? [...direct, ...excluded] : direct;
    // Moving the owner also renames its peers. Keep names that the caller
    // explicitly routed or excluded from Code Mode.
    if (
      current === bareNamespace ||
      occupied.has(bareNamespace) ||
      routed.some(
        (name) =>
          name === current ||
          (typeof name === "string" &&
            /^mcp__codex_security_[0-9a-f]{12}$/u.test(name)),
      ) ||
      (option != null && !enabled)
    )
      return [];
    overrides.push(
      `features.non_prefixed_mcp_tool_names=${inlineToml({
        enabled: true,
        server_names: [...(isJsonArray(selected) ? selected : []), owner],
      })}`,
    );
    required = [bareNamespace];
  } else if (occupied.size) {
    required = [current];
  }
  if (!required.every((name) => direct.includes(name))) {
    overrides.push(
      `features.code_mode.direct_only_tool_namespaces=${inlineToml([...new Set([...direct, ...required])])}`,
    );
  }
  return overrides;
}

// The direct coordinator records context but never calls a model itself.
export const DIRECT_DEEP_SCAN_CONTROL_USAGE = {
  input_tokens: 0,
  cached_input_tokens: 0,
  cache_write_input_tokens: 0,
  output_tokens: 0,
} as const;

/** Run the same coordinator as the plugin, without a parent model turn. */
export async function* runDeepScan(
  options: DirectDeepScanOptions,
): AsyncGenerator<{
  type: string;
  [key: string]: unknown;
}> {
  const native = await nativePermissionPreflight(options.pluginRoot);
  const profile = await nativeProfileClient(options.pluginRoot);
  const configured = options.codexOptions;
  const { command, environment } = await deepScanLaunch(options);
  const session = sessionSchema.parse(
    await withCodexPreflightLock(environment, options.signal, () =>
      native.prepareCliDeepScanSession({
        codexPath: command.command,
        commandArgs: command.args,
        cwd: options.scanDir,
        env: environment,
        configOverrides: [
          ...profile.profileConfigOverrides(configured.config ?? {}),
          ...(configured.configOverrides ?? []),
          // This session only records native context; workers keep their own snapshot.
          "features.plugins=false",
        ],
        signal: options.signal,
        prompt:
          options.prompt +
          "\n\nThe host runs this Deep Scan coordinator directly and owns finalization. This saved request supplies context for later follow-up; do not start a replacement scan.",
      }),
    ),
  );
  yield { type: "thread.started", thread_id: session.threadId };
  options.signal.throwIfAborted();
  const node = process.versions["bun"]
    ? await resolveTrustedExecutable("node", environment, [options.repository])
    : undefined;
  if (node === null)
    throw new CodexSecurityError("Node.js is not available on PATH.");
  const request: z.input<typeof engineInputSchema> = {
    ...session,
    scanId: options.scanId,
  };
  if (options.onDiagnostic) request.diagnosticsVersion = 1;
  const output = await runEngine(
    node?.executable ?? process.execPath,
    [join(options.pluginRoot, "mcp", "server.mjs"), "--deep-scan-engine"],
    node?.environment ?? environment,
    JSON.stringify(request),
    options.signal,
    options.onDiagnostic,
  );
  let completed: unknown;
  try {
    completed = JSON.parse(output);
  } catch (cause) {
    throw new CodexSecurityError(errorMessage(cause), { cause });
  }
  if (!isRecord(completed))
    throw new CodexSecurityError(
      "Deep Scan engine returned an invalid completion.",
    );
  if (
    completed["scanId"] !== options.scanId ||
    completed["manifestPath"] !== join(options.scanDir, "scan-manifest.json")
  ) {
    throw new CodexSecurityError(
      "Deep Scan engine returned results for a different scan.",
    );
  }
  // The control session makes no model calls. Worker usage is read by the
  // existing scan tracker from the native sessions below this scan directory.
  yield {
    type: "turn.completed",
    usage: { ...DIRECT_DEEP_SCAN_CONTROL_USAGE },
  };
}

function runEngine(
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  request: string,
  signal: AbortSignal,
  onDiagnostic: DirectDeepScanOptions["onDiagnostic"],
): Promise<string> {
  signal.throwIfAborted();
  const child = spawn(executablePathForSpawn(command), args, {
    env,
    windowsHide: true,
    serialization: "json",
    stdio: onDiagnostic ? ["pipe", "pipe", "pipe", "ipc"] : "pipe",
  }) as ChildProcessWithoutNullStreams;
  if (onDiagnostic) {
    child.on("message", (message) => {
      if (!isRecord(message) || typeof message["event"] !== "string") return;
      const fields: DiagnosticFields = {};
      for (const [name, value] of Object.entries(message)) {
        if (
          /^[a-zA-Z][a-zA-Z0-9]*$/u.test(name) &&
          (typeof value === "number" ||
            typeof value === "string" ||
            typeof value === "boolean")
        )
          fields[name] = value;
      }
      notify(() => onDiagnostic(fields));
    });
  }
  // EOF requests graceful coordinator/worker cleanup on Windows as well as Unix.
  // Keep the control pipe open until completion or explicit cancellation.
  const cancel = () => child.stdin.end();
  const output = captureCommandOutput(child);
  const result = new Promise<string>((resolve, reject) => {
    child.once("close", (code) => {
      signal.removeEventListener("abort", cancel);
      const { stdout, stderr, error } = output;
      if (signal.aborted) reject(signal.reason);
      else if (error) reject(error);
      else if (code !== 0)
        reject(
          new CodexSecurityError(
            stderr.trim() || `Deep Scan engine exited with code ${code}.`,
          ),
        );
      else resolve(stdout);
    });
  });
  child.stdin.write(request + "\n");
  signal.addEventListener("abort", cancel, { once: true });
  if (signal.aborted) cancel();
  return result;
}
