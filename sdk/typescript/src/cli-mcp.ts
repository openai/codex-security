import { isDeepStrictEqual } from "node:util";
import { stringify } from "smol-toml";
import type { AgentType, McpServerConfig } from "add-mcp";
import { existsSync } from "node:fs";
import { lstat, mkdir, realpath, stat, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { splitCommand } from "./command-words.js";
import { isConfigTable, parseCodexSettings } from "./config.js";
import { readUtf8File } from "./utf8.js";
import { isRecord } from "./record.js";
import { nullIfMissingFile } from "./targets.js";
import { isWithin } from "./trusted-executable.js";

// These CLI aliases are accepted by add-mcp in addition to its exported agent IDs.
const agentAliases: Readonly<Record<string, AgentType>> = {
  "cline-vscode": "cline",
  codeium: "windsurf",
  cascade: "windsurf",
  droid: "factory-droid",
  factory: "factory-droid",
  gemini: "gemini-cli",
  "github-copilot": "vscode",
  grok: "grok-build",
  "hermes-agent": "hermes",
  kilo: "kilo-code",
  kilocode: "kilo-code",
  kimi: "kimi-code",
  kiro: "kiro-cli",
  mastra: "mastracode",
  "pi-agent": "pi",
};

type Launcher = {
  command?: string | undefined;
  exec?: string | undefined;
  package?: string | undefined;
  arg?: string[] | undefined;
};

function mcpServerConfig(options: Launcher): McpServerConfig {
  const { command, exec, package: pkg, arg = [] } = options;
  if ([command, exec, pkg].filter((value) => value !== undefined).length > 1)
    throw new Error("Choose one of --exec, --package or --command.");
  if (exec !== undefined) return { command: exec, args: arg };
  if (pkg !== undefined)
    return { command: "npx", args: ["--yes", "--", pkg, ...arg] };
  if (arg.length) throw new Error("Use --arg with --exec or --package.");
  if (command === undefined) {
    // The client can start in a different directory from the installer.
    const cli = createRequire(import.meta.url).resolve("./cli.js");
    return { command: process.execPath, args: [cli, "--mcp"] };
  }
  const value = command.trim();
  if (!value) throw new Error("--command requires a launcher.");
  if (/^https?:\/\//i.test(value)) return { url: value, type: "http" };
  // Preserve an existing literal path with spaces. Otherwise a path starts
  // a command line and can be followed by positional arguments or flags.
  const isPath = /^(?:\/|~(?:\/|$)|\.{1,2}\/|[A-Za-z]:[\\/]|\\\\)/u.test(value);
  const windowsRelative =
    process.platform === "win32" && /^\.{1,2}\\/u.test(value);
  const argsAt = isPath ? value.search(/\s/u) : 0;
  if (argsAt === -1 || ((isPath || windowsRelative) && existsSync(value)))
    return { command: value, args: [] };
  const words = value.slice(argsAt).trim();
  // Quotes group launcher words. Keep backslashes literal, including in
  // unquoted Windows paths that occur alongside a quoted argument.
  const tokens = splitCommand(words, "literal");
  if (!tokens?.length)
    throw new Error(
      "Invalid --command quoting. Use --exec and --arg for literal values.",
    );
  return isPath
    ? { command: value.slice(0, argsAt), args: tokens }
    : { command: tokens[0]!, args: tokens.slice(1) };
}

function readSettings(path: string) {
  return readUtf8File(path).catch(nullIfMissingFile);
}

async function ampSettings(
  path: string,
  cliName: string,
  config: McpServerConfig,
) {
  const settings: unknown = JSON.parse((await readSettings(path)) ?? "{}");
  if (!isRecord(settings) || !isRecord(settings["amp.mcpServers"] ?? {}))
    throw new Error(`Invalid Amp settings in ${path}.`);
  const servers = (settings["amp.mcpServers"] ?? {}) as Record<string, unknown>;
  settings["amp.mcpServers"] = {
    ...servers,
    [cliName]: config.url ? { url: config.url } : config,
  };
  return JSON.stringify(settings, null, 2) + "\n";
}

async function checkProjectConfig(root: string, file: string) {
  if (!isWithin(root, file))
    throw new Error(`Project configuration must stay inside ${root}: ${file}`);
  for (let path = file; path !== root; path = dirname(path)) {
    let entry = await lstat(path).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== "ENOENT") throw error;
    });
    if (entry?.isSymbolicLink()) {
      const target = await realpath(path);
      if (!isWithin(root, target))
        throw new Error(
          `Project configuration resolves outside ${root}: ${path}`,
        );
      if (path === file) entry = await stat(target);
    }
    if (path === file && entry && (!entry.isFile() || entry.nlink !== 1))
      throw new Error(
        `Project configuration must be a regular file with one link: ${path}`,
      );
  }
}

// Keep server preferences independent of the selected transport.
async function registerCodexServer(
  path: string,
  name: string,
  launcher: unknown,
) {
  const text = await readSettings(path);
  const settings = parseCodexSettings(text ?? "");
  const servers = settings["mcp_servers"] ?? {};
  if (!isConfigTable(servers))
    throw new Error(`Invalid Codex MCP settings in ${path}.`);
  const previous = servers[name] ?? {};
  if (!isConfigTable(previous) || !isRecord(launcher))
    throw new Error(`Invalid Codex MCP server in ${path}.`);
  // Codex infers the transport and allows an empty argument list to be omitted.
  const transport = (server: Record<string, unknown>) => ({
    type: server["type"] ?? (server["url"] ? "http" : "stdio"),
    url: server["url"],
    command: server["command"],
    args: server["args"] ?? [],
  });
  if (isDeepStrictEqual(transport(previous), transport(launcher))) return;
  const retained: Record<string, unknown> = {};
  for (const key of [
    "enabled",
    "required",
    "enabled_tools",
    "disabled_tools",
    "tools",
    "default_tools_approval_mode",
    "startup_timeout_sec",
    "startup_timeout_ms",
    "tool_timeout_sec",
  ]) {
    if (Object.hasOwn(previous, key)) retained[key] = previous[key];
  }
  const updated = {
    ...settings,
    mcp_servers: { ...servers, [name]: { ...retained, ...launcher } },
  };
  if (text === null) await mkdir(dirname(path), { recursive: true });
  await writeFile(path, stringify(updated), { mode: 0o600 });
}

export async function registerMcp(
  cliName: string,
  options: Launcher & {
    agent?: string[] | undefined;
    all?: boolean | undefined;
  },
  local: boolean,
) {
  const requested = options.agent ?? [];
  const config = mcpServerConfig(options);
  if (options.all && requested.length)
    throw new Error("Choose --all or --agent NAME.");
  // Import from the SDK installation. Never resolve or launch a package manager
  // or installer from the project being configured.
  const {
    agents,
    getAgentTypes,
    detectGlobalAgents,
    detectProjectAgents,
    upsertServer,
  } = await import("add-mcp");
  const cwd = await realpath(process.cwd());
  const all = getAgentTypes();
  const targets = new Set<AgentType>();
  const ampDir = join(homedir(), ".config", "amp");
  if (requested.length) {
    for (const target of requested) {
      const key = target.toLowerCase();
      if (local && key === "amp")
        throw new Error("Amp supports only --scope user.");
      const type =
        all.find((type) => type === key) ??
        (Object.hasOwn(agentAliases, key) ? agentAliases[key] : undefined);
      if (!type)
        throw new Error(
          `Unknown MCP agent: ${target}. Available agents: ${all.join(", ")}.`,
        );
      targets.add(type);
    }
  } else {
    const candidates = new Set(
      options.all
        ? all
        : local
          ? detectProjectAgents(cwd)
          : await detectGlobalAgents(),
    );
    // add-mcp detects ~/.codex even when its writer uses a custom CODEX_HOME.
    if (!local && !options.all && process.env["CODEX_HOME"]) {
      if (existsSync(dirname(agents.codex.configPath))) candidates.add("codex");
      else candidates.delete("codex");
    }
    // Keep Amp user-only and detect it at the same path we write.
    candidates.delete("amp");
    if (!local && (options.all || existsSync(ampDir))) candidates.add("amp");
    for (const type of candidates) {
      if (
        (!local || agents[type].localConfigPath) &&
        agents[type].supportedTransports.includes(config.type ?? "stdio")
      )
        targets.add(type);
    }
    if (!targets.size)
      throw new Error(
        `No compatible MCP clients detected in ${local ? "project" : "user"} scope. Select --agent NAME or use --all to register every compatible client in this scope.`,
      );
  }
  for (const type of targets) {
    const agent = agents[type];
    if (!agent.supportedTransports.includes(config.type ?? "stdio"))
      throw new Error(
        `${agent.displayName} does not support this MCP transport.`,
      );
    if (local) {
      if (!agent.localConfigPath)
        throw new Error(
          `${agent.displayName} does not support project registration.`,
        );
      const path =
        agent.resolveConfigPath?.(agent, { local, cwd }) ??
        join(cwd, agent.localConfigPath);
      await checkProjectConfig(cwd, path);
    }
  }
  const ampPath = join(ampDir, "settings.json");
  // Validate Amp settings before any writes and create new files privately.
  const settings = targets.delete("amp")
    ? await ampSettings(ampPath, cliName, config)
    : undefined;
  const installed = [];
  for (const type of targets) {
    const agent = agents[type];
    if (type === "codex") {
      await registerCodexServer(
        local ? join(cwd, agent.localConfigPath!) : agent.configPath,
        cliName,
        agent.transformConfig(cliName, config),
      );
    } else {
      const result = upsertServer(type, cliName, config, { local, cwd });
      if (!result.success)
        throw new Error(`${agent.displayName}: ${result.error}`);
    }
    installed.push(agent.displayName);
  }
  if (settings !== undefined) {
    await mkdir(ampDir, { recursive: true });
    await writeFile(ampPath, settings, { mode: 0o600 });
    installed.push("Amp");
  }
  const command =
    options.command ??
    (config.url ||
      [config.command!, ...(config.args ?? [])]
        .map((word) =>
          word && !/\s|["']/u.test(word) ? word : JSON.stringify(word),
        )
        .join(" "));
  return { command, agents: installed };
}
