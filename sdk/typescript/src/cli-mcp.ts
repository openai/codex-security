import type { AgentType, McpServerConfig } from "add-mcp";
import { existsSync } from "node:fs";
import {
  chmod,
  lstat,
  mkdir,
  realpath,
  stat,
  writeFile,
} from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  editJsonServer,
  editMcpConfig,
  readMcpConfig,
} from "./cli-mcp-config.js";
import { assertUniqueJsonKeys } from "./json-keys.js";
import { splitCommand } from "./command-words.js";
import { isRecord } from "./record.js";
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

async function ampSettings(
  path: string,
  cliName: string,
  config: McpServerConfig,
) {
  const text = (await readMcpConfig(path)) ?? "{}";
  const settings: unknown = JSON.parse(text);
  assertUniqueJsonKeys(text);
  if (
    !isRecord(settings) ||
    (Object.hasOwn(settings, "amp.mcpServers") &&
      !isRecord(settings["amp.mcpServers"]))
  )
    throw new Error(`Invalid Amp settings in ${path}.`);
  return editJsonServer(
    text,
    ["amp.mcpServers", cliName],
    config.url ? { url: config.url } : config,
  );
}

export async function checkProjectConfig(
  root: string,
  file: string,
  directory = false,
) {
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
      if (
        directory &&
        (path !== file || target !== join(root, ".agents", "skills"))
      )
        throw new Error(`Invalid project skill directory: ${path}`);
      if (path === file) entry = await stat(target);
    }
    if (directory && path === file && entry && !entry.isDirectory())
      throw new Error(`Invalid project skill directory: ${path}`);
    if (
      !directory &&
      path === file &&
      entry &&
      (!entry.isFile() || entry.nlink !== 1)
    )
      throw new Error(
        `Project configuration must be a regular file with one link: ${path}`,
      );
  }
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
  let amp = false;
  if (requested.length) {
    for (const target of requested) {
      const key = target.toLowerCase();
      if (key === "amp") {
        if (local) throw new Error("Amp supports only --scope user.");
        amp = true;
        continue;
      }
      const type =
        all.find((type) => type === key) ??
        (Object.hasOwn(agentAliases, key) ? agentAliases[key] : undefined);
      if (!type)
        throw new Error(
          `Unknown MCP agent: ${target}. Available agents: ${[...all, "amp"].join(", ")}.`,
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
    for (const type of candidates) {
      if (
        (!local || agents[type].localConfigPath) &&
        agents[type].supportedTransports.includes(config.type ?? "stdio")
      )
        targets.add(type);
    }
    amp = !local && (options.all === true || existsSync(ampDir));
    if (!targets.size && !amp)
      throw new Error(
        `No compatible MCP clients detected in ${local ? "project" : "user"} scope. Select --agent NAME or use --all to register every compatible client in this scope.`,
      );
  }
  const staged = new Map<string, string>();
  const edits = new Map<
    AgentType,
    { path: string; text: string; original: string | undefined }
  >();
  for (const type of targets) {
    const agent = agents[type];
    if (!agent.supportedTransports.includes(config.type ?? "stdio"))
      throw new Error(
        `${agent.displayName} does not support this MCP transport.`,
      );
    if (local && !agent.localConfigPath)
      throw new Error(
        `${agent.displayName} does not support project registration.`,
      );
    const path =
      agent.resolveConfigPath?.(agent, { local, cwd }) ??
      (local ? join(cwd, agent.localConfigPath!) : agent.configPath);
    if (local) await checkProjectConfig(cwd, path);
    const resolved = await realpath(path).catch(
      (error: NodeJS.ErrnoException) => {
        if (error.code !== "ENOENT") throw error;
        return path;
      },
    );
    const original = staged.get(resolved) ?? (await readMcpConfig(path));
    if (type === "codex" || original !== undefined) {
      const text = editMcpConfig(
        original ?? "",
        agent,
        cliName,
        config,
        local,
        path,
      );
      if (text !== undefined) {
        staged.set(resolved, text);
        edits.set(type, { path, text, original });
      }
    }
  }
  const ampPath = join(ampDir, "settings.json");
  const settings = amp
    ? await ampSettings(ampPath, cliName, config)
    : undefined;
  const installed = [];
  for (const type of targets) {
    const edit = edits.get(type);
    if (edit) {
      if (type === "fx") {
        await chmod(dirname(edit.path), 0o700);
        await chmod(edit.path, 0o600);
      }
      if (edit.original === undefined)
        await mkdir(dirname(edit.path), { recursive: true });
      if (edit.text !== edit.original)
        await writeFile(edit.path, edit.text, { mode: 0o600 });
      installed.push(agents[type].displayName);
      continue;
    }
    const result = upsertServer(type, cliName, config, { local, cwd });
    if (!result.success)
      throw new Error(`${agents[type].displayName}: ${result.error}`);
    installed.push(agents[type].displayName);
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
