import type { AgentType, McpServerConfig } from "add-mcp";
import { z } from "incur";
import { isUtf8 } from "node:buffer";
import { existsSync } from "node:fs";
import { lstat, mkdir, realpath, stat, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { dirname, join, relative } from "node:path";
import { splitCommand } from "./command-words.js";
import { editMcpConfig } from "./cli-mcp-config.js";
import { readUtf8File } from "./utf8.js";
import { nullIfMissingFile, pathAncestors } from "./targets.js";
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

export const mcpRegistrationOptions = z.object({
  agent: z
    .array(z.string().min(1))
    .optional()
    .describe("Select an agent. Repeat for additional agents."),
  all: z
    .boolean()
    .optional()
    .describe("Register all compatible clients in the selected scope."),
  exec: z
    .string()
    .min(1)
    .optional()
    .describe("Executable name or path, passed literally."),
  package: z
    .string()
    .min(1)
    .optional()
    .describe("Run this npm package with npx."),
  arg: z
    .array(z.string())
    .optional()
    .describe(
      "Argument passed literally to --exec or --package. Repeat in order; use --arg=VALUE for flags.",
    ),
  command: z
    .string()
    .min(1)
    .optional()
    .describe(
      "Launcher command line or HTTP(S) URL. For literal arguments use --exec and --arg.",
    ),
});

type McpOptions = z.infer<typeof mcpRegistrationOptions>;

function mcpServerConfig(options: McpOptions): McpServerConfig {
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

async function realpathUtf8(path: string) {
  // Keep the identity of the resolved path when converting it to a string.
  const bytes = await realpath(path, { encoding: "buffer" });
  if (!isUtf8(bytes))
    throw new Error(
      `Resolved MCP configuration path must be valid UTF-8: ${path}`,
    );
  return bytes.toString("utf8");
}

async function resolveConfig(file: string, root?: string) {
  if (root && !isWithin(root, file))
    throw new Error(`Project configuration must stay inside ${root}: ${file}`);
  let resolved: string | undefined;
  for (const path of pathAncestors(file)) {
    if (path === root) break;
    const entry = await lstat(path).catch(nullIfMissingFile);
    if (!entry || (resolved && !entry.isSymbolicLink())) continue;
    const target = await realpathUtf8(path);
    // Use the closest existing ancestor as the edit key for new files too.
    resolved ??= join(target, relative(path, file));
    if (!root) return resolved;
    if (!isWithin(root, target))
      throw new Error(
        `Project configuration resolves outside ${root}: ${path}`,
      );
    if (path !== file) continue;
    const info = await stat(target);
    if (!info.isFile() || info.nlink !== 1)
      throw new Error(
        `Project configuration must be a regular file with one link: ${path}`,
      );
  }
  return resolved ?? file;
}

export async function registerMcp(
  cliName: string,
  options: McpOptions,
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
  const cwd = await realpathUtf8(".");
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
  if (targets.delete("amp")) targets.add("amp");
  // Validate existing files before writing. Clients may alias one path.
  const edits = new Map<string, { original: string | null; text: string }>();
  const delegated: AgentType[] = [];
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
      type === "amp"
        ? join(ampDir, "settings.json")
        : (agent.resolveConfigPath?.(agent, { local, cwd }) ??
          (local ? join(cwd, agent.localConfigPath!) : agent.configPath));
    const resolved = await resolveConfig(path, local ? cwd : undefined);
    const pending = edits.get(resolved);
    const original = pending
      ? pending.original
      : await readUtf8File(resolved).catch(nullIfMissingFile);
    const text = editMcpConfig(
      pending?.text ?? original,
      agent,
      cliName,
      config,
      local,
      path,
    );
    if (text === undefined) delegated.push(type);
    else edits.set(resolved, { original, text });
  }
  for (const [path, { original, text }] of edits) {
    if (original === null) await mkdir(dirname(path), { recursive: true });
    if (original !== text) await writeFile(path, text, { mode: 0o600 });
  }
  for (const type of delegated) {
    const result = upsertServer(type, cliName, config, { local, cwd });
    if (!result.success)
      throw new Error(`${agents[type].displayName}: ${result.error}`);
  }
  const installed = [...targets].map((type) => agents[type].displayName);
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
