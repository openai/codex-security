import type { AgentConfig, McpServerConfig } from "add-mcp";
import {
  applyEdits,
  modify,
  parse,
  stripComments,
  type ParseError,
} from "jsonc-parser";
import { isUtf8 } from "node:buffer";
import { readFile } from "node:fs/promises";
import { isDeepStrictEqual } from "node:util";
import { parse as parseToml, stringify as toml } from "smol-toml";
import { isConfigTable, parseCodexSettings } from "./config.js";
import { assertUniqueJsonKeys } from "./json-keys.js";
import { isRecord } from "./record.js";

export async function readMcpConfig(path: string) {
  const bytes = await readFile(path).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
  });
  if (!bytes) return;
  if (!isUtf8(bytes))
    throw new Error(`MCP configuration must be UTF-8: ${path}`);
  return bytes.toString("utf8");
}

/** Leave unrelated TOML text (comments, dates, large integers) intact.
 * Check the entire edited document before accepting any text replacement. */
function editToml(
  text: string,
  key: string,
  name: string,
  entry: unknown,
): string {
  const read = (s: string) => parseToml(s, { integersAsBigInt: true });
  const expected = read(text);
  const bucket = expected[key];
  if (bucket !== undefined && !isRecord(bucket))
    throw new Error(`Invalid ${key} table.`);
  const block = toml({ [key]: { [name]: entry } });
  const table = read(block)[key] as Record<string, unknown>;
  const exists = bucket !== undefined && Object.hasOwn(bucket, name);
  if (isRecord(bucket)) Object.assign(bucket, table);
  else expected[key] = read(block)[key]!;
  const matches = (source: string) => {
    try {
      return isDeepStrictEqual(read(source), expected);
    } catch {
      return false;
    }
  };
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const append = (prefix: string) =>
    (prefix ? prefix + eol : "") + block.replaceAll("\n", eol) + eol;
  if (!exists && matches(append(text))) return append(text);
  if (exists) {
    // Recognize ordinary and quoted table headers with the TOML parser.
    // A header-like line inside a multiline value must never change other data.
    let drop = false;
    let serverMap = false;
    const lines = text.split(/(?<=\n)/u).filter((line) => {
      if (line.trimStart().startsWith("[")) {
        try {
          const header = read(line);
          const group = header[key];
          drop = isRecord(group) && Object.hasOwn(group, name);
          serverMap = isRecord(group) && !Object.keys(group).length;
        } catch {
          /* Not a standalone header. */
        }
      }
      if (serverMap && line.includes("=")) {
        // An inline server in [mcp_servers] can move to its own table.
        try {
          if (Object.hasOwn(read(line), name)) return false;
        } catch {
          /* A multiline entry needs the full document. */
        }
      }
      return !drop || /^\s*(?:#|$)/u.test(line);
    });
    const edited = append(lines.join(""));
    if (matches(edited)) return edited;
  }
  // An inline table cannot be extended by appending a header.
  if (!text.includes("#")) {
    const edited = toml(expected) + eol;
    if (matches(edited)) return edited;
  }
  throw new Error(
    `Cannot preserve this TOML layout. Move ${key}.${name} to its own table and retry.`,
  );
}

// Keep server preferences independent of the selected transport.
function editCodexServer(
  text: string,
  path: string,
  name: string,
  launcher: unknown,
) {
  const settings = parseCodexSettings(text);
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
  if (isDeepStrictEqual(transport(previous), transport(launcher))) return text;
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
  return editToml(text, "mcp_servers", name, { ...retained, ...launcher });
}

export function editJsonServer(text: string, path: string[], entry: unknown) {
  const edits = modify(text, path, entry, {
    formattingOptions: {
      insertSpaces: true,
      tabSize: 2,
      eol: text.includes("\r\n") ? "\r\n" : "\n",
    },
  });
  return applyEdits(text, edits);
}

export function editMcpConfig(
  text: string,
  agent: AgentConfig,
  name: string,
  config: McpServerConfig,
  local: boolean,
  path: string = agent.configPath,
): string | undefined {
  const key = (local ? agent.localConfigKey : undefined) ?? agent.configKey;
  const value = (configKey: string) =>
    agent.transformConfig(name, config, { local, configKey });
  if (agent.name === "codex")
    return editCodexServer(text, path, name, value(key));
  if (agent.format === "toml") return editToml(text, key, name, value(key));
  if (agent.format !== "json") return;
  if (agent.name === "opencode" && !stripComments(text).trim()) text += "\n{}";
  const errors: ParseError[] = [];
  const settings: unknown = parse(text, errors, { allowTrailingComma: true });
  if (
    errors.length ||
    !isRecord(settings) ||
    (Object.hasOwn(settings, key) && !isRecord(settings[key]))
  )
    throw new Error(
      `Invalid ${agent.displayName} configuration. Expected an object with a valid ${key} map.`,
    );
  assertUniqueJsonKeys(stripComments(text, " "));
  if (agent.name === "github-copilot-cli") {
    JSON.parse(text); // Copilot CLI requires strict JSON.
    if (local && Object.hasOwn(settings, "servers")) return; // SDK diagnoses a VS Code wrapper.
  }
  // OpenCode distinguishes native and legacy server maps.
  if (
    agent.name === "opencode" &&
    isRecord(settings["mcp"]) &&
    "servers" in settings["mcp"]
  ) {
    if (!isRecord(settings["mcp"]["servers"]))
      throw new Error(`Invalid OpenCode MCP servers in ${path}.`);
    const mcp = settings["mcp"];
    const servers = mcp["servers"] as Record<string, unknown>;
    // A legacy server can itself be named "servers".
    const isServer = (v: unknown) =>
      isRecord(v) &&
      (typeof v["type"] === "string" ||
        typeof v["url"] === "string" ||
        typeof v["command"] === "string" ||
        Array.isArray(v["command"]) ||
        typeof v["enabled"] === "boolean" ||
        typeof v["disabled"] === "boolean");
    if (
      !isServer(servers) &&
      (Object.hasOwn(servers, name) || !Object.values(mcp).some(isServer))
    )
      return editJsonServer(
        text,
        ["mcp", "servers", name],
        value("mcp.servers"),
      );
  }
  if (
    local &&
    (agent.name === "github-copilot-cli" || agent.name === "claude-code") &&
    !Object.hasOwn(settings, "mcpServers") &&
    Object.values(settings).length &&
    Object.values(settings).every(
      (x) =>
        isRecord(x) &&
        ["command", "url", "type"].some(
          (field) => typeof x[field] === "string",
        ),
    )
  )
    // Migrate legacy bare server maps without re-serializing their values.
    text = `{"mcpServers":${text}\n}`;
  return editJsonServer(text, [key, name], value(key));
}
