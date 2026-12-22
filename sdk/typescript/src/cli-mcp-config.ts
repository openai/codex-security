import type { AgentConfig, McpServerConfig } from "add-mcp";
import {
  applyEdits,
  modify,
  parse,
  stripComments,
  type ParseError,
} from "jsonc-parser";
import { isDeepStrictEqual } from "node:util";
import { parse as parseToml, stringify as toml } from "smol-toml";
import { isTomlTable, parseCodexSettings } from "./config.js";
import { assertUniqueJsonKeys } from "./json-keys.js";
import { isRecord } from "./record.js";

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
  if (bucket !== undefined && !isTomlTable(bucket))
    throw new Error(`Invalid ${key} table.`);
  const block = toml({ [key]: { [name]: entry } });
  const table = read(block)[key]!;
  const exists = bucket !== undefined && Object.hasOwn(bucket, name);
  if (bucket) Object.assign(bucket, table);
  else expected[key] = table;
  const matches = (source: string) => {
    try {
      return isDeepStrictEqual(read(source), expected);
    } catch {
      return false;
    }
  };
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const append = (prefix: string) =>
    (prefix && !prefix.endsWith("\n") ? prefix + eol : prefix) +
    block.replaceAll("\n", eol);
  if (!exists) {
    const edited = append(text);
    if (matches(edited)) return edited;
  } else {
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
  if (!isTomlTable(servers))
    throw new Error(`Invalid Codex MCP settings in ${path}.`);
  const previous = servers[name] ?? {};
  if (!isTomlTable(previous) || !isRecord(launcher))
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

function editJsonServer(text: string, path: string[], entry: unknown) {
  const edits = modify(text, path, entry, {
    formattingOptions: {
      insertSpaces: true,
      tabSize: 2,
      eol: text.includes("\r\n") ? "\r\n" : "\n",
    },
  });
  return applyEdits(text, edits);
}

/** Return the staged contents, or defer clients with specialized writers to add-mcp. */
export function editMcpConfig(
  text: string | null,
  agent: AgentConfig,
  name: string,
  config: McpServerConfig,
  local: boolean,
  path: string = agent.configPath,
): string | undefined {
  if (text === null) {
    if (agent.name !== "codex" && agent.name !== "amp") return;
    text = agent.name === "amp" ? "{}" : "";
  }
  const key = (local ? agent.localConfigKey : undefined) ?? agent.configKey;
  const value = () =>
    agent.transformConfig(name, config, { local, configKey: key });
  if (agent.name === "codex") return editCodexServer(text, path, name, value());
  if (agent.format === "toml") return editToml(text, key, name, value());
  if (agent.format !== "json") return;
  const strict = agent.name === "amp" || agent.name === "github-copilot-cli";
  const bom =
    !strict && agent.name !== "opencode" && text.startsWith("\uFEFF")
      ? "\uFEFF"
      : "";
  text = text.slice(bom.length);
  const errors: ParseError[] = [];
  const settings: unknown = parse(text, errors, {
    allowEmptyContent: !strict,
    disallowComments: strict,
    allowTrailingComma: !strict,
  });
  const invalid = () =>
    new Error(`Invalid ${agent.displayName} settings in ${path}.`);
  if (!errors.length && settings === undefined) return;
  if (errors.length || !isRecord(settings)) throw invalid();
  assertUniqueJsonKeys(stripComments(text, " "));
  const keys = key
    .split(/(?<!\\)\./u)
    .map((part) => part.replaceAll("\\.", "."));
  let map = settings;
  for (const part of keys) {
    if (!Object.hasOwn(map, part)) break;
    const next = map[part];
    if (!isRecord(next)) throw invalid();
    map = next;
  }
  // add-mcp enforces fx permissions and distinguishes native and legacy OpenCode layouts.
  if (agent.name === "fx") return;
  if (agent.name === "opencode") {
    if (
      isRecord(settings["mcp"]) &&
      Object.hasOwn(settings["mcp"], "servers") &&
      !isRecord(settings["mcp"]["servers"])
    )
      throw invalid();
    return;
  }
  if (
    local &&
    agent.name === "github-copilot-cli" &&
    Object.hasOwn(settings, "servers")
  )
    throw new Error(
      `Move VS Code servers to mcpServers before updating ${path}.`,
    );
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
    throw new Error(
      `Move the existing server map under mcpServers before updating ${path}.`,
    );
  return bom + editJsonServer(text, [...keys, name], value());
}
