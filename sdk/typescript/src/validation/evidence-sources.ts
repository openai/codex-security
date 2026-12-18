import type { DependencySearch } from "./reachability.js";
import type { JsonObject, JsonValue } from "../config.js";
import { dependencyRecordHash } from "./attempt-store.js";
import { ConfigurationError } from "../errors.js";
import { isRecord } from "../record.js";

export const investigationServer = "dependency_investigation";
export const commandEvidenceTool = "command_execution";
export const evidencePageSize = 4000;

export interface DependencyEvidenceSource {
  server: string;
  instructions: string;
}

export interface DependencyEvidenceRecord {
  server: string;
  tool: string;
  arguments: unknown;
  result: Record<string, unknown>;
  sha256: string;
}

type CommandEvidence = DependencyEvidenceRecord & {
  result: {
    command: string;
    cwd: string;
    exitCode: number;
    output: string | null;
  };
};

export function isCommandEvidence(
  record: DependencyEvidenceRecord,
): record is CommandEvidence {
  return (
    record.server === investigationServer && record.tool === commandEvidenceTool
  );
}

function commandEvidence(
  item: Record<string, unknown>,
): CommandEvidence | undefined {
  const { command, cwd, exitCode, aggregatedOutput: output } = item;
  if (
    item["status"] !== "completed" ||
    exitCode !== 0 ||
    typeof command !== "string" ||
    typeof cwd !== "string" ||
    (typeof output !== "string" && output !== null)
  )
    return;
  // One receipt binds the output and exit status to the invocation that produced them.
  const record = {
    server: investigationServer,
    tool: commandEvidenceTool,
    arguments: {},
    result: { command, cwd, exitCode, output },
  };
  return { ...record, sha256: dependencyRecordHash(record) };
}

/** Use the selected servers with their native Codex connection and tool settings. */
export function selectDependencyEvidenceServers(
  sources: readonly DependencyEvidenceSource[],
  configured: JsonValue | undefined,
): JsonObject {
  const selected = new Map<string, JsonObject>();
  for (const { server } of sources) {
    const settings =
      isRecord(configured) && Object.hasOwn(configured, server)
        ? configured[server]
        : undefined;
    if (!isRecord(settings) || settings["enabled"] === false)
      throw new ConfigurationError(
        `Evidence source ${JSON.stringify(server)} needs an enabled server in codex.mcp_servers.`,
      );
    if (selected.has(server))
      throw new ConfigurationError(
        `Duplicate evidence source ${JSON.stringify(server)}.`,
      );
    selected.set(server, settings);
  }
  return Object.fromEntries(selected);
}

export type DependencyEvidenceFailure = Pick<
  DependencyEvidenceRecord,
  "server" | "tool" | "arguments"
>;

// Native resource reads bypass enabled_tools, but can still be explicitly denied.
export function allowsDependencyTools(settings: unknown, ...tools: string[]) {
  if (!isRecord(settings) || settings["enabled"] === false) return false;
  const allow = settings["enabled_tools"];
  const deny = settings["disabled_tools"];
  return tools.every(
    (tool) =>
      !(Array.isArray(deny) && deny.includes(tool)) &&
      (tool === "read_mcp_resource" ||
        !Array.isArray(allow) ||
        allow.includes(tool)),
  );
}

export function failedMcpResult(result: Record<string, unknown>) {
  return result["isError"] === true || result["is_error"] === true;
}

/** Remember linked resources only for the lifetime of this investigator run. */
export function createDependencyEvidenceCapture(
  servers: JsonObject,
  onFailure?: (
    call: DependencyEvidenceFailure,
    result: Record<string, unknown>,
  ) => void,
) {
  const links = new Map(
    Object.keys(servers).map((server) => [server, new Set<string>()]),
  );
  return (event: unknown): DependencyEvidenceRecord | undefined => {
    if (
      !isRecord(event) ||
      event["method"] !== "item/completed" ||
      !isRecord(event["params"])
    )
      return;
    const item = event["params"]["item"];
    if (!isRecord(item)) return;
    if (item["type"] === "commandExecution") return commandEvidence(item);
    if (
      item["type"] !== "mcpToolCall" ||
      (item["status"] !== "completed" && item["status"] !== "failed")
    )
      return;
    const { server, tool, result } = item;
    if (
      typeof server !== "string" ||
      typeof tool !== "string" ||
      !Object.hasOwn(item, "arguments")
    )
      return;

    const linked = links.get(server);
    if (!linked || !allowsDependencyTools(servers[server], tool)) return;
    const args = item["arguments"];
    if (tool === "read_mcp_resource") {
      if (
        !isRecord(args) ||
        args["server"] !== server ||
        typeof args["uri"] !== "string" ||
        !linked.has(args["uri"])
      )
        return;
    }
    if (
      item["status"] === "failed" ||
      item["error"] != null ||
      (isRecord(result) && failedMcpResult(result))
    ) {
      onFailure?.(
        { server, tool, arguments: args },
        isRecord(result)
          ? result
          : {
              structuredContent: {
                status: "failed",
                error: item["error"] ?? null,
              },
            },
      );
      return;
    }
    if (!isRecord(result)) return;
    if (tool !== "read_mcp_resource" && Array.isArray(result["content"]))
      for (const block of result["content"])
        if (
          isRecord(block) &&
          block["type"] === "resource_link" &&
          typeof block["uri"] === "string"
        )
          linked.add(block["uri"]);
    const record = { server, tool, arguments: args, result };
    return { ...record, sha256: dependencyRecordHash(record) };
  };
}

// External providers own their argument schemas. The digest groups repeated
// requests without copying arbitrary argument values into the search summary.
// A reviewer can inspect the original arguments in the cited receipt.
export function dependencyLookupScope(args: unknown): string[] {
  return ["Request SHA-256 " + dependencyRecordHash(args)];
}

// Capturing a reply says nothing about which provider records it covers.
// Only assess coverage when a consumer needs it for a particular selection.
export function dependencyLookupSearch(
  record: DependencyEvidenceRecord,
): DependencySearch {
  return {
    source: record.server,
    tool: record.tool,
    scope: dependencyLookupScope(record.arguments),
    startedAt: null,
    finishedAt: new Date().toISOString(),
    result: "returned",
    completeness: "unknown",
    details: [],
    evidenceReferences: [record.sha256],
  };
}
