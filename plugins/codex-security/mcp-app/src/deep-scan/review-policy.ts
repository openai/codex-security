import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import type { ThreadEvent } from "@openai/codex-sdk";
import {
  McpPageBytes,
  snapshotServer,
  snapshotTools,
  tokenVariable,
  type SnapshotEndpoint,
} from "../kanban/thorough/snapshot-tools.ts";
import type { SourceDelivery } from "../kanban/review-executor.ts";
import { DeepScanNonRetryableError } from "./errors.js";
import { withPreflightClient } from "./permission-profile-preflight.js";

// Native tools have no file or network grants. The host has already applied
// the parent's read policy to the snapshot that the MCP reader serves.
export const reviewPermissionProfile = {
  filesystem: { ":root": "deny" },
  network: { enabled: false },
};

export function disableExecutionEnvironment(env: Record<string, string>) {
  for (const key of Object.keys(env)) {
    if (/^CODEX_EXEC_SERVER_(URL$|NOISE_)/i.test(key)) delete env[key];
  }
  // Also removes tools like apply_patch which require a local environment
  // but aren't gated by features.shell_tool.
  env.CODEX_EXEC_SERVER_URL = "none";
}

export function registerReader(
  snapshot: SnapshotEndpoint | undefined,
  cwd: string,
  inherited: Set<string>,
  env: Record<string, string>,
) {
  if (!snapshot) return;
  if (cwd !== snapshot.workspace || inherited.has(snapshotServer))
    throw new DeepScanNonRetryableError(
      "Cannot bind cs_source to this review. Check the workspace and reserve this MCP name for the snapshot reader.",
    );
  // Carry the bearer in the per-child environment so argv, config and board
  // records never need it. Bypass ambient HTTP proxies for the loopback URL.
  const bypass = new Set(["127.0.0.1"]);
  for (const key of Object.keys(env)) {
    if (key.toUpperCase() === "NO_PROXY") {
      if (env[key]) bypass.add(env[key]);
      delete env[key];
    } else if (key.toUpperCase() === tokenVariable) delete env[key];
  }
  env.NO_PROXY = [...bypass].join(",");
  env[tokenVariable] = snapshot.token;
  return {
    [snapshotServer]: {
      url: snapshot.url,
      bearer_token_env_var: tokenVariable,
      enabled: true,
      required: true,
      enabled_tools: [...snapshotTools],
      omit_tools_from: ["deferred", "code_mode"],
    },
  };
}

function requirePolicy(ok: unknown, detail: string): asserts ok {
  if (!ok)
    throw new DeepScanNonRetryableError(
      "Codex cannot start this review. " + detail,
    );
}
function record(value: unknown): Record<string, unknown> {
  requirePolicy(
    value && typeof value === "object" && !Array.isArray(value),
    "Invalid tool preflight response.",
  );
  return value as Record<string, unknown>;
}
const empty = (v: unknown) => Array.isArray(v) && !v.length;
// A token per byte is a conservative bound. Reserve additional room for
// Codex's serialization of the MCP result, including JSON escapes.
export const sourceTokenLimit = 2 * McpPageBytes + 1024;

/** Probe the final launch, with inherited servers disabled. Check Codex's
 * actual catalog and environment availability before sending a model request. */
export function verifyReviewTools(
  options: Parameters<typeof withPreflightClient>[0],
  reader: ReturnType<typeof registerReader>,
) {
  return withPreflightClient(options, async (client) => {
    for (const environmentId of ["local", "remote"]) {
      const { status } = await client.request("environment/status", {
        environmentId,
      });
      requirePolicy(
        status === "unknown",
        "The worker still has an execution environment.",
      );
    }
    const config = record(
      (await client.request("config/read", { cwd: options.cwd })).config,
    );
    const features = record(config.features);
    requirePolicy(
      features.config_tools !== true,
      "Disable config_tools before starting a source review.",
    );
    if (reader)
      requirePolicy(
        Number(config.tool_output_token_limit) >= sourceTokenLimit,
        "The tool output limit could truncate a source page.",
      );
    for (const name of [
      "shell_tool",
      "unified_exec",
      "multi_agent",
      "multi_agent_v2",
      "apps",
      "plugins",
      "memories",
      "request_permissions_tool",
      "computer_use",
      "code_mode",
      "js_repl",
      "image_generation",
      "view_image",
    ]) {
      requirePolicy(
        features[name] === false,
        "The effective configuration permits " + name + ".",
      );
    }
    requirePolicy(
      config.approval_policy === "never" &&
        config.web_search === "disabled" &&
        record(config.agents).enabled === false,
      "The effective review policy has changed.",
    );
    const servers = record(config.mcp_servers ?? {});
    for (const [name, server] of Object.entries(servers)) {
      if (reader && name === snapshotServer) continue;
      requirePolicy(
        record(server).enabled === false,
        "An inherited MCP server is enabled.",
      );
    }
    if (reader) {
      const actual = record(servers[snapshotServer]);
      for (const [name, value] of Object.entries(reader[snapshotServer])) {
        requirePolicy(
          isDeepStrictEqual(actual[name], value),
          "The reader's " + name + " setting differs from this assignment.",
        );
      }
    }
    let found = false,
      cursor: string | null = null;
    const seen = new Set<string>();
    do {
      const list = await client.request("mcpServerStatus/list", { cursor });
      requirePolicy(Array.isArray(list.data), "Missing MCP catalog.");
      for (const row of list.data) {
        const { name, tools, toolsError, resources, resourceTemplates } =
          record(row);
        requirePolicy(
          !toolsError,
          "Could not load tools for " + name + ". " + toolsError,
        );
        requirePolicy(
          empty(resources) && empty(resourceTemplates),
          "Unexpected MCP resources.",
        );
        const names = Object.keys(record(tools));
        if (reader && name === snapshotServer) {
          requirePolicy(
            !found &&
              isDeepStrictEqual(names.sort(), [...snapshotTools].sort()),
            "Expected read_source, list_source and search_source.",
          );
          found = true;
        } else
          requirePolicy(
            names.length === 0,
            "Unexpected MCP tools in the worker catalog.",
          );
      }
      const next = list.nextCursor ?? null;
      requirePolicy(
        next === null || (typeof next === "string" && next && !seen.has(next)),
        "Invalid MCP catalog cursor.",
      );
      cursor = next;
      if (cursor) seen.add(cursor);
    } while (cursor);
    requirePolicy(
      !reader || found,
      "Codex did not expose the snapshot tools for this model.",
    );
  });
}

/** Only the native MCP result channel supplies delivery evidence. The model
 * cannot establish coverage by repeating a hash from a prompt or report. */
export class SourceObservations {
  readonly delivery: SourceDelivery = [];
  readonly path?: string;
  constructor(path?: string) {
    this.path = path;
  }
  observe(event: ThreadEvent) {
    if (!this.path || event.type !== "item.completed") return;
    const { item } = event;
    if (
      item.type !== "mcp_tool_call" ||
      item.status !== "completed" ||
      item.server !== snapshotServer ||
      item.tool !== "read_source" ||
      item.result?.content.length !== 1
    )
      return;
    const [block] = item.result.content;
    if (block.type !== "text" || typeof block.text !== "string") return;
    let page;
    try {
      page = JSON.parse(block.text);
    } catch {
      return;
    }
    if (page?.path !== this.path) return;
    const { text, startByte, endByte } = page;
    if (
      typeof text !== "string" ||
      !Number.isSafeInteger(startByte) ||
      startByte < 0 ||
      !Number.isSafeInteger(endByte) ||
      Buffer.byteLength(text) !== endByte - startByte
    )
      return;
    this.delivery.push({
      startByte,
      endByte,
      sha256: createHash("sha256").update(text).digest("hex"),
    });
  }
}
