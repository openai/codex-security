import { appendFile, mkdir, writeFile } from "node:fs/promises";
import type { ScanProgress } from "../../src/worker-progress.js";
import { jsonLines } from "./json.js";
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import { join } from "node:path";
import type { ThreadEvent } from "@openai/codex-sdk";

export const scanThreadId = "scan-thread";
export const lowerUuid7Turn = "019f9e4d-b3ba-7000-8000-000000000001";
export const childUuid7Thread = "019f9e4d-b3ba-7000-8000-000000000002";
export const higherUuid7Turn = "019f9e4d-b3ba-7000-8000-000000000003";
const uuid7EventTimestamp = "2026-07-26T12:02:00.250Z";
export const ownedSdkUsage = {
  input_tokens: 100,
  cached_input_tokens: 0,
  cache_write_input_tokens: 0,
  output_tokens: 10,
  reasoning_output_tokens: 0,
  total_tokens: 110,
};
export const ownedPluginUsage = {
  inputTokens: 100,
  cachedInputTokens: 0,
  cacheWriteInputTokens: 0,
  outputTokens: 10,
  reasoningOutputTokens: 0,
  totalTokens: 110,
};

export function appendRecord(path: string, row: unknown) {
  return appendFile(path, JSON.stringify(row) + "\n");
}

export function appendRecords(path: string, rows: readonly unknown[]) {
  return appendFile(path, jsonLines(rows) + "\n");
}

export function customToolOutput(output: string, callId?: string) {
  return {
    type: "response_item",
    payload: {
      type: "custom_tool_call_output",
      ...(callId === undefined ? {} : { call_id: callId }),
      output,
    },
  };
}

export function nativeMessage(
  content: string | readonly string[],
  id?: string,
) {
  const parts = typeof content === "string" ? [content] : content;
  return {
    type: "event_msg",
    payload: {
      type: "item_completed",
      item: {
        type: "AgentMessage",
        ...(id === undefined ? {} : { id }),
        content: parts.map((text) => ({ type: "Text", text })),
      },
    },
  };
}

export function responseMessage(
  content: string | readonly string[],
  id?: string,
) {
  const parts = typeof content === "string" ? [content] : content;
  return {
    type: "response_item",
    payload: {
      type: "message",
      ...(id === undefined ? {} : { id }),
      role: "assistant",
      content: parts.map((text) => ({ type: "output_text", text })),
    },
  };
}

export function legacyMessage(message: string) {
  return { type: "event_msg", payload: { type: "agent_message", message } };
}

export function completedMessage(id: string, text: string): ThreadEvent {
  return { type: "item.completed", item: { type: "agent_message", id, text } };
}

export function scanProgress(
  phase: ScanProgress["phase"],
  filesCompleted: number,
  filesTotal: number,
): ScanProgress {
  return { phase, filesCompleted, filesTotal };
}

export function basicUsage(input_tokens: number, output_tokens: number) {
  return { input_tokens, output_tokens };
}

export function legacyUsageRecord(usage: Record<string, number>) {
  return {
    type: "event_msg",
    payload: { type: "token_count", info: { total_token_usage: usage } },
  };
}

export function progressMarker(
  phase: string,
  filesCompleted: number,
  filesTotal: number,
): string {
  return `CODEX_SECURITY_SCAN_PROGRESS ${JSON.stringify({ phase, filesCompleted, filesTotal })}`;
}

// Exact ASCII fixture for the pinned native 64 KiB persistence representation.
export const commandHead = "h".repeat(32_743);
export const commandTail = "t".repeat(32_743);
export const persistedCommandOutput = `${commandHead}\n... command output truncated for persistence ...\n${commandTail}`;
export const commandOutput = (middle: string) =>
  `${commandHead}\n${middle}\n${commandTail}`;

export function nativeCommand(
  command: string | readonly string[],
  output: string,
  id?: string,
) {
  return {
    type: "event_msg",
    payload: {
      type: "item_completed",
      item: {
        type: "CommandExecution",
        ...(id === undefined ? {} : { id }),
        command: typeof command === "string" ? [command] : command,
        aggregated_output: output,
      },
    },
  };
}

export function completedCommand(
  command: string,
  output: string,
  id = command,
): ThreadEvent {
  return {
    type: "item.completed",
    item: {
      type: "command_execution",
      id,
      command,
      aggregated_output: output,
      status: "completed",
      exit_code: 0,
    },
  };
}

function uuid7TaskStarted(turnId: string): Record<string, unknown> {
  return {
    type: "event_msg",
    timestamp: uuid7EventTimestamp,
    payload: {
      type: "task_started",
      turn_id: turnId,
      started_at: 1_785_067_320,
    },
  };
}

function uuid7TokenSnapshot(
  inputTokens: number,
  outputTokens: number,
): Record<string, unknown> {
  return {
    type: "event_msg",
    timestamp: uuid7EventTimestamp,
    payload: {
      type: "token_count",
      info: {
        total_token_usage: {
          ...ownedSdkUsage,
          input_tokens: inputTokens,
          output_tokens: outputTokens,
          total_tokens: inputTokens + outputTokens,
        },
      },
    },
  };
}

export function ownershipRollout(
  replayedTurnIds: readonly string[],
  {
    replay = [],
    inherited,
    owned,
  }: {
    replay?: readonly Record<string, unknown>[];
    inherited?: Record<string, number>;
    owned?: Record<string, number>;
  } = {},
): Record<string, unknown>[] {
  return [
    {
      type: "session_meta",
      payload: {
        id: childUuid7Thread,
        timestamp: uuid7EventTimestamp,
        source: {
          subagent: { thread_spawn: { parent_thread_id: scanThreadId } },
        },
      },
    },
    {
      type: "session_meta",
      payload: {
        id: scanThreadId,
        timestamp: "2026-07-26T12:00:00.000Z",
        source: "exec",
      },
    },
    ...replayedTurnIds.map(uuid7TaskStarted),
    ...replay,
    inherited ? legacyUsageRecord(inherited) : uuid7TokenSnapshot(1_000, 100),
    uuid7TaskStarted(higherUuid7Turn),
    owned ? legacyUsageRecord(owned) : uuid7TokenSnapshot(1_100, 110),
    {
      type: "event_msg",
      timestamp: uuid7EventTimestamp,
      payload: { type: "task_complete" },
    },
  ];
}

export function readPluginRolloutUsage(
  pluginRoot: string,
  rolloutPath: string,
): unknown {
  const script = `
    const [bundle,path,threadId,parentThreadId]=process.argv.slice(1);
    const {readRolloutUsage,rolloutLines,usageTimestamp}=(await import(bundle)).default;
    const {tokens,warnings}=await readRolloutUsage(rolloutLines(path),{
      threadId,parentThreadId,startedAt:usageTimestamp("2026-07-26T12:00:00Z"),
      isScanOwner:false,resumeOwner:false
    });
    console.log(JSON.stringify({usage:tokens,warnings:[...warnings].sort()},(_,value)=>typeof value==="bigint"?Number(value):value));
  `;
  return JSON.parse(
    execFileSync(
      "node",
      [
        "--input-type=module",
        "-e",
        script,
        pathToFileURL(join(pluginRoot, "mcp", "helpers.mjs")).href,
        rolloutPath,
        childUuid7Thread,
        scanThreadId,
      ],
      { encoding: "utf8" },
    ),
  );
}

type SessionParentField = "source" | "parent_thread_id" | "forked_from_id";

export function parentMetadata(
  parentThreadId: string,
  field: SessionParentField,
) {
  return field === "source"
    ? {
        source: {
          subagent: { thread_spawn: { parent_thread_id: parentThreadId } },
        },
      }
    : { [field]: parentThreadId };
}

export async function writeRollout(
  home: string,
  threadId: string,
  rows: readonly unknown[],
  archived = false,
) {
  const directory = join(
    home,
    archived ? "archived_sessions" : "sessions",
    "2026",
    "07",
    "26",
  );
  await mkdir(directory, { recursive: true });
  const path = join(directory, `rollout-${threadId}.jsonl`);
  await writeFile(path, jsonLines(rows) + "\n");
  return path;
}

type SessionMetadata = {
  parent?: string;
  cwd?: string;
  timestamp?: string;
  parentField?: SessionParentField;
  archived?: boolean;
};

export function writeSessionEvents(
  home: string,
  threadId: string,
  events: readonly unknown[] = [],
  {
    parent,
    cwd,
    timestamp,
    parentField = "source",
    archived,
  }: SessionMetadata = {},
): Promise<string> {
  return writeRollout(
    home,
    threadId,
    [
      {
        type: "session_meta",
        payload: {
          id: threadId,
          cwd,
          timestamp,
          ...(parent === undefined ? {} : parentMetadata(parent, parentField)),
        },
      },
      ...events,
    ],
    archived,
  );
}

export function writeSession(
  home: string,
  threadId: string,
  usage: Record<string, number>,
  metadata?: SessionMetadata,
): Promise<string> {
  return writeSessionEvents(
    home,
    threadId,
    [legacyUsageRecord(usage)],
    metadata,
  );
}
