import { appendFile, mkdir, writeFile } from "node:fs/promises";
import type { ScanProgress } from "../../src/worker-progress.js";
import { jsonLines } from "./json.js";
import { runNodePython } from "./python-probe.js";
import * as filesystem from "node:fs/promises";
import type { ScanCostTracker } from "../../src/cost.js";
import { spyOn } from "bun:test";
import { basename, dirname, join } from "node:path";
import type { ThreadEvent } from "@openai/codex-sdk";
import assert from "node:assert/strict";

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
export const ownedPythonUsage = {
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
export function commandWithPreview(middle: string, visiblePrefix?: string) {
  const head =
    visiblePrefix === undefined
      ? commandHead
      : (visiblePrefix + "\n").padEnd(commandHead.length, "h");
  return {
    full: `${head}\n${middle}\n${commandTail}`,
    saved: `${head}\n... command output truncated for persistence ...\n${commandTail}`,
  };
}
export const persistedCommandOutput = commandWithPreview("").saved;
export const commandOutput = (middle: string) =>
  commandWithPreview(middle).full;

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
    uuid7TokenSnapshot(1_000, 100),
    uuid7TaskStarted(higherUuid7Turn),
    uuid7TokenSnapshot(1_100, 110),
    {
      type: "event_msg",
      timestamp: uuid7EventTimestamp,
      payload: { type: "task_complete" },
    },
  ];
}

export function readPythonRolloutUsage(
  pluginRoot: string,
  rolloutPath: string,
): unknown {
  const python = Bun.which("python3") ?? Bun.which("python");
  assert.notEqual(python, null);
  const probe = [
    "import json, sys",
    "from datetime import datetime, timezone",
    "from pathlib import Path",
    "sys.path.insert(0, sys.argv[1])",
    "import workbench_scan_usage",
    "session = workbench_scan_usage.RolloutSession(sys.argv[3], sys.argv[4], Path(sys.argv[2]))",
    "usage = workbench_scan_usage._read_rollout_usage(",
    "    session,",
    "    started_at=datetime(2026, 7, 26, 12, tzinfo=timezone.utc),",
    "    completed_at=None,",
    ")",
    "print(json.dumps({'usage': usage.tokens, 'warnings': sorted(usage.warnings)}, sort_keys=True))",
  ].join("\n");
  const result = runNodePython(python!, [
    "-c",
    probe,
    join(pluginRoot, "scripts"),
    rolloutPath,
    childUuid7Thread,
    scanThreadId,
  ]);

  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout) as unknown;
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
) {
  const directory = join(home, "sessions", "2026", "07", "26");
  await mkdir(directory, { recursive: true });
  const path = join(directory, `rollout-${threadId}.jsonl`);
  await writeFile(path, jsonLines(rows) + "\n");
  return path;
}

export function writeSession(
  home: string,
  threadId: string,
  usage: Record<string, number>,
  {
    parent,
    cwd,
    timestamp,
    parentField = "source",
  }: {
    parent?: string;
    cwd?: string;
    timestamp?: string;
    parentField?: SessionParentField;
  } = {},
): Promise<string> {
  return writeRollout(home, threadId, [
    {
      type: "session_meta",
      payload: {
        id: threadId,
        cwd,
        timestamp,
        ...(parent === undefined ? {} : parentMetadata(parent, parentField)),
      },
    },
    legacyUsageRecord(usage),
  ]);
}

export async function startManualTracking(
  tracker: ScanCostTracker,
  threadId = scanThreadId,
) {
  tracker.start(threadId);
  await tracker.stop();
}

export function preferRollout(file: string) {
  const original = filesystem.readdir;
  return spyOn(filesystem, "readdir").mockImplementation((async (
    ...args: Parameters<typeof original>
  ) => {
    const entries = await original(...args);
    if (String(args[0]) !== dirname(file)) return entries;
    const first = basename(file);
    return entries.toSorted(
      (left, right) =>
        Number(String(right.name) === first) -
        Number(String(left.name) === first),
    );
  }) as typeof original);
}

export function beforeNextClose(
  path: string,
  callback: () => void | Promise<void>,
  skipReads = 0,
) {
  const original = filesystem.open;
  let reads = 0;
  return spyOn(filesystem, "open").mockImplementation(
    async (...args: Parameters<typeof original>) => {
      const handle = await original(...args);
      if (String(args[0]) === path && reads++ === skipReads) {
        const close = handle.close.bind(handle);
        handle.close = async () => {
          try {
            await callback();
          } finally {
            await close();
          }
        };
      }
      return handle;
    },
  );
}

export const inventory = (total: number) => scanProgress("discovery", 0, total);
export type ProgressOutput = string | ScanProgress | readonly ScanProgress[];
export const progressText = (value: ProgressOutput) =>
  typeof value === "string"
    ? value
    : [value]
        .flat()
        .map((p) => progressMarker(p.phase, p.filesCompleted, p.filesTotal))
        .join("\n");

export function progressReceipt(value: ScanProgress | string, id?: string) {
  return customToolOutput(progressText(value), id);
}

export const nativeArgv = ["printf", "saved-argument"];
export const commandDisplay = (changed: boolean) =>
  changed ? "printf [omitted]" : nativeArgv.join(" ");

export function writeWorkerSession(codexHome: string, id = "worker-thread") {
  return writeSession(codexHome, id, {}, { parent: "thread-1" });
}
