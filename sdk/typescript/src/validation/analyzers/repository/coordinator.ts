import { isDeepStrictEqual } from "node:util";
import type { JsonObject } from "../../../config.js";
import { errorMessage } from "../../../errors.js";
import { isRecord } from "../../../record.js";
import {
  subtractTokenUsage,
  tokenUsage,
  type ScanTokenUsage,
} from "../../../cost-model.js";

export interface DependencyCoordinatorEvents {
  item(
    event: Readonly<Record<string, unknown>>,
    read: (server: string, uri: string) => Promise<unknown>,
    invocation: { threadId: string; callId: string },
  ): Promise<void>;
  usage?(value: ScanTokenUsage): void;
  startup?(
    name: string,
    status: import("./blocked-evidence.js").DependencyStartupStatus,
    error: unknown,
  ): void;
  abort?: {
    name: string;
    description: string;
    inputSchema: object;
    call(args: unknown, thread: string): unknown;
  };
}

type UsageSnapshot = ScanTokenUsage & { maxWrites?: number };

/** Checkpoint for one replacement native process. The CLI-owned MCP session stays alive. */
export interface DependencyCoordinatorRecovery {
  threadId?: string;
  turnId?: string;
  sent: boolean;
  terminalError: boolean;
  pendingCorrection?: { afterTurn: string; prompt: string };
  parents: Map<string, string>;
  pendingWrites: Set<string>;
  usage: Map<string, UsageSnapshot>;
}

function mayChangeState(item: Record<string, unknown>) {
  switch (item["type"]) {
    case "mcpToolCall":
      return item["readOnlyHint"] !== true;
    case "dynamicToolCall":
    case "collabAgentToolCall":
    case "commandExecution":
    case "fileChange":
      return true;
    default:
      return false;
  }
}

export const continueDependencyInvestigation = [
  "The native connection closed. Continue this investigation on its original thread.",
  "Read the shared claims and saved evidence before doing further work. Retain completed source checks, the plan, reviewed premises and submitted assessments. Reconcile available results before assigning work.",
  "Do not repeat previous tool calls or resubmit a recorded mutation. Use the retained receipts and report any result you cannot verify.",
].join(" ");

export function recoveredDependencyTurn(
  thread: Record<string, unknown>,
  recovery: DependencyCoordinatorRecovery,
) {
  const turns = thread["turns"];
  if (!Array.isArray(turns))
    throw new Error("Codex did not return the saved investigation turns.");
  const turn = recovery.turnId
    ? turns.find((value) => isRecord(value) && value["id"] === recovery.turnId)
    : turns.at(-1);
  if (!isRecord(turn)) {
    if (recovery.sent)
      throw new Error(
        "Codex could not verify the interrupted investigation turn.",
      );
    return { kind: "initial" } as const;
  }
  const status = turn["status"];
  if (status === "failed")
    throw new Error("The saved investigation turn failed.");
  const items = turn["items"];
  if (!Array.isArray(items))
    throw new Error("Codex did not return the saved investigation items.");
  if (status === "completed") {
    const answer = items.findLast(
      (item) =>
        isRecord(item) &&
        item["type"] === "agentMessage" &&
        item["phase"] !== "commentary",
    );
    if (!isRecord(answer) || typeof answer["text"] !== "string")
      throw new Error("The saved investigation turn has no final answer.");
    if (typeof turn["id"] !== "string")
      throw new Error(
        "Codex returned an invalid completed investigation turn.",
      );
    return {
      kind: "completed",
      id: turn["id"],
      message: answer["text"],
    } as const;
  }
  if (
    (status !== "interrupted" && status !== "inProgress") ||
    items.some(
      (item) =>
        isRecord(item) &&
        mayChangeState(item) &&
        item["status"] === "inProgress",
    )
  )
    throw new Error(
      "The interrupted investigation has an unresolved tool outcome.",
    );
  const id = turn["id"];
  if (typeof id !== "string")
    throw new Error("Codex returned an invalid investigation turn.");
  if (
    isRecord(thread["status"]) &&
    thread["status"]["type"] === "active" &&
    status === "inProgress"
  )
    return { kind: "active", id } as const;
  return { kind: "continue" } as const;
}

/** A lower-priority permission table can add filesystem rules to the named profile. */
export function dependencyCoordinatorPermissionsMatch(
  config: JsonObject,
  layers: unknown[],
) {
  const flags = layers.find(
    (layer) =>
      isRecord(layer) &&
      isRecord(layer["name"]) &&
      layer["name"]["type"] === "sessionFlags",
  );
  function profile(settings: unknown) {
    const permissions = isRecord(settings) && settings["permissions"];
    return isRecord(permissions)
      ? permissions["dependency_investigation"]
      : undefined;
  }
  const expected = profile(isRecord(flags) ? flags["config"] : undefined);
  const actual = profile(config);
  if (
    !isRecord(expected) ||
    !isRecord(actual) ||
    config["default_permissions"] !== "dependency_investigation"
  )
    return false;
  // Native config/read fills unset optional fields with null.
  return isDeepStrictEqual(
    JSON.parse(
      JSON.stringify(actual, (_key, value: unknown) =>
        value === null ? undefined : value,
      ),
    ),
    expected,
  );
}

function isStaleUsage(value: ScanTokenUsage, previous: ScanTokenUsage) {
  if (
    value.input_tokens < previous.input_tokens ||
    value.output_tokens < previous.output_tokens
  )
    return true;
  if (
    value.input_tokens !== previous.input_tokens ||
    value.output_tokens !== previous.output_tokens
  )
    return false;
  if (value.cache_write_input_tokens < previous.cache_write_input_tokens)
    return true;

  // An omitted count normalizes to zero. Keep an explicit zero on replay.
  return (
    value.cache_write_input_tokens_reported === false &&
    previous.cache_write_input_tokens_reported !== false &&
    value.cached_input_tokens === previous.cached_input_tokens &&
    value.reasoning_output_tokens === previous.reasoning_output_tokens
  );
}

/** Track one coordinator connection and its child threads. Read each linked resource on the thread that supplied it. */
export function createDependencyCoordinatorSession(
  events: DependencyCoordinatorEvents,
  send: (request: JsonObject) => void,
  recovery?: DependencyCoordinatorRecovery,
) {
  const parents = recovery?.parents ?? new Map<string, string>();
  let root: string | undefined;
  let closed = false;
  let finishedTurn: string | undefined;
  let next = 0;
  const requests = new Map<
    string,
    {
      resolve(value: unknown): void;
      reject(): void;
    }
  >();
  const work = new Set<Promise<void>>();
  const usage = recovery?.usage ?? new Map<string, UsageSnapshot>();
  let failure: unknown;

  function owns(id: string) {
    const seen = new Set<string>();
    let parent: string | undefined = id;
    while (parent !== undefined && !seen.has(parent)) {
      if (parent === root) return true;
      seen.add(parent);
      parent = parents.get(parent);
    }
    return false;
  }

  function readResource(params: JsonObject) {
    return new Promise<unknown>((resolve, reject) => {
      if (closed)
        return reject(new Error("The evidence connection is closed."));
      const id = "dependency-resource-" + next++;
      const end = () => {
        clearTimeout(timer);
        requests.delete(id);
      };
      const fail = () => {
        end();
        reject(new Error("The linked resource is unavailable."));
      };
      const timer = setTimeout(fail, 30_000);
      timer.unref();
      requests.set(id, {
        resolve(value) {
          end();
          resolve(value);
        },
        reject: fail,
      });
      try {
        send({ id, method: "mcpServer/resource/read", params });
      } catch {
        fail();
      }
    });
  }

  return {
    permissionsMatch: dependencyCoordinatorPermissionsMatch,
    abortTool: events.abort && {
      type: "namespace",
      name: "codex_security_reports",
      description: "Coordinator investigation outcomes.",
      tools: [
        {
          type: "function",
          name: events.abort.name,
          description: events.abort.description,
          inputSchema: events.abort.inputSchema,
        },
      ],
    },
    abortCall(
      event: Readonly<Record<string, unknown>>,
      activeTurn: string | undefined,
    ) {
      if (
        !events.abort ||
        event["method"] !== "item/tool/call" ||
        (typeof event["id"] !== "string" && typeof event["id"] !== "number")
      )
        return false;
      const params = event["params"];
      if (!isRecord(params) || params["tool"] !== events.abort.name)
        return false;
      let success = true,
        text: string;
      try {
        if (
          closed ||
          !root ||
          !activeTurn ||
          activeTurn === finishedTurn ||
          params["threadId"] !== root ||
          params["turnId"] !== activeTurn ||
          params["namespace"] !== "codex_security_reports"
        )
          throw new Error(
            "Only the active coordinator turn can end this investigation.",
          );
        text = JSON.stringify(events.abort.call(params["arguments"], root));
      } catch (error) {
        success = false;
        text = errorMessage(error);
      }
      send({
        id: event["id"],
        result: { success, contentItems: [{ type: "inputText", text }] },
      });
      return true;
    },
    register(id: string) {
      root = id;
    },
    receive(event: Readonly<Record<string, unknown>>): boolean {
      const { id, method, params } = event;
      if (
        typeof id === "string" &&
        id.startsWith("dependency-resource-") &&
        !method
      ) {
        const pending = requests.get(id);
        if (event["error"] !== undefined) pending?.reject();
        else pending?.resolve(event["result"]);
        return true;
      }
      if (!isRecord(params)) return false;
      if (
        method === "turn/completed" &&
        root &&
        params["threadId"] === root &&
        isRecord(params["turn"]) &&
        typeof params["turn"]["id"] === "string"
      )
        finishedTurn = params["turn"]["id"];
      if (method === "mcpServer/startupStatus/updated" && !closed) {
        const thread = params["threadId"],
          status = params["status"];
        if (
          (thread == null || thread === root) &&
          typeof params["name"] === "string" &&
          (status === "starting" ||
            status === "ready" ||
            status === "failed" ||
            status === "cancelled")
        )
          events.startup?.(params["name"], status, params["error"]);
        return false;
      }
      const thread = params["thread"];
      if (
        method === "thread/started" &&
        isRecord(thread) &&
        typeof thread["id"] === "string" &&
        typeof thread["parentThreadId"] === "string"
      )
        parents.set(thread["id"], thread["parentThreadId"]);
      const threadId = params["threadId"];
      if (typeof threadId !== "string" || !owns(threadId)) return false;
      const item = params["item"];
      if (recovery && method === "error") recovery.terminalError = true;
      if (recovery && isRecord(item) && typeof item["id"] === "string") {
        const key = JSON.stringify([threadId, item["id"]]);
        if (method === "item/started" && mayChangeState(item))
          recovery.pendingWrites.add(key);
        if (method === "item/completed") {
          recovery.pendingWrites.delete(key);
          if (item["type"] === "mcpToolCall" && item["status"] === "failed")
            recovery.terminalError = true;
        }
      }
      if (method === "item/completed" && isRecord(item)) {
        if (
          item["type"] === "subAgentActivity" &&
          item["kind"] === "started" &&
          typeof item["agentThreadId"] === "string"
        )
          parents.set(item["agentThreadId"], threadId);
        if (
          (item["type"] === "mcpToolCall" ||
            item["type"] === "commandExecution") &&
          typeof item["id"] === "string" &&
          !closed
        ) {
          const callId = item["id"];
          const task = events
            .item(
              event,
              (server, uri) =>
                readResource({
                  threadId,
                  originCallId: callId,
                  server,
                  uri,
                }),
              { threadId, callId },
            )
            .catch((error: unknown) => {
              failure ??= error;
            })
            .finally(() => work.delete(task));
          work.add(task);
        }
      }
      const usageEvent = params["tokenUsage"];
      if (
        method === "thread/tokenUsage/updated" &&
        isRecord(usageEvent) &&
        isRecord(usageEvent["total"])
      ) {
        const total = usageEvent["total"];
        const value = tokenUsage({
          input_tokens: total["inputTokens"],
          cached_input_tokens: total["cachedInputTokens"],
          cache_write_input_tokens: total["cacheWriteInputTokens"],
          output_tokens: total["outputTokens"],
          reasoning_output_tokens: total["reasoningOutputTokens"],
        });
        if (value) {
          const previous = usage.get(threadId);
          if (previous && isStaleUsage(value, previous)) return false;
          let snapshot: UsageSnapshot = value;
          // Emit new usage before the host builds the completed turn report.
          if (recovery) {
            const input = value.input_tokens - (previous?.input_tokens ?? 0);
            const reads =
              value.cached_input_tokens - (previous?.cached_input_tokens ?? 0);
            const priorWrites =
              previous?.maxWrites ?? previous?.cache_write_input_tokens ?? 0;
            const missing = value.cache_write_input_tokens_reported === false;
            if (missing) {
              // Missing snapshots can add at most one write per new input token
              // that wasn't a cache read. Retain this bound across reconnects.
              snapshot = {
                ...value,
                // A replay below the last measured count is stale even after a gap.
                cache_write_input_tokens:
                  previous?.cache_write_input_tokens ?? 0,
                maxWrites: priorWrites + (input - reads),
              };
            }
            const delta = previous
              ? subtractTokenUsage(value, previous, priorWrites)
              : value;
            if (delta && delta.total_tokens > 0) events.usage?.(delta);
          }
          usage.set(threadId, snapshot);
        }
      }
      return false;
    },
    async drain() {
      await Promise.all(work);
      if (failure !== undefined) throw failure;
    },
    close() {
      closed = true;
      for (const pending of requests.values()) pending.reject();
      if (!recovery) {
        for (const value of usage.values()) events.usage?.(value);
        usage.clear();
      }
    },
  };
}
