import { completedMessage, scanProgress } from "./support/usage-rollout.js";
import { copyCompletedScan, PLUGIN_ROOT } from "./plugin-root.js";
import { once } from "node:events";
import { chmod, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import {
  Codex,
  type McpToolCallItem,
  type ThreadEvent,
} from "@openai/codex-sdk";
import { afterEach, describe, expect, test, mock } from "bun:test";
import {
  CodexSecurityError,
  ContractValidationError,
  IncompleteScanError,
  ScanInterruptedError,
  type ScanAuthentication,
  type ScanActivity,
  type ScanProgress,
  type ScanTrustedAccessStatus,
  type ScanWorkerSpawnEvent,
  type ScanWorkerStatus,
} from "../src/index.js";
import {
  collectObserverErrors,
  completedEvents,
  completedTurn,
  runEvents,
  type ScanObserverName,
} from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { throwing } from "./support/errors.js";
import { runScanEvents } from "../src/api.js";

const { cleanup, temporaryDirectory } = createApiTestFixtures();

afterEach(cleanup);

async function completedScan() {
  return await copyCompletedScan(await temporaryDirectory());
}

async function nativeEvents(...records: readonly object[]) {
  const thread = new Codex({
    codexPathOverride: process.execPath,
  }).startThread();
  const executable = thread as unknown as {
    _exec: { run(): AsyncGenerator<string> };
  };
  executable._exec.run = async function* () {
    for (const record of records) yield JSON.stringify(record);
  };
  return (await thread.runStreamed("Scan the repository.")).events;
}

async function* stream(...events: ThreadEvent[]) {
  yield* events;
}

function streamError(message: string): ThreadEvent {
  return { type: "error", message };
}

function trustedAccess(status: ScanTrustedAccessStatus) {
  return {
    schemaVersion: 1,
    status,
    grants: status === "granted" ? [{ level: "tac1", source: "user" }] : [],
    checkedAt: "2026-07-29T00:00:00.000Z",
    stale: false,
  };
}

function tacToolCall(
  status: ScanTrustedAccessStatus,
  overrides: Partial<McpToolCallItem> = {},
): McpToolCallItem {
  return {
    id: "tac-status-1",
    type: "mcp_tool_call",
    server: "codex_apps",
    tool: "get_tac_status",
    arguments: {},
    result: { content: [], structured_content: trustedAccess(status) },
    status: "completed",
    ...overrides,
  };
}

async function* tacEvents(
  items: readonly McpToolCallItem[],
): AsyncGenerator<ThreadEvent> {
  for (const item of items) yield { type: "item.completed", item };
}

async function runTacEvents(
  items: readonly McpToolCallItem[],
  options: Parameters<typeof runEvents>[2] = {},
) {
  const warnings: string[] = [];
  const statuses: ScanTrustedAccessStatus[] = [];
  const result = await runEvents(
    await completedScan(),
    completedEvents("thread-1", tacEvents(items)),
    {
      onWarning: (warning) => warnings.push(warning),
      onTrustedAccessStatus: (status) => statuses.push(status),
      ...options,
    },
  );
  expect(result.turnResult.status).toBe("completed");
  return { warnings, statuses };
}

describe("one-shot scan events", () => {
  test("validates completed scan artifacts", async () => {
    const scanDir = await completedScan();
    const result = await runEvents(scanDir, completedEvents());

    expect(result.threadId).toBe("thread-1");
    expect(result.turnResult).toMatchObject({
      status: "completed",
      model: "gpt-5.6-sol",
      finalResponse: "scan complete",
    });
    expect(result.cost).toMatchObject({
      model: "gpt-5.6-sol",
      inputTokens: 10,
      cachedInputTokens: 2,
      cacheWriteInputTokens: 0,
      outputTokens: 3,
      estimatedUsd: 0.000131,
    });
  });

  test.each([null, undefined])(
    "preserves completed scans when the real Codex SDK receives %p token usage",
    async (usage) => {
      const scanDir = await completedScan();
      const events = await nativeEvents(
        { type: "thread.started", thread_id: "thread-1" },
        completedMessage("message-1", "scan complete"),
        { type: "turn.completed", usage },
      );
      const result = await runEvents(scanDir, events);

      expect(result.threadId).toBe("thread-1");
      expect(result.turnResult).toMatchObject({
        status: "completed",
        finalResponse: "scan complete",
      });
      expect(result.cost).toBeNull();
    },
  );

  test("does not suppress unrelated SDK stream failures", async () => {
    const scanDir = await completedScan();
    async function* failedEvents(): AsyncGenerator<ThreadEvent> {
      yield { type: "thread.started", thread_id: "thread-1" };
      yield streamError("Reconnecting... 2/5");
      throw new TypeError("Cannot read properties of null (reading 'message')");
    }

    await expect(runEvents(scanDir, failedEvents())).rejects.toThrow(
      "reading 'message'",
    );
  });

  test("reports granted access once without a warning", async () => {
    const item = tacToolCall("granted");
    expect(await runTacEvents([item, item])).toEqual({
      statuses: ["granted"],
      warnings: [],
    });
  });

  const personal = "https://chatgpt.com/cyber";
  const organization =
    "https://openai.com/form/enterprise-trusted-access-for-cyber/";
  const key = (source: string) =>
    ({ method: "api_key", source, verified: false }) as const;
  const advisories: [
    ScanTrustedAccessStatus,
    ScanAuthentication | undefined,
    string,
  ][] = [
    ["not_granted", undefined, personal],
    ["unknown", key("OPENROUTER_API_KEY"), personal],
    ["not_granted", key("OPENAI_API_KEY"), organization],
    ["unknown", key("CODEX_API_KEY"), organization],
    [
      "not_granted",
      {
        method: "stored_credentials",
        credentialType: "api_key",
        verified: false,
      },
      organization,
    ],
  ];
  test.each(advisories)(
    "reports %s once and directs %j to %s",
    async (status, authentication, url) => {
      const item = tacToolCall(status);
      const { statuses, warnings } = await runTacEvents([item, item], {
        authentication,
      });
      expect(statuses).toEqual([status]);
      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain(url);
      expect(warnings[0]).toContain(
        status === "not_granted" ? "does not have" : "could not be verified",
      );
      if (url === organization)
        expect(warnings[0]).toContain("API organization");
      else expect(warnings[0]).not.toContain("API organization");
    },
  );

  test("skips ChatGPT account advisories for AWS credentials", async () => {
    const result = await runTacEvents([tacToolCall("not_granted")], {
      authentication: {
        method: "aws_credentials",
        source: "AWS_PROFILE",
        verified: false,
      },
    });
    expect(result).toEqual({ statuses: [], warnings: [] });
  });

  test("reports only the provider failure when Bedrock uses command authentication", async () => {
    const message =
      "HTTP 403 ExpiredTokenException: The security token included in the request is expired";
    const onWarning = mock();
    const onTrustedAccessStatus = mock();
    const events = stream(
      { type: "item.completed", item: tacToolCall("not_granted") },
      { type: "turn.failed", error: { message } },
    );
    await expect(
      runEvents(await temporaryDirectory(), events, {
        modelProvider: "amazon-bedrock",
        authentication: { method: "command", verified: false },
        onWarning,
        onTrustedAccessStatus,
      }),
    ).rejects.toMatchObject({ name: CodexSecurityError.name, message });
    expect(onWarning).not.toHaveBeenCalled();
    expect(onTrustedAccessStatus).not.toHaveBeenCalled();
  });

  test("treats failed trusted cyber access checks as an advisory without exposing provider errors", async () => {
    const { warnings, statuses } = await runTacEvents([
      tacToolCall("unknown", {
        status: "failed",
        result: undefined,
        error: { message: "SYNTHETIC_PRIVATE_PROVIDER_ERROR" },
      }),
    ]);
    expect(statuses).toEqual(["unknown"]);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("https://chatgpt.com/cyber");
    expect(warnings[0]).not.toContain("SYNTHETIC_PRIVATE_PROVIDER_ERROR");
  });

  test("treats malformed or stale trusted cyber access results as unverified", async () => {
    const granted = trustedAccess("granted");
    for (const structuredContent of [
      null,
      { ...granted, checkedAt: undefined },
      { ...granted, checkedAt: "invalid" },
      { ...granted, grants: [] },
      { ...granted, status: "not_granted" },
      { ...granted, grants: [{ level: "tac3", source: "user" }] },
      { ...granted, stale: true },
      { ...granted, schemaVersion: 2 },
    ]) {
      const { warnings, statuses } = await runTacEvents([
        tacToolCall("granted", {
          result: { content: [], structured_content: structuredContent },
        }),
      ]);
      expect(statuses).toEqual(["unknown"]);
      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("could not be verified");
    }
  });

  test("does not trust similarly named tools from other MCP servers", async () => {
    const { warnings, statuses } = await runTacEvents([
      tacToolCall("not_granted", { server: "untrusted_server" }),
      tacToolCall("not_granted", { tool: "unrelated_tool" }),
      tacToolCall("granted"),
    ]);
    expect(warnings).toEqual([]);
    expect(statuses).toEqual(["granted"]);
  });

  test("captures warning observers before payload evaluation and isolates failures", async () => {
    const scanDir = await completedScan();
    const observerErrors: Array<[ScanObserverName, string]> = [];
    const replacement = mock();
    let warningPending = false;
    let onWarning: () => void = function (this: void) {
      expect(this).toBeUndefined();
      throw new Error("TAC warning observer failed");
    };
    let onObserverError = function (
      this: void,
      observer: ScanObserverName,
      error: unknown,
    ) {
      expect(this).toBeUndefined();
      observerErrors.push([observer, (error as Error).message]);
    };
    const result = await runScanEvents({
      thread: { id: null },
      events: completedEvents(
        "thread-1",
        tacEvents([tacToolCall("not_granted")]),
      ),
      signal: new AbortController().signal,
      scanDir,
      pluginRoot: PLUGIN_ROOT,
      expectation: {
        repository: "/repository",
        repositoryRevision: "deadbeef",
        target: { kind: "repository", paths: [] },
        mode: "standard",
        pluginVersion: "0.1.0",
      },
      get onTrustedAccessStatus() {
        warningPending = true;
        return undefined;
      },
      get authentication() {
        if (warningPending) {
          onWarning = replacement;
          onObserverError = replacement;
        }
        return undefined;
      },
      get onWarning() {
        return onWarning;
      },
      get onObserverError() {
        return onObserverError;
      },
    });
    expect(result.turnResult.status).toBe("completed");
    expect(observerErrors).toEqual([
      ["onWarning", "TAC warning observer failed"],
    ]);
    expect(replacement).not.toHaveBeenCalled();
  });

  test("isolates trusted cyber access status observer failures", async () => {
    const observerErrors: Array<[ScanObserverName, string]> = [];

    await runTacEvents([tacToolCall("granted")], {
      onObserverError: collectObserverErrors(observerErrors),
      onTrustedAccessStatus: throwing("TAC status observer failed"),
    });
    expect(observerErrors).toEqual([
      ["onTrustedAccessStatus", "TAC status observer failed"],
    ]);
  });

  test("lets the workbench seal the report before validating the result", async () => {
    const scanDir = await completedScan();
    const report = join(scanDir, "report.md");
    await rm(report);
    const result = await runEvents(scanDir, completedEvents(), {
      onFinalize: async (usage) => {
        expect(usage).toMatchObject({
          input_tokens: 10,
          cached_input_tokens: 2,
          cache_write_input_tokens: 0,
          output_tokens: 3,
        });
        await writeFile(report, "# Sealed report");
        return null;
      },
    });
    expect(result.toJSON()).toMatchObject({
      cost: null,
      turn: { status: "completed", usage: null },
    });
    expect(await readFile(report, "utf8")).toBe("# Sealed report");
  });

  test("reports scan start at the first thread event and isolates its observer error", async () => {
    const onScanStarted = mock(throwing("start observer exploded"));
    const errors: Array<[ScanObserverName, string]> = [];
    async function* events(): AsyncGenerator<ThreadEvent> {
      yield { type: "turn.started" };
      expect(onScanStarted).not.toHaveBeenCalled();
      yield { type: "thread.started", thread_id: "thread-1" };
      expect(onScanStarted).toHaveBeenCalledTimes(1);
      yield* completedEvents();
    }
    await runEvents(await completedScan(), events(), {
      onScanStarted,
      onObserverError: collectObserverErrors(errors),
    });
    expect(onScanStarted).toHaveBeenCalledTimes(1);
    expect(errors).toEqual([["onScanStarted", "start observer exploded"]]);
  });

  test("retains partial output and reports interruption", async () => {
    const scanDir = await temporaryDirectory();
    const draft = join(scanDir, "draft.md");
    await writeFile(draft, "Partial output");
    const abortController = new AbortController();
    const reconnects: Array<[number, number]> = [];
    const reconnectSeen = Promise.withResolvers<void>();
    async function* interruptedEvents(): AsyncGenerator<ThreadEvent> {
      yield { type: "thread.started", thread_id: "thread-2" };
      yield { type: "error", message: "Reconnecting... 2/5" };
      await once(abortController.signal, "abort");
      throw new DOMException("aborted", "AbortError");
    }
    const result = runEvents(scanDir, interruptedEvents(), {
      abortController,
      onReconnect: (attempt, maxAttempts) => {
        reconnects.push([attempt, maxAttempts]);
        reconnectSeen.resolve();
      },
    });

    await reconnectSeen.promise;
    abortController.abort();
    await expect(result).rejects.toMatchObject({
      name: ScanInterruptedError.name,
      scanDir,
    });
    expect(reconnects).toEqual([[2, 5]]);
    expect(await readFile(draft, "utf8")).toBe("Partial output");
  });

  test("isolates synchronous and asynchronous progress-observer failures", async () => {
    for (const asynchronous of [false, true]) {
      const scanDir = await completedScan();
      const observerErrors: Array<[ScanObserverName, string]> = [];
      async function* reconnectingEvents(): AsyncGenerator<ThreadEvent> {
        yield { type: "thread.started", thread_id: "thread-1" };
        yield { type: "error", message: "Reconnecting... 2/5" };
        yield completedTurn({ input_tokens: 1, output_tokens: 1 });
      }

      await expect(
        runEvents(scanDir, reconnectingEvents(), {
          onReconnect: () => {
            const error = new Error("observer exploded");
            if (asynchronous) return Promise.reject(error);
            throw error;
          },
          onObserverError: (observer, error) => {
            observerErrors.push([observer, (error as Error).message]);
            if (asynchronous) return Promise.reject(new Error("report failed"));
          },
        }),
      ).resolves.toBeDefined();
      expect(observerErrors).toEqual([["onReconnect", "observer exploded"]]);
    }
  });

  test("reports readable failures after reconnect or completion and hides malformed failure payloads", async () => {
    const fallback =
      "The Codex Security scan turn failed without a readable error message.";
    const scanDir = await completedScan();
    for (const [error, message] of [
      [{ message: "retry budget exhausted" }, "retry budget exhausted"],
      [null, fallback],
      ["token sk-proj-EXAMPLE1234567890 rejected", fallback],
      [{ message: { text: "model refused the turn" } }, fallback],
      [{ message: "   " }, fallback],
    ] as const) {
      const events = stream(
        { type: "thread.started", thread_id: "thread-1" },
        streamError("Reconnecting... 2/5"),
        completedTurn(),
        { type: "turn.failed", error } as ThreadEvent,
      );
      await expect(runEvents(scanDir, events)).rejects.toMatchObject({
        name: CodexSecurityError.name,
        message,
      });
    }
  });

  test("classifies reconnect causes and bounds the reported retry delay", async () => {
    const scanDir = await completedScan();
    const onReconnect = mock();
    async function* events(): AsyncGenerator<ThreadEvent> {
      yield streamError("Reconnecting… 1/10 (ECONNRESET org-private)");
      expect(onReconnect).toHaveBeenCalledTimes(1);
      for (const message of [
        "Reconnecting... 2/10 (Rate limit reached for org-private. Please try again in 1.2s.)",
        "Reconnecting... 3/10 (Rate limit reached. Please try again in 999999s.)",
        "Reconnecting... 4/10",
        "Reconnecting... 5/10 (429 rate limit reached org-private)",
        "Reconnecting... 6/10 (error sending request for url (https://example.test/v1?error=invalid.api.key))",
        "Reconnecting... 7/10 (error sending request for url (https://example.test/v1#model.not.found))",
        "Reconnecting... 8/10 (Rate limit reached for org-private. Please try again in 28ms.)",
        "Reconnecting... 9/10 (Rate limit reached. Please try again in 3600000ms.)",
        "Reconnecting... 10/10 (Rate limit reached. Please try again in 3600001ms.)",
      ])
        yield { type: "error", message };
      yield* completedEvents();
    }
    await runEvents(scanDir, events(), { onReconnect });
    expect(onReconnect.mock.calls).toEqual([
      [1, 10, { reason: "network" }],
      [2, 10, { reason: "rate_limit", retryAfterSeconds: 1.2 }],
      [3, 10, { reason: "rate_limit" }],
      [4, 10, undefined],
      [5, 10, { reason: "rate_limit" }],
      [6, 10, { reason: "network" }],
      [7, 10, { reason: "network" }],
      [8, 10, { reason: "rate_limit", retryAfterSeconds: 0.028 }],
      [9, 10, { reason: "rate_limit", retryAfterSeconds: 3600 }],
      [10, 10, { reason: "rate_limit" }],
    ]);
  });

  test.each([
    "Reconnecting... 1/5 (401 invalid API key org-private)",
    "Reconnecting... 1/5 (403 model access denied org-private)",
    "Reconnecting... 1/5 (error sending request for url (https://example.test/v1) error=invalid.api.key)",
  ])("stops the stream on definitive denial %s", async (message) => {
    const onReconnect = mock();
    async function* events() {
      yield streamError(message);
      throw new Error("continued after denial");
    }
    await expect(
      runEvents(await temporaryDirectory(), events(), { onReconnect }),
    ).rejects.toMatchObject({ name: CodexSecurityError.name, message });
    expect(onReconnect).not.toHaveBeenCalled();
  });

  test("uses the last reconnect error when Codex ends without a terminal event", async () => {
    const message = "Reconnecting... 2/5";
    await expect(
      runEvents(
        await temporaryDirectory(),
        stream(streamError("Reconnecting... 1/5"), streamError(message)),
      ),
    ).rejects.toMatchObject({ name: IncompleteScanError.name, message });
  });

  test("continues while Codex waits for the network to reconnect", async () => {
    const onReconnect = mock();
    const events = stream(
      streamError(
        "Reconnecting... waiting for network (error sending request for url (https://api.example.test/v1/responses))",
      ),
      streamError("Reconnecting... waiting for network"),
    );
    await runEvents(
      await completedScan(),
      completedEvents("thread-1", events),
      { onReconnect },
    );
    expect(onReconnect).not.toHaveBeenCalled();
  });

  test.each([
    "stream disconnected",
    "Reconnecting... 6/5",
    "Reconnecting... waiting for networking",
  ])("rejects %s before reporting scan start", async (message) => {
    const onScanStarted = mock();
    const events = stream(
      streamError("Reconnecting... 2/5"),
      streamError(message),
    );
    await expect(
      runEvents(await temporaryDirectory(), events, { onScanStarted }),
    ).rejects.toMatchObject({ name: CodexSecurityError.name, message });
    expect(onScanStarted).not.toHaveBeenCalled();
  });

  test("forwards command transitions and individual reasoning summaries", async () => {
    const activities: ScanActivity[] = [];
    const command = {
      id: "file-review",
      type: "command_execution",
      command: 'nl -ba "$CODEX_SECURITY_REPOSITORY/routes/login.ts"',
      aggregated_output: "",
    } as const;
    const events = stream(
      { type: "item.started", item: { ...command, status: "in_progress" } },
      { type: "item.completed", item: { ...command, status: "completed" } },
      {
        type: "item.completed",
        item: {
          id: "review",
          type: "reasoning",
          text: "**Inspecting the login route**\n\n**Tracing the token**",
        },
      },
    );
    await runEvents(
      await completedScan(),
      completedEvents("thread-1", events),
      { onActivity: (activity) => activities.push(activity) },
    );
    const file = {
      id: "file-review",
      kind: "command",
      description: command.command,
      paths: ["routes/login.ts"],
    };
    expect(activities).toEqual([
      { ...file, status: "running" },
      { ...file, status: "completed" },
      expect.objectContaining({
        id: "review",
        kind: "reasoning",
        description: "Inspecting the login route",
      }),
      expect.objectContaining({
        id: "review:1",
        kind: "reasoning",
        description: "Tracing the token",
      }),
    ]);
  });

  test("reports native spawn attempts once, including missed starts and later failures", async () => {
    // Exercise the SDK parser because ThreadItem omits collab_tool_call.
    const spawn = (id: string, status: string, fields = {}) => ({
      type: status === "in_progress" ? "item.started" : "item.completed",
      item: {
        type: "collab_tool_call",
        tool: "spawn_agent",
        id,
        status,
        ...fields,
      },
    });
    const events = await nativeEvents(
      spawn("ignored", "in_progress", { tool: "wait_agent" }),
      spawn("mcp", "in_progress", { type: "mcp_tool_call", server: "fixture" }),
      completedMessage(
        "marker",
        'CODEX_SECURITY_WORKER_STATUS {"phase":"ranking","planned":6,"started":3}',
      ),
      spawn("a", "in_progress"),
      spawn("b", "in_progress"),
      spawn("b", "completed"),
      spawn("missed", "completed"),
      spawn("a", "failed", {
        agents_states: { child: { status: "errored", message: "init failed" } },
      }),
      spawn("a", "failed"),
      spawn("unseen", "failed", { error: { message: "capacity exhausted" } }),
      spawn("unknown", "failed"),
    );
    const attempts: ScanWorkerSpawnEvent[] = [];
    const errors: ScanObserverName[] = [];
    const statuses: ScanWorkerStatus[] = [];
    await runEvents(await completedScan(), completedEvents("parent", events), {
      onWorkerSpawn(event) {
        attempts.push(event);
        if (event.kind === "failed" && event.attempt === 1)
          throw new Error("optional observer failed");
      },
      onObserverError: (observer) => errors.push(observer),
      onWorkerStatus: (status) => statuses.push(status),
    });
    expect(attempts).toEqual([
      { kind: "dispatch", attempt: 1 },
      { kind: "dispatch", attempt: 2 },
      { kind: "dispatch", attempt: 3 },
      { kind: "failed", attempt: 1, reason: "init failed" },
      { kind: "failed", attempt: 4, reason: "capacity exhausted" },
      {
        kind: "failed",
        attempt: 5,
        reason: "Delegated worker failed to start.",
      },
    ]);
    expect(errors).toEqual(["onWorkerSpawn"]);
    expect(statuses).toEqual([
      { kind: "dispatch", phase: "ranking", planned: 6, started: 3 },
    ]);
  });

  test("forwards worker dispatch and file progress across phases", async () => {
    const statuses: ScanWorkerStatus[] = [];
    const updates: ScanProgress[] = [];
    const events = stream(
      completedMessage(
        "dispatch",
        'CODEX_SECURITY_WORKER_STATUS {"phase":"ranking","planned":6,"started":3}',
      ),
      completedMessage(
        "start",
        'CODEX_SECURITY_SCAN_PROGRESS {"phase":"discovery","filesCompleted":0,"filesTotal":8}',
      ),
      completedMessage(
        "review",
        'CODEX_SECURITY_SCAN_PROGRESS {"phase":"discovery","filesCompleted":3,"filesTotal":8}',
      ),
      completedMessage(
        "phase",
        'CODEX_SECURITY_SCAN_PROGRESS {"phase":"validation","filesCompleted":8,"filesTotal":8}',
      ),
    );
    await runEvents(
      await completedScan(),
      completedEvents("thread-1", events),
      {
        onWorkerStatus: (status) => statuses.push(status),
        onProgress: (progress) => updates.push(progress),
      },
    );
    expect(statuses).toEqual([
      { kind: "dispatch", phase: "ranking", planned: 6, started: 3 },
    ]);
    expect(updates).toEqual([
      scanProgress("discovery", 0, 8),
      scanProgress("discovery", 3, 8),
      scanProgress("validation", 8, 8),
    ]);
  });
});

test("preserves the reason a required scan artifact cannot be read", async () => {
  const scanDir = await copyCompletedScan(await temporaryDirectory());
  const artifact = join(scanDir, "findings.json");
  await rm(artifact);
  await mkdir(artifact);
  await expect(runEvents(scanDir, completedEvents())).rejects.toThrow(
    /findings\.json:.*Expected a regular non-(?:symlink|reparse) scan file/u,
  );
});

test.each(["scan-manifest.json", "findings.json", "report.md"])(
  "missing required artifact %s remains an incomplete scan",
  async (name) => {
    const scanDir = await completedScan();
    await rm(join(scanDir, name));
    await expect(runEvents(scanDir, completedEvents())).rejects.toMatchObject({
      name: IncompleteScanError.name,
      message: `Codex Security scan completed without required artifacts: ${name}`,
    });
  },
);

test("an aborted completed turn cannot prepare workbench artifacts", async () => {
  const abortController = new AbortController();
  let finalizations = 0;
  async function* events() {
    yield { type: "thread.started", thread_id: "synthetic-thread" } as const;
    yield { type: "turn.started" } as const;
    abortController.abort("synthetic cancellation");
    yield completedTurn();
  }
  await expect(
    runEvents("/synthetic-scan", events(), {
      abortController,
      workbenchValidated: true,
      onFinalize: async () => {
        finalizations++;
      },
    }),
  ).rejects.toMatchObject({ name: ScanInterruptedError.name });
  expect(finalizations).toBe(0);
});

test("admission uses the reconciled artifacts and target identity from the workbench", async () => {
  const scanDir = await copyCompletedScan(await temporaryDirectory());
  const file = join(scanDir, "scan-manifest.json");
  const original = await readFile(file, "utf8");
  const interrupted = JSON.parse(original);
  interrupted.scan.complete = false;
  await writeFile(file, JSON.stringify(interrupted));
  const result = await runEvents(
    scanDir,
    completedEvents(),
    {
      workbenchValidated: true,
      onFinalize: () => writeFile(file, original),
    },
    "different-revision",
  );
  expect(await readFile(file, "utf8")).toBe(original);
  expect(result.turnResult).toMatchObject({
    status: "completed",
    usage: { input_tokens: 10, output_tokens: 3 },
  });
});

test.skipIf(process.platform === "win32")(
  "preserves unsafe scan-root diagnostics instead of reporting missing files",
  async () => {
    const scanDir = await completedScan();
    const parent = dirname(scanDir);
    await chmod(parent, 0o777);
    try {
      await expect(runEvents(scanDir, completedEvents())).rejects.toMatchObject(
        {
          name: ContractValidationError.name,
          message: expect.stringContaining("sticky bit"),
          cause: expect.any(Error),
        },
      );
    } finally {
      await chmod(parent, 0o700);
    }
  },
);
