import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { once } from "node:events";
import {
  BASALT_AUTO_COMPACT_TOKEN_LIMIT,
  BASALT_CONTEXT_WINDOW,
  BASALT_DEFAULT_MODEL,
  EXTERNAL_CODEX_PROVIDERS,
  basaltModelDefaults,
  basaltProviderDefinition,
  loadCodexConfig,
  type JsonObject,
} from "../src/config.js";
import {
  optimizeBasaltResponsesRequest,
  startBasaltProxy,
} from "../src/basalt.js";
import { parseCodexOverrides } from "../src/cli.js";

describe("Basalt provider preset", () => {
  test("exposes a local Responses provider with a DeepSeek default model", () => {
    expect(EXTERNAL_CODEX_PROVIDERS.basalt).toMatchObject({
      name: "Basalt Local",
      base_url: "http://127.0.0.1:8080/v1",
      env_key: "BASALT_API_KEY",
      wire_api: "responses",
      requires_openai_auth: false,
    });
    expect(BASALT_DEFAULT_MODEL).toBe("ds41-local");
    expect(basaltProviderDefinition()).toMatchObject({
      base_url: "http://127.0.0.1:8080/v1",
    });
    expect(
      basaltProviderDefinition({ BASALT_BASE_URL: "http://127.0.0.1:9090/v1" }),
    ).toMatchObject({ base_url: "http://127.0.0.1:9090/v1" });
  });

  test("applies DeepSeek context, reasoning, and tool defaults", () => {
    const config = basaltModelDefaults({
      model_provider: "basalt",
      model_providers: { basalt: basaltProviderDefinition() },
    });
    expect(config).toMatchObject({
      model: "ds41-local",
      model_reasoning_effort: "low",
      model_reasoning_summary: "none",
      show_raw_agent_reasoning: false,
      model_context_window: BASALT_CONTEXT_WINDOW,
      model_auto_compact_token_limit: BASALT_AUTO_COMPACT_TOKEN_LIMIT,
    });
    expect(config["features"]).toMatchObject({ goals: false, plugins: true });
  });

  test("loads Basalt defaults through the native config merge", async () => {
    const { config } = await loadCodexConfig({
      codexOverrides: {
        model_provider: "basalt",
        model_providers: { basalt: basaltProviderDefinition() },
      },
    });
    expect(config).toMatchObject({
      model: "ds41-local",
      model_reasoning_effort: "low",
      model_reasoning_summary: "none",
      model_context_window: BASALT_CONTEXT_WINDOW,
    });
    expect(config["model_providers"]).toMatchObject({
      basalt: { base_url: "http://127.0.0.1:8080/v1" },
    });
  });

  test("CLI provider selection supplies the local model and endpoint", () => {
    const overrides = parseCodexOverrides([], undefined, undefined, "basalt");
    expect(overrides).toMatchObject({
      model: "ds41-local",
      model_provider: "basalt",
      model_providers: {
        basalt: {
          base_url: "http://127.0.0.1:8080/v1",
          env_key: "BASALT_API_KEY",
        },
      },
    });
  });
});

describe("Basalt Responses request optimizer", () => {
  const request: JsonObject = {
    model: "ds41-local",
    stream: true,
    store: false,
    include: ["reasoning.encrypted_content"],
    client_metadata: { source: "codex" },
    prompt_cache_key: "scan-session-1",
    parallel_tool_calls: true,
    tool_choice: "auto",
    reasoning: { effort: "xhigh", summary: "detailed" },
    instructions: "Be precise.",
    input: [
      {
        type: "message",
        role: "user",
        content: [{ type: "input_text", text: "Scan." }],
      },
      {
        type: "reasoning",
        id: "rs_1",
        summary: [{ type: "summary_text", text: "thinking" }],
        content: [{ type: "reasoning_text", text: "thinking" }],
        encrypted_content: "basalt.r1:abc",
      },
      {
        type: "function_call",
        call_id: "c1",
        name: "exec_command",
        arguments: "{}",
      },
      { type: "function_call_output", call_id: "c1", output: "ok" },
    ],
    tools: [
      {
        type: "function",
        name: "exec_command",
        description: "Run",
        parameters: { type: "object" },
      },
      {
        type: "function",
        name: "write_stdin",
        description: "Write",
        parameters: { type: "object" },
      },
      {
        type: "function",
        name: "list_mcp_resources",
        description: "List",
        parameters: { type: "object" },
      },
      { type: "namespace", name: "goals", tools: [] },
      { type: "namespace", name: "collaboration", tools: [] },
      { type: "namespace", name: "mcp__codex_security", tools: [] },
      { type: "web_search" },
    ],
  };

  test("removes unsupported and duplicate reasoning fields while preserving cache keys", () => {
    const optimized = optimizeBasaltResponsesRequest(request);
    expect(optimized["include"]).toBeUndefined();
    expect(optimized["client_metadata"]).toBeUndefined();
    expect(optimized["prompt_cache_key"]).toBe("scan-session-1");
    expect(optimized["reasoning"]).toEqual({ effort: "max", summary: "none" });
    expect(optimized["max_output_tokens"]).toBe(32768);
    expect(optimized["input"]).toEqual([
      {
        type: "message",
        role: "user",
        content: [{ type: "input_text", text: "Scan." }],
      },
      {
        type: "reasoning",
        id: "rs_1",
        content: [{ type: "reasoning_text", text: "thinking" }],
      },
      {
        type: "function_call",
        call_id: "c1",
        name: "exec_command",
        arguments: "{}",
      },
      { type: "function_call_output", call_id: "c1", output: "ok" },
    ]);
  });

  test("keeps only tools used by Codex Security scans in stable order", () => {
    const optimized = optimizeBasaltResponsesRequest(request);
    expect(
      (optimized["tools"] as JsonObject[]).map(
        (tool) => tool["name"] ?? tool["type"],
      ),
    ).toEqual([
      "exec_command",
      "write_stdin",
      "collaboration",
      "mcp__codex_security",
    ]);
  });

  test("maps every effort tier onto Basalt's supported tiers", () => {
    const efforts = [
      "none",
      "minimal",
      "low",
      "medium",
      "high",
      "xhigh",
      "max",
    ];
    const mapped = efforts.map(
      (effort) =>
        (
          optimizeBasaltResponsesRequest({
            ...request,
            reasoning: { effort },
          })["reasoning"] as JsonObject
        )["effort"],
    );
    expect(mapped).toEqual([
      "none",
      "minimal",
      "low",
      "low",
      "high",
      "max",
      "max",
    ]);
  });

  test("drops reasoning items that have no replayable text", () => {
    const optimized = optimizeBasaltResponsesRequest({
      ...request,
      input: [
        {
          type: "reasoning",
          id: "rs_empty",
          summary: [],
          encrypted_content: "x",
        },
      ],
    });
    expect(optimized["input"]).toEqual([]);
  });

  test("converts Codex agent messages into plain Responses messages", () => {
    const optimized = optimizeBasaltResponsesRequest({
      ...request,
      input: [
        {
          type: "agent_message",
          id: "am_1",
          author: "reviewer",
          recipient: "scanner",
          content: [{ type: "input_text", text: "Review complete." }],
        },
        {
          type: "agent_message",
          author: "reviewer",
          recipient: "scanner",
          content: [{ type: "encrypted_content", encrypted_content: "x" }],
        },
      ],
    });
    expect(optimized["input"]).toEqual([
      {
        type: "message",
        role: "user",
        id: "am_1",
        content: [
          {
            type: "input_text",
            text: "Agent message (reviewer -> scanner):\nReview complete.",
          },
        ],
      },
    ]);
  });
});

describe("Basalt loopback adapter", () => {
  let upstream: ReturnType<typeof createServer>;
  let upstreamUrl = "";
  let received: JsonObject[] = [];
  let proxy: Awaited<ReturnType<typeof startBasaltProxy>>;

  beforeAll(async () => {
    upstream = createServer(
      (request: IncomingMessage, response: ServerResponse) => {
        const chunks: Buffer[] = [];
        request.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
        request.on("end", () => {
          const body = JSON.parse(
            Buffer.concat(chunks).toString("utf8"),
          ) as JsonObject;
          received.push({ path: request.url ?? "", body });
          if (request.url === "/v1/responses") {
            response.writeHead(200, { "content-type": "text/event-stream" });
            response.end(
              'data: {"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":3,"output_tokens":1}}}\n\n',
            );
            return;
          }
          response.writeHead(200, { "content-type": "application/json" });
          response.end(
            JSON.stringify({
              id: "chatcmpl-1",
              choices: [{ message: { content: "OK" } }],
            }),
          );
        });
      },
    );
    upstream.listen(0, "127.0.0.1");
    await once(upstream, "listening");
    const address = upstream.address();
    if (address === null || typeof address === "string")
      throw new Error("missing address");
    upstreamUrl = `http://127.0.0.1:${address.port}/v1`;
    proxy = await startBasaltProxy({
      upstreamBaseUrl: upstreamUrl,
      model: "ds41-local",
    });
  });

  afterAll(async () => {
    await proxy.close();
    await new Promise<void>((resolve) => upstream.close(() => resolve()));
  });

  test("optimizes Responses requests and streams SSE unchanged", async () => {
    received = [];
    const response = await fetch(`${proxy.url}/responses`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: "ds41-local",
        stream: true,
        include: ["reasoning.encrypted_content"],
        reasoning: { effort: "low", summary: "detailed" },
        input: [
          {
            type: "message",
            role: "user",
            content: [{ type: "input_text", text: "OK" }],
          },
        ],
        tools: [
          { type: "function", name: "goals", parameters: { type: "object" } },
        ],
      }),
    });
    expect(response.status).toBe(200);
    expect(await response.text()).toContain("response.completed");
    expect(received[0]).toMatchObject({
      path: "/v1/responses",
      body: {
        reasoning: { effort: "low", summary: "none" },
        max_output_tokens: 32768,
        tools: [],
      },
    });
    expect((received[0]!["body"] as JsonObject)["include"]).toBeUndefined();
  });

  test("forwards chat completions with the configured local model", async () => {
    received = [];
    const response = await fetch(`${proxy.url}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: "gpt-5.6-sol",
        messages: [{ role: "user", content: "OK" }],
      }),
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ id: "chatcmpl-1" });
    expect(received[0]).toMatchObject({
      path: "/v1/chat/completions",
      body: {
        model: "ds41-local",
        messages: [{ role: "user", content: "OK" }],
      },
    });
  });
});
