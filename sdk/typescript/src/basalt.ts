import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { request as httpsRequest } from "node:https";
import { once } from "node:events";
import { environmentEntry } from "./auth.js";
import {
  BASALT_DEFAULT_BASE_URL,
  BASALT_DEFAULT_MODEL,
  BASALT_MAX_OUTPUT_TOKENS,
  basaltBaseUrl,
  basaltProviderDefinition,
  type JsonObject,
  type JsonValue,
} from "./config.js";
import { loopbackEnvironment } from "./responses-compat-proxy.js";
import { asRecord, isRecord } from "./record.js";

const UNUSED_SCAN_TOOLS = new Set([
  "goals",
  "list_mcp_resources",
  "list_mcp_resource_templates",
  "read_mcp_resource",
  "list_agent_models",
  "view_image",
  "message_user",
]);

const BASALT_RESPONSE_FIELDS = new Set([
  "background",
  "conversation",
  "include",
  "input",
  "instructions",
  "max_output_tokens",
  "metadata",
  "parallel_tool_calls",
  "previous_response_id",
  "prompt",
  "prompt_cache_key",
  "reasoning",
  "temperature",
  "text",
  "tool_choice",
  "tools",
  "top_logprobs",
  "model",
  "stream",
  "store",
]);

const EFFORT_TIERS: Record<string, string> = {
  none: "none",
  off: "none",
  disabled: "none",
  false: "none",
  no_think: "none",
  minimal: "minimal",
  low: "low",
  medium: "low",
  high: "high",
  xhigh: "max",
  max: "max",
  maximum: "max",
};

function reasoningEffort(value: unknown): string {
  if (typeof value !== "string") return "low";
  return EFFORT_TIERS[value.trim().toLowerCase()] ?? "low";
}

function agentMessageText(item: Record<string, unknown>): string {
  const content = Array.isArray(item["content"]) ? item["content"] : [];
  const parts: string[] = [];
  for (const part of content) {
    if (!isRecord(part)) continue;
    const text = part["text"];
    if (typeof text === "string" && text) parts.push(text);
  }
  if (parts.length === 0 && typeof item["text"] === "string" && item["text"])
    parts.push(item["text"]);
  return parts.join("\n");
}

/** @internal Convert Codex multi-agent messages into plain Responses messages. */
function basaltAgentMessage(item: JsonObject): JsonObject | null {
  const text = agentMessageText(item);
  if (!text) return null;
  const author = typeof item["author"] === "string" ? item["author"] : "";
  const recipient =
    typeof item["recipient"] === "string" ? item["recipient"] : "";
  const route =
    author || recipient
      ? ` (${author || "agent"} -> ${recipient || "agent"})`
      : "";
  const message: JsonObject = {
    type: "message",
    role: "user",
    content: [
      {
        type: "input_text",
        text: `Agent message${route}:\n${text}`,
      },
    ],
  };
  if (typeof item["id"] === "string") message["id"] = item["id"];
  return message;
}

function reasoningText(item: Record<string, unknown>): string {
  const content = Array.isArray(item["content"]) ? item["content"] : [];
  const parts: string[] = [];
  for (const part of content) {
    if (!isRecord(part)) continue;
    if (typeof part["text"] === "string" && part["text"])
      parts.push(part["text"]);
  }
  if (parts.length > 0) return parts.join("\n");
  const summary = Array.isArray(item["summary"]) ? item["summary"] : [];
  for (const part of summary) {
    if (isRecord(part) && typeof part["text"] === "string" && part["text"])
      parts.push(part["text"]);
  }
  return parts.join("\n");
}

/** @internal Strip fields Basalt ignores and remove duplicated reasoning replay. */
export function optimizeBasaltResponsesRequest(input: JsonObject): JsonObject {
  const source = structuredClone(input);
  const request: JsonObject = {};
  for (const [key, value] of Object.entries(source)) {
    if (BASALT_RESPONSE_FIELDS.has(key)) request[key] = value;
  }
  delete request["include"];
  delete request["client_metadata"];
  delete request["background"];
  delete request["conversation"];
  delete request["previous_response_id"];
  delete request["prompt"];
  delete request["top_logprobs"];
  request["store"] = false;
  if (request["max_output_tokens"] === undefined) {
    request["max_output_tokens"] = BASALT_MAX_OUTPUT_TOKENS;
  }
  const reasoning = isRecord(request["reasoning"])
    ? { ...request["reasoning"] }
    : {};
  reasoning["effort"] = reasoningEffort(reasoning["effort"]);
  reasoning["summary"] = "none";
  request["reasoning"] = reasoning;

  if (Array.isArray(request["input"])) {
    const items: JsonValue[] = [];
    for (const item of request["input"]) {
      if (!isRecord(item)) {
        items.push(item);
        continue;
      }
      if (item["type"] === "reasoning") {
        const text = reasoningText(item);
        if (!text) continue;
        const minimal: JsonObject = {
          type: "reasoning",
          content: [{ type: "reasoning_text", text }],
        };
        if (typeof item["id"] === "string") minimal["id"] = item["id"];
        items.push(minimal);
        continue;
      }
      if (item["type"] === "agent_message") {
        const message = basaltAgentMessage(item);
        if (message) items.push(message);
        continue;
      }
      items.push(item);
    }
    request["input"] = items;
  }

  if (Array.isArray(request["tools"])) {
    request["tools"] = request["tools"].filter((tool) => {
      if (!isRecord(tool)) return true;
      if (
        tool["type"] === "web_search" ||
        tool["type"] === "web_search_preview"
      )
        return false;
      const name = tool["name"];
      return typeof name !== "string" || !UNUSED_SCAN_TOOLS.has(name);
    });
  }
  return request;
}

/** @internal Rewrite chat requests onto the single local Basalt model. */
export function optimizeBasaltChatRequest(
  input: JsonObject,
  model = BASALT_DEFAULT_MODEL,
): JsonObject {
  const request = structuredClone(input);
  request["model"] = model;
  if (
    request["max_tokens"] === undefined &&
    request["max_completion_tokens"] === undefined
  ) {
    request["max_tokens"] = BASALT_MAX_OUTPUT_TOKENS;
  }
  if (request["stream"] === true && isRecord(request["stream_options"])) {
    request["stream_options"] = {
      ...request["stream_options"],
      include_usage: true,
    };
  }
  return request;
}

export interface BasaltProxyOptions {
  upstreamBaseUrl?: string;
  model?: string;
  host?: string;
  port?: number;
  apiKey?: string;
  onRequest?: (info: {
    path: string;
    method: string;
    bytes: number;
    model: string;
    status: number;
  }) => void;
}

export interface BasaltProxy {
  url: string;
  close(): Promise<void>;
}

const HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
  "accept-encoding",
]);

function forwardHeaders(source: IncomingMessage): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [name, value] of Object.entries(source.headers)) {
    if (value === undefined || HOP_HEADERS.has(name.toLowerCase())) continue;
    result[name] = Array.isArray(value) ? value.join(", ") : value;
  }
  return result;
}

async function readBody(message: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of message) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks);
}

/** @internal Start a loopback adapter serving Responses and Chat Completions. */
export async function startBasaltProxy(
  options: BasaltProxyOptions = {},
): Promise<BasaltProxy> {
  const upstream = basaltBaseUrl(
    options.upstreamBaseUrl ?? BASALT_DEFAULT_BASE_URL,
  );
  const model = options.model?.trim() || BASALT_DEFAULT_MODEL;
  const host = options.host ?? "127.0.0.1";
  const server = createServer(
    (incoming: IncomingMessage, response: ServerResponse) => {
      void (async () => {
        const incomingUrl = new URL(incoming.url ?? "/", "http://127.0.0.1");
        const suffix = incomingUrl.pathname.startsWith("/v1/")
          ? incomingUrl.pathname.slice(3)
          : incomingUrl.pathname;
        const target = new URL(upstream + suffix + incomingUrl.search);
        const raw = await readBody(incoming);
        let body = raw;
        let bytes = raw.length;
        const contentType = String(incoming.headers["content-type"] ?? "");
        if (
          incoming.method === "POST" &&
          (suffix === "/responses" || suffix === "/chat/completions") &&
          contentType.includes("json") &&
          raw.length > 0
        ) {
          const parsed = JSON.parse(raw.toString("utf8")) as JsonObject;
          const optimized =
            suffix === "/responses"
              ? optimizeBasaltResponsesRequest(parsed)
              : optimizeBasaltChatRequest(parsed, model);
          if (suffix === "/responses") optimized["model"] = model;
          body = Buffer.from(JSON.stringify(optimized), "utf8");
          bytes = body.length;
        }
        const headers = forwardHeaders(incoming);
        if (
          options.apiKey &&
          headers["authorization"] === undefined &&
          headers["x-api-key"] === undefined
        ) {
          headers["authorization"] = `Bearer ${options.apiKey}`;
        }
        headers["content-length"] = String(body.length);
        if (body.length > 0 && !headers["content-type"]) {
          headers["content-type"] = "application/json";
        }
        const send = target.protocol === "https:" ? httpsRequest : httpRequest;
        const upstreamRequest = send(
          target,
          { method: incoming.method ?? "GET", headers },
          (upstreamResponse) => {
            const responseHeaders: Record<string, string | string[]> = {};
            for (const [name, value] of Object.entries(
              upstreamResponse.headers,
            )) {
              if (value === undefined) continue;
              if (
                [
                  "connection",
                  "keep-alive",
                  "transfer-encoding",
                  "upgrade",
                ].includes(name)
              )
                continue;
              responseHeaders[name] = value;
            }
            response.writeHead(
              upstreamResponse.statusCode ?? 502,
              responseHeaders,
            );
            upstreamResponse.pipe(response);
            upstreamResponse.on("end", () => {
              options.onRequest?.({
                path: suffix,
                method: incoming.method ?? "GET",
                bytes,
                model,
                status: upstreamResponse.statusCode ?? 502,
              });
            });
          },
        );
        upstreamRequest.on("error", (error) => {
          if (!response.headersSent) {
            response.writeHead(502, { "content-type": "application/json" });
          }
          response.end(
            JSON.stringify({
              error: {
                type: "basalt_upstream_error",
                message: `Basalt upstream ${upstream} failed: ${error.message}`,
              },
            }),
          );
        });
        incoming.on("aborted", () => upstreamRequest.destroy());
        upstreamRequest.end(body);
      })().catch((error: unknown) => {
        if (!response.headersSent) {
          response.writeHead(400, { "content-type": "application/json" });
        }
        response.end(
          JSON.stringify({
            error: {
              type: "basalt_proxy_error",
              message: error instanceof Error ? error.message : String(error),
            },
          }),
        );
      });
    },
  );
  server.listen(options.port ?? 0, host);
  await once(server, "listening");
  const address = server.address();
  if (address === null || typeof address === "string") {
    server.close();
    throw new Error("Basalt proxy did not bind a TCP port.");
  }
  const url = `http://${host}:${address.port}/v1`;
  let closing: Promise<void> | undefined;
  return {
    url,
    close() {
      closing ??= new Promise<void>((resolve, reject) => {
        server.closeAllConnections?.();
        server.close((error) => (error ? reject(error) : resolve()));
      });
      return closing;
    },
  };
}

/** @internal Identify the local provider that needs request optimization. */
export function directBasaltProvider(
  settings: JsonObject,
  selected: unknown = settings["model_provider"],
): string | undefined {
  if (typeof selected !== "string") return;
  if (selected === "basalt") return selected;
  const definition = asRecord(settings["model_providers"])?.[selected];
  if (!isRecord(definition)) return;
  const baseUrl = definition["base_url"];
  if (typeof baseUrl !== "string") return;
  const parsed = URL.parse(baseUrl);
  if (
    parsed !== null &&
    (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost") &&
    (parsed.port === "8080" || parsed.port === "")
  ) {
    return selected;
  }
  return undefined;
}

export async function startBasaltAdapter(
  settings: JsonObject,
  environment: NodeJS.ProcessEnv = process.env,
  provider?: unknown,
) {
  const selected = directBasaltProvider(settings, provider);
  if (selected === undefined) return;
  const definition = asRecord(settings["model_providers"])?.[selected];
  const configuredBaseUrl =
    isRecord(definition) && typeof definition["base_url"] === "string"
      ? definition["base_url"]
      : undefined;
  const upstreamBaseUrl =
    environmentEntry(environment, "BASALT_BASE_URL")?.trim() ||
    configuredBaseUrl ||
    basaltProviderDefinition(environment)["base_url"]?.toString() ||
    BASALT_DEFAULT_BASE_URL;
  const model =
    typeof settings["model"] === "string" && settings["model"].trim()
      ? settings["model"]
      : BASALT_DEFAULT_MODEL;
  const proxy = await startBasaltProxy({ upstreamBaseUrl, model });
  return {
    config: {
      features: { incremental_tools: false },
      model_providers: { [selected]: { base_url: proxy.url } },
    },
    environment: loopbackEnvironment(environment),
    close: proxy.close,
  };
}
