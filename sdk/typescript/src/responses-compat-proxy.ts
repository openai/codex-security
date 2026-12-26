import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { once } from "node:events";
import { isIP } from "node:net";
import { json } from "node:stream/consumers";
import { pipeline } from "node:stream/promises";
import tls from "node:tls";
import { environmentEntry } from "./auth.js";
import type { JsonObject } from "./config.js";
import { ConfigurationError, errorMessage } from "./errors.js";
import { XAI_ADAPTER_TOKEN_ENV } from "./multi-pass/environment.js";
import { translateXaiRequest } from "./provider-tools.js";
import { asRecord, isRecord } from "./record.js";

type Item = Record<string, unknown>;

// Codex reads the value from its per-launch environment. The provider URL
// and header mapping can appear in process arguments.
const adapterHeader = "x-codex-security-adapter-token";

const systemProxyError =
  "The direct xAI adapter cannot honor features.respect_system_proxy. Use a gateway that supports your system proxy settings.";

/** Split each chunk once, even when a tool payload spans thousands of reads. */
async function* compatFrames(body: AsyncIterable<Uint8Array>) {
  const decoder = new TextDecoder();
  const data: string[] = [];
  let partial = "";
  let afterCR = false;
  for await (const chunk of body) {
    let text = decoder.decode(chunk, { stream: true });
    if (!text) continue;
    if (afterCR && text.startsWith("\n")) text = text.slice(1);
    afterCR = text.endsWith("\r");
    const lines = text.split(/\r\n?|\n/);
    lines[0] = partial + lines[0]!;
    partial = lines.pop()!;
    for (const line of lines) {
      if (line === "data" || line.startsWith("data:"))
        data.push(line.slice(5).replace(/^ /, ""));
      if (line || !data.length) continue;
      const payload = data.join("\n");
      data.length = 0;
      if (payload === "[DONE]") return;
      if (!payload) continue;
      const event: unknown = JSON.parse(payload);
      if (!isRecord(event)) throw new Error("Invalid provider stream event.");
      yield event;
    }
  }
  if (data.length || (partial + decoder.decode()).trim())
    throw new Error("Incomplete provider stream.");
}

async function* encodeEvents(events: AsyncIterable<Item | null>) {
  const frame = (value: Item) => `data: ${JSON.stringify(value)}\n\n`;
  // Codex measures idle time between parsed events. SSE comments are discarded.
  const progress = frame({ type: "response.in_progress" });
  try {
    for await (const event of events) yield event ? frame(event) : progress;
  } catch (error) {
    yield frame({
      type: "response.failed",
      response: { status: "failed", error: { message: errorMessage(error) } },
    });
  }
}

const connectionHeaders = [
  adapterHeader,
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  // Fetch calculates these for the translated request or decoded response body.
  "host",
  "content-length",
  "content-encoding",
  "accept-encoding",
];

function forwardedHeaders(
  source: Iterable<[string, string | string[] | undefined]>,
): Record<string, string> {
  const result = new Headers();
  for (const [name, value] of source)
    if (value !== undefined)
      result.append(name, Array.isArray(value) ? value.join(", ") : value);
  for (const name of (result.get("connection") ?? "").split(","))
    if (name.trim()) result.delete(name.trim());
  for (const name of connectionHeaders) result.delete(name);
  return Object.fromEntries(result);
}

/** Serve one private Responses route. Keep the upstream proxy and bypass list
 * scoped to the original scan environment, before adding loopback exclusions. */
export async function startResponsesCompatProxy(
  upstream: string,
  environment: NodeJS.ProcessEnv,
) {
  const upstreamUrl = new URL(upstream);
  upstreamUrl.pathname = upstreamUrl.pathname.replace(/\/$/, "") + "/responses";
  const setting = (name: string) =>
    environmentEntry(environment, name) ??
    environmentEntry(environment, name.toLowerCase()) ??
    "";
  // Load only for adapted providers. The explicit path avoids Bun’s partial built-in undici shim.
  const { EnvHttpProxyAgent, Pool, buildConnector, fetch } =
    await import("undici/index.js");
  const caPath =
    environmentEntry(environment, "CODEX_CA_CERTIFICATE") ||
    environmentEntry(environment, "SSL_CERT_FILE");
  const trust = caPath
    ? {
        ca: [
          ...(tls.getCACertificates?.("default") ?? tls.rootCertificates),
          await readFile(caPath, "utf8"),
        ],
      }
    : undefined;
  const secure = upstreamUrl.protocol === "https:";
  const proxy =
    setting(secure ? "HTTPS_PROXY" : "HTTP_PROXY") || setting("ALL_PROXY");
  const uri =
    proxy && !proxy.includes("://")
      ? `http://${proxy}`
      : proxy.replace(/^socks5h:/i, "socks5:");
  const bypass = setting("NO_PROXY");
  // Empty values keep Undici from inheriting another scan's process settings.
  const dispatcher = new EnvHttpProxyAgent({
    httpProxy: secure ? "" : uri,
    httpsProxy: secure ? uri : "",
    noProxy: bypass.split(/[,\s]/).includes("*") ? "*" : bypass,
    ...(trust && { connect: trust, requestTls: trust }),
    // Setting proxyTls also enables TLS on plain SOCKS proxies.
    clientFactory(origin, options) {
      if (origin.protocol !== "https:") return new Pool(origin, options);
      const connect = buildConnector(trust ?? {});
      return new Pool(origin, {
        connect(options, callback) {
          // Undici forces the proxy host into SNI. Keep the IP for SAN verification only.
          if (isIP(options.hostname)) delete options.servername;
          connect(options, callback);
        },
      });
    },
  });
  const token = randomUUID();
  async function handleRequest(
    request: IncomingMessage,
    response: ServerResponse,
  ) {
    if (
      request.headers.host !== authority ||
      request.headers[adapterHeader] !== token ||
      request.method !== "POST" ||
      request.url?.split("?", 1)[0] !== "/v1/responses"
    ) {
      response.writeHead(404).end();
      return;
    }
    const controller = new AbortController();
    response.on("close", () => controller.abort());
    let errorStatus = 400;
    try {
      // Native Codex can also enable the feature through its own config layers.
      const features = String(request.headers["x-codex-beta-features"] ?? "");
      if (
        features.split(",").some((key) => key.trim() === "respect_system_proxy")
      )
        throw new ConfigurationError(systemProxyError);
      const parsed = await json(request);
      if (!isRecord(parsed))
        throw new Error("Expected a JSON Responses request.");
      const translation = translateXaiRequest(parsed);
      const target = new URL(upstreamUrl);
      target.search = new URL(request.url, baseUrl).search;
      errorStatus = 502;
      const result = await fetch(target, {
        method: "POST",
        headers: forwardedHeaders(Object.entries(request.headers)),
        body: JSON.stringify(translation.body),
        dispatcher,
        signal: controller.signal,
        // A redirect can otherwise replay scan prompts and provider credentials.
        redirect: "error",
      });
      const forwarded = forwardedHeaders(result.headers);
      if (!result.ok) {
        response.writeHead(result.status, forwarded).end(await result.text());
      } else if (
        result.body &&
        /^text\/event-stream(?:\s*;|$)/i.test(forwarded["content-type"] ?? "")
      ) {
        response.writeHead(result.status, forwarded);
        const events = translation.events(compatFrames(result.body));
        await pipeline(encodeEvents(events), response);
      } else {
        throw new Error(
          `Expected a streaming provider response. ${await result.text()}`,
        );
      }
    } catch (error) {
      if (response.destroyed) return;
      if (response.headersSent) response.destroy();
      else
        response
          .writeHead(errorStatus, { "content-type": "application/json" })
          .end(JSON.stringify({ error: { message: errorMessage(error) } }));
    }
  }
  const server = createServer((request, response) => {
    void handleRequest(request, response).catch(() => response.destroy());
  });
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
  } catch (error) {
    await dispatcher.destroy();
    throw error;
  }
  const { port } = server.address() as import("node:net").AddressInfo;
  const authority = `127.0.0.1:${port}`;
  const baseUrl = `http://${authority}/v1`;
  let closing: Promise<void> | undefined;
  function close() {
    closing ??= Promise.all([
      server[Symbol.asyncDispose](),
      dispatcher.destroy(),
    ]).then(() => undefined);
    server.closeAllConnections();
    return closing;
  }
  return {
    baseUrl,
    token,
    close,
    [Symbol.asyncDispose]: close,
  };
}

function loopbackEnvironment(
  environment: NodeJS.ProcessEnv,
): Record<string, string> {
  const upper = environmentEntry(environment, "NO_PROXY");
  const lower = environmentEntry(environment, "no_proxy");
  const exclude = (value?: string) => {
    if (!value) return "127.0.0.1";
    if (value === "*" || value.split(",").includes("127.0.0.1")) return value;
    return `${value},127.0.0.1`;
  };
  return {
    NO_PROXY: exclude(upper ?? lower),
    ...(process.platform !== "win32" && { no_proxy: exclude(lower ?? upper) }),
  };
}

const xaiUpstream = "https://api.x.ai/v1";

/** @internal Identify the resolved provider that needs the HTTP adapter. */
export function directXaiProvider(
  settings: JsonObject,
  selected: unknown = settings["model_provider"],
): string | undefined {
  if (typeof selected !== "string") return;
  const definition = asRecord(settings["model_providers"])?.[selected];
  if (!isRecord(definition)) return;
  const { base_url, wire_api, supports_websockets } = definition;
  if (
    typeof base_url === "string" &&
    URL.parse(base_url)?.href.replace(/\/$/, "") === xaiUpstream &&
    (wire_api ?? "responses") === "responses" &&
    supports_websockets !== true
  )
    return selected;
}

export async function startXaiAdapter(
  settings: JsonObject,
  environment: NodeJS.ProcessEnv = process.env,
  provider?: unknown,
) {
  const selected = directXaiProvider(settings, provider);
  if (selected === undefined) return;
  // Codex expands literal keys as CLI overrides, above the private profile.
  // Reject conflicting routes before sending the selected provider's credentials.
  for (const [key, value] of Object.entries(settings)) {
    if (key === "model_providers") continue;
    const [table, id] = key
      .split("=", 1)[0]!
      .split(".")
      .map((part) => part.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, ""))
      .filter(Boolean);
    if (table === "features") {
      const features = id ? { [id]: value } : asRecord(value);
      if (features?.["respect_system_proxy"] === true)
        throw new ConfigurationError(systemProxyError);
    }
    if (table === "model_providers" && (!id || id === selected))
      throw new ConfigurationError(
        "Use a nested model_providers table for the xAI endpoint and credentials.",
      );
  }
  const proxy = await startResponsesCompatProxy(xaiUpstream, environment);
  const overrides = {
    // Translation needs the complete tool catalog on each request.
    features: { incremental_tools: false },
    // Clear just this value in tool shells, preserving other environment rules.
    shell_environment_policy: { set: { [XAI_ADAPTER_TOKEN_ENV]: "" } },
  };
  return {
    overrides,
    config: {
      ...overrides,
      model_providers: {
        [selected]: {
          base_url: proxy.baseUrl,
          env_http_headers: { [adapterHeader]: XAI_ADAPTER_TOKEN_ENV },
        },
      },
    },
    environment: {
      ...loopbackEnvironment(environment),
      [XAI_ADAPTER_TOKEN_ENV]: proxy.token,
    },
    close: proxy.close,
  };
}
