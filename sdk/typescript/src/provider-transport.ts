import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { once } from "node:events";
import { json } from "node:stream/consumers";
import { pipeline } from "node:stream/promises";
import tls from "node:tls";
import { environmentEntry } from "./auth.js";
import { errorMessage } from "./errors.js";
import { isRecord } from "./record.js";

type Item = Record<string, unknown>;

interface Translation {
  body: Item;
  events: (frames: AsyncIterable<Item>) => AsyncIterable<Item | null>;
}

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
export async function startProviderTransport(
  upstream: string,
  endpoint: string,
  translate: (parsed: Item) => Translation,
  environment: NodeJS.ProcessEnv,
) {
  const upstreamUrl = new URL(upstream);
  upstreamUrl.pathname = upstreamUrl.pathname.replace(/\/$/, "") + endpoint;
  const setting = (name: string) =>
    environmentEntry(environment, name) ??
    environmentEntry(environment, name.toLowerCase()) ??
    "";
  // Load only for adapted providers. The explicit path avoids Bun’s partial built-in undici shim.
  const { Agent, ProxyAgent, fetch } = await import("undici/index.js");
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
  const bypass = setting("NO_PROXY")
    .split(",")
    .some((entry) => {
      const domain = entry.trim().toLowerCase().replace(/^\./, "");
      const host = upstreamUrl.hostname;
      return domain === "*" || host === domain || host.endsWith("." + domain);
    });
  const dispatcher =
    proxy && !bypass
      ? new ProxyAgent({
          // Undici's SOCKS5 agent sends the hostname to the proxy.
          uri: proxy.includes("://")
            ? proxy.replace(/^socks5h:/i, "socks5:")
            : `http://${proxy}`,
          ...(trust && { requestTls: trust, proxyTls: trust }),
        })
      : new Agent(trust && { connect: trust });
  const path = `/${randomUUID()}/v1`;
  const server = createServer(async (request, response) => {
    const controller = new AbortController();
    response.on("close", () => controller.abort());
    let errorStatus = 400;
    try {
      const url = new URL(request.url ?? "/", "http://localhost");
      if (request.method !== "POST" || url.pathname !== path + "/responses") {
        response.writeHead(404).end();
        return;
      }
      const parsed = await json(request);
      if (!isRecord(parsed))
        throw new Error("Expected a JSON Responses request.");
      const translation = translate(parsed);
      const target = new URL(upstreamUrl.href);
      for (const [name, value] of url.searchParams)
        target.searchParams.append(name, value);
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
  });
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
  } catch (error) {
    await dispatcher.destroy();
    throw error;
  }
  const address = server.address();
  if (address === null || typeof address === "string")
    throw new Error("Responses compat proxy did not bind a TCP port.");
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
    baseUrl: `http://127.0.0.1:${address.port}${path}`,
    close,
    [Symbol.asyncDispose]: close,
  };
}
