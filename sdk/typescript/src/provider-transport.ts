import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { json } from "node:stream/consumers";
import { pipeline } from "node:stream/promises";
import { environmentEntry } from "./auth.js";
import { errorMessage } from "./errors.js";
import { isRecord } from "./record.js";

type Item = Record<string, unknown>;

interface Translation {
  body: Item;
  events: (frames: AsyncIterable<Item>) => AsyncIterable<Item | null>;
  response?: (value: unknown) => unknown;
}

/** Read complete SSE frames, including CR, LF, or CRLF split across chunks. */
async function* compatFrames(body: AsyncIterable<Uint8Array>) {
  let buffer = "";
  const decoder = new TextDecoder();
  for await (const chunk of body) {
    buffer += decoder.decode(chunk, { stream: true });
    let boundary: RegExpExecArray | null;
    // A CRLF is one line ending, even when its bytes arrive separately.
    while ((boundary = /(?:\r\n|\r(?!\n)|\n){2}/.exec(buffer)) !== null) {
      const frame = buffer.slice(0, boundary.index);
      buffer = buffer.slice(boundary.index + boundary[0].length);
      const data = frame
        .split(/\r\n|\r|\n/)
        .filter((line) => line === "data" || line.startsWith("data:"))
        .map((line) => line.slice(5).replace(/^ /, ""))
        .join("\n");
      if (data === "[DONE]") return;
      if (!data) continue;
      const event: unknown = JSON.parse(data);
      if (!isRecord(event)) throw new Error("Invalid provider stream event.");
      yield event;
    }
  }
  if ((buffer + decoder.decode()).trim())
    throw new Error("Incomplete provider stream.");
}

async function* encodeEvents(events: AsyncIterable<Item | null>) {
  const frame = (value: Item) => `data: ${JSON.stringify(value)}\n\n`;
  try {
    for await (const event of events)
      yield event ? frame(event) : ": upstream\n\n";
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
  source: Iterable<[string, string]>,
): Record<string, string> {
  const result = new Headers([...source]);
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
  const { EnvHttpProxyAgent, fetch } = await import("undici/index.js");
  const dispatcher = new EnvHttpProxyAgent({
    httpProxy: setting("HTTP_PROXY") || setting("ALL_PROXY"),
    httpsProxy: setting("HTTPS_PROXY") || setting("ALL_PROXY"),
    noProxy: setting("NO_PROXY"),
    proxyTunnel: false,
  });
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
      const headers = new Headers();
      for (const [name, value] of Object.entries(request.headers))
        if (value !== undefined)
          headers.set(name, Array.isArray(value) ? value.join(", ") : value);
      const target = new URL(upstreamUrl.href);
      for (const [name, value] of url.searchParams)
        target.searchParams.append(name, value);
      errorStatus = 502;
      const result = await fetch(target, {
        method: "POST",
        headers: forwardedHeaders(headers),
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
        if (!translation.response) {
          const diagnostic = await result.text();
          throw new Error(
            `Expected a streaming provider response.${diagnostic ? " " + diagnostic : ""}`,
          );
        }
        const payload = translation.response(await result.json());
        forwarded["content-type"] = "application/json";
        response
          .writeHead(result.status, forwarded)
          .end(JSON.stringify(payload));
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
