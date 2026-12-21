import { randomUUID } from "node:crypto";
import { once } from "node:events";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";

/** All investigator threads connect to the same in-process graph and review queue. */
export async function startDependencyToolServer(
  tools: Tool[],
  call: (name: string, args: unknown) => Promise<unknown>,
) {
  const path = "/" + randomUUID();
  async function handleRequest(
    request: IncomingMessage,
    response: ServerResponse,
  ) {
    if (request.url !== path) {
      response.writeHead(404).end();
      return;
    }
    if (request.method !== "POST") {
      response.writeHead(405, { Allow: "POST" }).end();
      return;
    }
    const server = new Server(
      { name: "dependency-investigation", version: "1" },
      { capabilities: { tools: {} } },
    );
    server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));
    server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
      try {
        const value = await call(params.name, params.arguments ?? {});
        return { content: [{ type: "text", text: JSON.stringify(value) }] };
      } catch (error) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: error instanceof Error ? error.message : String(error),
            },
          ],
        };
      }
    });
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    try {
      await server.connect(transport);
      await transport.handleRequest(request, response);
    } finally {
      await server.close();
    }
  }
  const http = createServer((request, response) => {
    handleRequest(request, response).catch(() => {
      if (response.writableEnded || response.destroyed) return;
      if (response.headersSent) response.destroy();
      else response.writeHead(500).end();
    });
  });
  await once(http.listen(0, "127.0.0.1"), "listening");
  const address = http.address();
  if (!address || typeof address === "string")
    throw new Error("Investigation tool server has no local address.");
  return {
    url: "http://127.0.0.1:" + address.port + path,
    close: () =>
      new Promise<void>((resolve, reject) => {
        http.close((error) => (error ? reject(error) : resolve()));
        http.closeAllConnections();
      }),
  };
}
