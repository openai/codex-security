import { randomBytes, timingSafeEqual } from "node:crypto";
import { once } from "node:events";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { openSnapshot } from "./snapshot-reader.ts";

/** Keep MCP available when Codex has no local execution environment.
 * The bearer grants read access to this snapshot for this pool only. */
export async function serveSnapshot(workspace: string) {
  const reader = await openSnapshot(workspace);
  const token = randomBytes(32).toString("base64url");
  const expected = Buffer.from("Bearer " + token);
  let host: string;
  async function handle(req: IncomingMessage, res: ServerResponse) {
    const reject = (code: number) =>
      res.writeHead(code, { connection: "close" }).end();
    if (req.headers.host !== host || req.headers.origin !== undefined)
      return reject(403);
    const auth = Buffer.from(req.headers.authorization ?? "");
    if (auth.length !== expected.length || !timingSafeEqual(auth, expected))
      return reject(401);
    if (req.url !== "/source") return reject(404);
    if (req.method !== "POST") return reject(405);
    if (
      req.headers["content-type"]?.split(";")[0]?.trim() !== "application/json"
    )
      return reject(415);
    const chunks: Buffer[] = [];
    let n = 0;
    for await (const chunk of req) {
      n += chunk.length;
      if (n > 64 * 1024) return reject(413);
      chunks.push(chunk);
    }
    let body;
    try {
      body = JSON.parse(Buffer.concat(chunks, n).toString("utf8"));
    } catch {
      return reject(400);
    }
    if (Array.isArray(body)) return reject(400);
    if (res.destroyed) return;
    const server = reader.server();
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    res.once("close", () => {
      void server.close().catch(() => {});
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, body);
  }
  const listener = createServer(
    { requestTimeout: 30_000, headersTimeout: 10_000 },
    (req, res) => {
      handle(req, res).catch(() => {
        if (res.headersSent) res.destroy();
        else res.writeHead(500).end();
      });
    },
  );
  try {
    await once(listener.listen(0, "127.0.0.1"), "listening");
    host = "127.0.0.1:" + (listener.address() as AddressInfo).port;
  } catch (e) {
    await reader.close();
    throw e;
  }
  let closing: Promise<void> | undefined;
  return {
    workspace,
    token,
    url: "http://" + host + "/source",
    close: () =>
      (closing ??= new Promise<void>((resolve, reject) => {
        listener.close((err) => (err ? reject(err) : resolve()));
        listener.closeAllConnections();
      }).finally(reader.close)),
  };
}
