import assert from "node:assert/strict";
import { request } from "node:http";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { z } from "zod";
import type * as Server from "../../../src/kanban/thorough/reader-server.ts";
import { importSource } from "../../import-module.ts";

export const { serveSnapshot }: typeof Server = await importSource(
  "src/kanban/thorough/reader-server.ts",
);
export type Endpoint = Awaited<ReturnType<typeof serveSnapshot>>;
export const auth = (token: string) => ({ Authorization: "Bearer " + token });

export async function connect(endpoint: Endpoint) {
  const client = new Client({ name: "reviewer", version: "1" });
  try {
    await client.connect(
      new StreamableHTTPClientTransport(new URL(endpoint.url), {
        requestInit: { headers: auth(endpoint.token) },
      }),
    );
  } catch (error) {
    await client.close();
    throw error;
  }
  return {
    client,
    async call<T>(
      name: string,
      args: Record<string, unknown>,
      schema: z.ZodType<T>,
    ) {
      const result = await client.callTool({ name, arguments: args });
      assert.ok(!result.isError, JSON.stringify(result.content));
      assert.equal(result.structuredContent, undefined);
      const [entry] = z
        .tuple([z.object({ type: z.literal("text"), text: z.string() })])
        .parse(result.content);
      assert.ok(
        Buffer.byteLength(entry.text) <= 8192,
        "Reply exceeds the worker tool budget.",
      );
      return schema.parse(JSON.parse(entry.text));
    },
  };
}

// Send exact headers, including a Host header as it would appear on the wire.
export function probe(
  { url }: Endpoint,
  headers: Record<string, string>,
  path: string,
) {
  return new Promise<{ status: number; body: string }>((resolve, reject) => {
    const req = request(
      url,
      {
        method: "POST",
        headers: {
          Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
          ...headers,
        },
      },
      (res) => {
        res.setEncoding("utf8");
        let body = "";
        res
          .on("data", (s) => (body += s))
          .on("error", reject)
          .on("end", () => resolve({ status: res.statusCode!, body }));
      },
    );
    req.on("error", reject).end(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "read_source", arguments: { path } },
      }),
    );
  });
}
