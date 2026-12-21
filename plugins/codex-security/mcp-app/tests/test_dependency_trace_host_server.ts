import assert from "node:assert/strict";
import type { IncomingMessage, ServerResponse } from "node:http";
import test from "node:test";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { startDependencyToolServer } from "../src/dependency-trace/host-server.ts";

test("a failed request returns 500 or aborts a partial response", async (t) => {
  const host = await startDependencyToolServer([], async () => {});
  t.after(host.close);
  t.mock.method(
    StreamableHTTPServerTransport.prototype,
    "handleRequest",
    async (request: IncomingMessage, response: ServerResponse) => {
      if (request.headers["x-partial"]) response.write("partial");
      throw new Error("Request failed");
    },
  );

  const response = await fetch(host.url, { method: "POST" });
  assert.equal(response.status, 500);
  assert.equal(await response.text(), "");
  await assert.rejects(async () => {
    const partial = await fetch(host.url, {
      method: "POST",
      headers: { "x-partial": "1" },
    });
    await partial.text();
  });
});

test("a failed MCP cleanup preserves the response and the server keeps serving", async (t) => {
  const host = await startDependencyToolServer([], async () => {});
  t.after(host.close);
  const transport = StreamableHTTPServerTransport.prototype;
  const close = transport.close;
  const cleanup = t.mock.method(
    transport,
    "close",
    async function (this: StreamableHTTPServerTransport) {
      await close.call(this);
      throw new Error("Cleanup failed");
    },
    { times: 1 },
  );

  for (const id of [1, 2]) {
    const response = await fetch(host.url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/list" }),
    });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), {
      jsonrpc: "2.0",
      id,
      result: { tools: [] },
    });
  }
  assert.ok(cleanup.mock.callCount() > 0);
});
