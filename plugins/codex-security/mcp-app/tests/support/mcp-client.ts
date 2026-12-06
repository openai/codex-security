import type { TestContext } from "node:test";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  StdioClientTransport,
  type StdioServerParameters,
} from "@modelcontextprotocol/sdk/client/stdio.js";

export async function startMcpClient(
  parameters: StdioServerParameters,
  name: string,
) {
  const client = new Client({ name, version: "1.0.0" });
  try {
    await client.connect(new StdioClientTransport(parameters));
  } catch (error) {
    await client.close();
    throw error;
  }
  return client;
}

export async function connectMcpClient(t: TestContext, server: McpServer) {
  const client = new Client({ name: "mcp-fixture", version: "1.0.0" });
  const [left, right] = InMemoryTransport.createLinkedPair();
  t.after(async () => {
    await client.close();
    await server.close();
  });
  await server.connect(right);
  await client.connect(left);
  return client;
}
