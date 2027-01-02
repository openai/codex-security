import assert from "node:assert/strict";
import { copyFile, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { Client as McpClient } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { Client } from "../../src/kanban/client.ts";
import { startStandalone } from "../../src/kanban/standalone.ts";
import { newId } from "../../src/kanban/types.ts";

test(
  "operator uses the standalone MCP bundle to assign and inspect a private review",
  { timeout: 60_000 },
  async (t) => {
    const cwd = await mkdtemp(join(tmpdir(), "kanban-operator-"));
    try {
      await copyFile(
        new URL("../../.preview/mcp/kanban.cjs", import.meta.url),
        join(cwd, "kanban.cjs"),
      );
      const token = newId();
      const server = await startStandalone({
        data: join(cwd, "data"),
        listen: "127.0.0.1:0",
        token,
      });
      const client = new McpClient({ name: "operator-test", version: "1" });
      try {
        await client.connect(
          new StdioClientTransport({
            command: process.execPath,
            args: [join(cwd, "kanban.cjs"), "mcp"],
            cwd,
            env: { KANBAN_URL: server.url, KANBAN_TOKEN: token, NODE_PATH: "" },
          }),
          { signal: t.signal },
        );
        const tools = (await client.listTools()).tools.map((x) => x.name);
        assert.ok(tools.includes("kanban_board_save"));
        assert.ok(!tools.includes("kanban_claim"));
        async function op(key: string, args: Record<string, unknown>) {
          const reply = await client.callTool(
            { name: "kanban_" + key, arguments: args },
            undefined,
            { signal: t.signal },
          );
          assert.ok(!reply.isError, JSON.stringify(reply.content));
          assert.ok(
            Array.isArray(reply.content) && reply.content[0]?.type === "text",
          );
          return JSON.parse(reply.content[0].text);
        }
        const spec = {
          name: "Independent review",
          stages: [
            {
              name: "Blind",
              prompt: "Inspect the evidence independently.",
              confidential: true,
            },
            { name: "Sealed", final: true, confidential: true },
          ],
        };
        const b = await op("board_save", { request_id: newId(), board: spec });
        const board_id = b.id;
        await op("board_save", {
          request_id: newId(),
          board_id,
          expected: b.revision,
          board: { ...spec, prompt: "Cite your evidence." },
        });
        assert.deepEqual(
          await op("board", { board_id, revision: b.revision }),
          b,
        );
        const input = {
          request_id: newId(),
          board_id,
          ticket: {
            title: "Blind review",
            stage: "Blind",
            assignment: "Inspect the supplied case.",
          },
        };
        const ticket = await op("create", input);
        const q = { board_id, ticket_id: ticket.id };
        const worker = new Client(server.url, token);
        const c = await worker.call("claim", {
          ...q,
          isolated: true,
          worker: "reviewer",
        });
        await worker.call("finish", {
          ...q,
          request_id: newId(),
          claim_id: c.id,
          expected: c.ticket.revision,
          text: "Reviewed the case.",
          stage: "Sealed",
        });
        const current = (await op("show", q)).ticket;
        assert.equal(current.closed, true);
        assert.equal(current.confidential, true);
        assert.deepEqual(await op("create", input), ticket);
      } finally {
        try {
          await client.close();
        } finally {
          await server.close();
        }
      }
    } finally {
      await rm(cwd, { recursive: true, force: true });
    }
  },
);
