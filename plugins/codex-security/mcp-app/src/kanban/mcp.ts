/** Optional operator connection. Scan workers use the claim-scoped mailbox.
 * Never register these tools on the scan worker or artifact-writer server. */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { authorClient } from "./author-client.ts";

export function operatorServer() {
  const server = new McpServer({ name: "agent-kanban", version: "1.0.0" });
  const s = z.string(),
    n = z.number().int().nonnegative();
  const attachment = z.strictObject({ name: s, digest: s });
  const ticket = z.strictObject({
    title: s,
    stage: s,
    assignment: s,
    dependencies: z.array(s).optional(),
    files: z.array(attachment).optional(),
  });
  const stage = z.strictObject({
    name: s,
    prompt: s.optional(),
    verifier: s.optional(),
    confidential: z.boolean().optional(),
    final: z.boolean().optional(),
  });
  const board = z.strictObject({
    name: s,
    prompt: s.optional(),
    stages: z.array(stage),
  });
  const page = { limit: n.optional(), offset: n.optional() };
  const write = {
    request_id: s
      .min(1)
      .describe(
        "Choose a unique ID for this change. Repeat the same ID and arguments if the response is interrupted.",
      ),
  };
  const card = { board_id: s, ticket_id: s },
    revision = { expected: n.describe("Current revision from the last read.") };
  function expose(op: string, description: string, shape: z.ZodRawShape) {
    const readOnly = !("request_id" in shape);
    server.registerTool(
      "kanban_" + op.replaceAll("-", "_"),
      {
        description,
        inputSchema: z.strictObject(shape),
        annotations: {
          readOnlyHint: readOnly,
          destructiveHint: !readOnly,
          idempotentHint: true,
        },
      },
      async (args, extra) => {
        const client = await authorClient(extra.signal);
        const result = await client.call(op, args, extra.signal);
        return { content: [{ type: "text", text: JSON.stringify(result) }] };
      },
    );
  }
  expose("boards", "List boards you may inspect.", page);
  expose("board", "Read the workflow at its current or specified revision.", {
    board_id: s,
    revision: n.optional(),
  });
  expose(
    "board-save",
    "Create a workflow. To revise one, supply board_id and expected.",
    { ...write, board, board_id: s.optional(), expected: n.optional() },
  );
  expose("templates", "List reusable workflows on a standalone server.", {});
  expose("template", "Read a saved workflow.", { template: s });
  expose("template-save", "Save a reusable workflow under a name.", {
    ...write,
    template: s,
    board,
  });
  expose("board-create", "Create a board from a saved template.", {
    ...write,
    name: s,
    template: s,
  });
  expose(
    "create",
    "Queue a ticket. Dependencies must close before a worker can claim it.",
    { ...write, board_id: s, ticket },
  );
  expose(
    "edit",
    "Replace the assignment and dependencies at the specified revision.",
    { ...write, ...card, ...revision, ticket },
  );
  expose("find", "Search tickets in your authorized view of the board.", {
    board_id: s,
    ...page,
    stage: s.optional(),
    search: s.optional(),
  });
  expose("show", "Read a ticket, its evidence and activity.", {
    ...card,
    revision: n.optional(),
    detail_part: s.optional(),
  });
  expose("active-runs", "Inspect work in progress.", { board_id: s });
  expose(
    "changes",
    "Page through changes. Reuse the first upper bound to finish a stable listing.",
    {
      board_id: s,
      cursor: n.optional(),
      upper: n.optional(),
      limit: n.optional(),
    },
  );
  expose("stop", "Stop the specified claim.", {
    ...write,
    ...card,
    claim_id: s,
  });
  expose("resume", "Allow workers to claim a held ticket again.", {
    ...write,
    ...card,
    ...revision,
  });
  return server;
}

export async function connectOperator(signal?: AbortSignal) {
  const server = operatorServer();
  await server.connect(new StdioServerTransport());
  const close = () => {
    void server.close().finally(() => process.stdin.pause());
  };
  process.stdin.once("end", close);
  if (signal?.aborted) close();
  else signal?.addEventListener("abort", close, { once: true });
}
