import { join } from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import {
  runIntentAudit,
  summarizeIntentAudit,
} from "../kanban/intent-audit/index.ts";
import { paths } from "../kanban/intent-audit/fixture.ts";
import { boardRequest, type BoardHost } from "./board-host.ts";
import { writingAnnotations } from "./tool-annotations.js";

export function registerExampleAudit(server: McpServer, host: BoardHost) {
  server.registerTool(
    "run_codex_security_example_audit",
    {
      title: "Run the Photo Pickup Example Audit",
      description:
        "Use only when the user asks for the example. Runs live Codex workers on the plugin’s bundled photo pickup fixture and persists decisions on a local board. Normally four model turns. Supply boardId to run only remaining work. To get an ID and see the board before running workers, set seedOnly to true. This does not scan the current repository.",
      inputSchema: z.strictObject({
        boardId: z.string().min(1).optional(),
        seedOnly: z.boolean().optional(),
      }),
      annotations: { ...writingAnnotations, idempotentHint: false },
      _meta: { ui: { visibility: ["model"] } },
    },
    async ({ boardId, seedOnly }, extra) => {
      const { pluginRoot } = host;
      const dir = join(pluginRoot, "examples/intent-audit/fixture");
      const request = await boardRequest(host, extra, dir);
      for (const path of paths) request.assertReadable(join(dir, path));

      const connection = request.openBoard();
      let saved: string | undefined;
      const { dataDir } = request;
      try {
        const result = await runIntentAudit({
          pluginRoot,
          connection,
          mode: "live",
          boardId,
          seedOnly,
          executor: request.executor(),
          signal: request.signal,
          onBoard: (id) => {
            saved = id;
            const progressToken = extra._meta?.progressToken;
            if (progressToken !== undefined)
              void extra
                .sendNotification({
                  method: "notifications/progress",
                  params: {
                    progressToken,
                    progress: 0,
                    message: "Photo pickup board " + id,
                  },
                })
                .catch(() => {});
          },
        });
        return {
          structuredContent: { dataDir, ...result },
          content: [
            {
              type: "text",
              text: summarizeIntentAudit(result) + "\nStore " + dataDir,
            },
          ],
        };
      } catch (error) {
        if (!saved) throw error;
        return {
          isError: true,
          structuredContent: { boardId: saved, dataDir },
          content: [
            {
              type: "text",
              text:
                (error instanceof Error ? error.message : String(error)) +
                "\nInspect board " +
                saved +
                " in " +
                dataDir +
                ". To continue, supply this boardId.",
            },
          ],
        };
      } finally {
        connection.close();
      }
    },
  );
}
