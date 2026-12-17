import type {
  McpServer,
  ToolCallback,
} from "@modelcontextprotocol/sdk/server/mcp.js";
import type * as z from "zod/v4";

export const readingAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export const writingAnnotations = {
  ...readingAnnotations,
  readOnlyHint: false,
};

type Audience = "model" | "app";
export type ToolRegistry<A extends Audience> = ReturnType<typeof toolsFor<A>>;

export function toolsFor<A extends Audience>(
  server: McpServer,
  audience: A,
  metadata: "group" | "per-tool" = "group",
) {
  // The in-memory MCP transport can return nested UI metadata by reference.
  const createMeta = () => ({ ui: { visibility: [audience] } });
  const meta = createMeta();
  function register(annotations: typeof readingAnnotations) {
    return <S extends z.ZodRawShape | z.ZodType>(
      name: string,
      inputSchema: S,
      title: string,
      description: string,
      handler: ToolCallback<S>,
    ) => {
      const _meta = metadata === "group" ? meta : createMeta();
      return server.registerTool(
        name,
        { title, description, inputSchema, annotations, _meta },
        handler,
      );
    };
  }
  return {
    meta,
    read: register(readingAnnotations),
    write: register(writingAnnotations),
    destructive: register({ ...writingAnnotations, destructiveHint: true }),
    nonIdempotentWrite: register({
      ...writingAnnotations,
      idempotentHint: false,
    }),
  };
}
