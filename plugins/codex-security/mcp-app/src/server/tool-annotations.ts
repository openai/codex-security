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

const writingAnnotations = {
  ...readingAnnotations,
  readOnlyHint: false,
};

const nonIdempotentWritingAnnotations = {
  ...writingAnnotations,
  idempotentHint: false,
};

type Audience = "model" | "app";
export type ToolRegistry<A extends Audience> = ReturnType<typeof toolsFor<A>>;

export function toolsFor<A extends Audience>(
  server: McpServer,
  ...audiences: [A, ...A[]]
) {
  // The in-memory MCP transport can return nested UI metadata by reference.
  const meta = () => ({ ui: { visibility: [...audiences] } });
  function register(annotations: typeof readingAnnotations) {
    return <S extends z.ZodRawShape | z.ZodType>(
      name: string,
      inputSchema: S,
      title: string,
      description: string,
      handler: ToolCallback<S>,
    ) =>
      server.registerTool(
        name,
        { title, description, inputSchema, annotations, _meta: meta() },
        handler,
      );
  }
  return {
    meta,
    read: register(readingAnnotations),
    nonIdempotentRead: register({
      ...readingAnnotations,
      idempotentHint: false,
    }),
    write: register(writingAnnotations),
    destructive: register({ ...writingAnnotations, destructiveHint: true }),
    nonIdempotentWrite: register(nonIdempotentWritingAnnotations),
    openWorldWrite: register({
      ...nonIdempotentWritingAnnotations,
      openWorldHint: true,
    }),
  };
}
