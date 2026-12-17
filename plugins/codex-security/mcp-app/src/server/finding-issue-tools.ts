import * as z from "zod/v4";
import type { RunArtifactWorkbench } from "../artifact-context.js";
import type { JsonObject } from "../types.js";
import { toolsFor } from "./tool-annotations.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const identifier = z.string().min(1);
const destinationSchema = z.discriminatedUnion("type", [
  z.strictObject({
    type: z.literal("linear"),
    teamId: identifier,
    projectId: identifier.optional(),
  }),
  z.strictObject({
    type: z.literal("jira"),
    cloudId: identifier,
    projectId: identifier,
  }),
  z.strictObject({
    type: z.enum(["github-issue", "github-advisory"]),
    hostname: identifier,
    repository: identifier,
  }),
]);
export const sourceSchema = z.strictObject({
  scanDirectory: identifier,
  destination: destinationSchema,
  findingIds: z.array(identifier).optional(),
});
export const receiptSchema = z.strictObject({
  findingId: identifier,
  occurrenceId: identifier,
  issueIdentifier: identifier,
  url: identifier.optional(),
  operation: z.enum(["create", "update", "reuse"]),
  readback: z
    .strictObject({
      status: z.enum(["verified", "failed"]),
      error: z.string().optional(),
    })
    .optional(),
});

export function registerFindingIssueTools(
  server: McpServer,
  runWorkbench: RunArtifactWorkbench,
): void {
  const modelTools = toolsFor(server, "model");
  const execute = async (action: "inspect" | "record", input: object) => {
    let result: JsonObject;
    try {
      result = await runWorkbench(
        ["finding-issues"],
        JSON.stringify({ action, ...input }),
      );
    } catch (error) {
      const processError = error instanceof Error ? error.cause : undefined;
      if (
        action !== "inspect" ||
        !(processError instanceof Error) ||
        !("code" in processError) ||
        processError.code !== 73
      )
        throw error;
      return {
        isError: true,
        content: [{ type: "text" as const, text: String(error) }],
        structuredContent: { code: "state_unavailable" },
      };
    }
    return {
      content: [{ type: "text" as const, text: JSON.stringify(result) }],
      structuredContent: result,
    };
  };
  modelTools.read(
    "get_codex_security_finding_issues",
    sourceSchema,
    "Get Codex Security Finding Issues",
    "Validate a sealed scan and read saved issue associations for its findings at the exact destination, including associations from earlier scan occurrences. Saved receipts are duplicate candidates; verify them through the provider before reusing an issue. Does not contact providers or require local scan history.",
    (input) => execute("inspect", input),
  );
  modelTools.write(
    "record_codex_security_finding_issues",
    sourceSchema.extend({ receipts: z.array(receiptSchema) }),
    "Record Codex Security Finding Issues",
    "Validate a sealed scan and save receipts for accepted provider creates or updates, or verified issue reuse, in the shared local issue history. Record the returned identity immediately; repeat the same receipt with readback status after an optional provider read. A failed read or local save does not undo an accepted write or authorize another create. Does not contact providers or modify the scan bundle.",
    (input) => execute("record", input),
  );
}
