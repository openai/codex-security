import type { WorkbenchFields } from "../workbench-arguments.js";
import type { HandoffCommand } from "../workbench/cli-options.js";
import { toolsFor } from "./tool-annotations.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import * as z from "zod/v4";
import type { JsonObject } from "../types.js";

export interface HandoffWorkspaceState extends JsonObject {
  id: string;
  results?: JsonObject;
  setup: {
    submitted: boolean;
  };
}

export const recoveryHandoffClaimTokenSchema = z
  .string()
  .regex(
    /^recovery_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  );
export const handoffClaimTokenSchema = z.union([
  z.string().uuid(),
  recoveryHandoffClaimTokenSchema,
]);
const handoffClaimSchema = z.object({
  claimToken: handoffClaimTokenSchema,
  scanId: z.string().uuid(),
});
const handoffTakeoverSchema = handoffClaimSchema.extend({
  takeOverStale: z.boolean().optional(),
});
const scanContinuationThreadSchema = handoffClaimSchema.extend({
  threadId: z.string().trim().min(1).max(512),
});

export function registerScanHandoffTools(
  server: McpServer,
  handoff: (
    command: HandoffCommand,
  ) => (input: WorkbenchFields) => Promise<CallToolResult>,
) {
  const appTools = toolsFor(server, "app");
  appTools.write(
    "mark_codex_security_scan_handoff_delivered",
    handoffClaimSchema,
    "Record Codex Security Handoff Delivery",
    "App-only. Record that the launched scan instructions were delivered to Codex.",
    handoff("mark-handoff-delivered"),
  );
  appTools.write(
    "claim_codex_security_scan_handoff_delivery",
    handoffTakeoverSchema,
    "Claim Codex Security Handoff Delivery",
    "App-only. Save a scan handoff delivery claim before sending continuation instructions to Codex.",
    handoff("claim-handoff-delivery"),
  );
  appTools.write(
    "release_codex_security_scan_handoff_delivery",
    handoffClaimSchema,
    "Release Codex Security Handoff Delivery",
    "App-only. Release a failed scan handoff delivery claim so the app can retry it.",
    handoff("release-handoff-delivery"),
  );
  appTools.write(
    "attach_codex_security_scan_continuation_thread",
    scanContinuationThreadSchema,
    "Attach Codex Security Scan Thread",
    "App-only. Save the local Codex thread created for a claimed scan handoff.",
    handoff("attach-scan-continuation-thread"),
  );
}
