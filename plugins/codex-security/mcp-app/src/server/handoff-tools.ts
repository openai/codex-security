import type { WorkbenchFields } from "../workbench-arguments.js";
import type { HandoffCommand } from "../workbench/cli-options.js";
import type { ToolRegistry } from "./tool-annotations.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import * as z from "zod/v4";

// Helpers may return additional setup and scan data for the workbench UI.
const workspaceSchema = z.looseObject({
  id: z.string().min(1),
  setup: z.looseObject({ submitted: z.boolean() }),
  results: z
    .looseObject({
      scanId: z.string().nullish(),
      scanDir: z.string().nullish(),
    })
    .nullish(),
});
export type WorkspaceState = z.infer<typeof workspaceSchema>;

export function workspaceReply(value: unknown): WorkspaceState {
  const parsed = workspaceSchema.safeParse(value);
  if (!parsed.success)
    throw new Error("Codex Security workbench returned a malformed workspace.");
  return parsed.data;
}

export const recoveryHandoffClaimTokenSchema = z
  .string()
  .regex(
    /^recovery_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  );
export const handoffClaimTokenSchema = z.union([
  z.uuid(),
  recoveryHandoffClaimTokenSchema,
]);
const handoffClaimSchema = z.object({
  claimToken: handoffClaimTokenSchema,
  scanId: z.uuid(),
});
const handoffTakeoverSchema = handoffClaimSchema.extend({
  takeOverStale: z.boolean().optional(),
});
const scanContinuationThreadSchema = handoffClaimSchema.extend({
  threadId: z.string().trim().min(1).max(512),
});

export function registerScanHandoffTools(
  appTools: ToolRegistry<"app">,
  handoff: (
    command: HandoffCommand,
  ) => (input: WorkbenchFields) => Promise<CallToolResult>,
) {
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
