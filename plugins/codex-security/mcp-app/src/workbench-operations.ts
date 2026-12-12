export const findingActionNames = [
  "set-finding-triage",
  "request-finding-remediation",
  "request-finding-remediation-action",
  "mark-finding-remediation-delivered",
  "release-finding-remediation-claim",
  "claim-finding-remediation-resend",
  "cancel-finding-remediation-request",
] as const;
export type FindingActionName = (typeof findingActionNames)[number];

export function isFindingAction(command: string): command is FindingActionName {
  return (findingActionNames as readonly string[]).includes(command);
}

export const handoffCommands = [
  "claim-handoff-delivery",
  "release-handoff-delivery",
  "attach-scan-continuation-thread",
  "mark-handoff-delivered",
  "update-scan-context",
  "prepare-scan-draft",
] as const;
export type HandoffCommand = (typeof handoffCommands)[number];

export function isHandoffCommand(command: string): command is HandoffCommand {
  return (handoffCommands as readonly string[]).includes(command);
}
