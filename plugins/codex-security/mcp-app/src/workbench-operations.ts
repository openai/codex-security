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
