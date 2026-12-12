export type WorkbenchFields = Record<
  string,
  string | number | boolean | readonly string[] | undefined
>;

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

export function workbenchArgs(
  command: string,
  fields: WorkbenchFields,
): string[] {
  const args = [command];
  for (const [name, value] of Object.entries(fields)) {
    if (value === undefined || value === false) continue;
    const flag = `--${name.replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`)}`;
    (Array.isArray(value) ? value : [value]).forEach((item) => {
      if (item === true) args.push(flag);
      else {
        const scalar = String(item);
        if (scalar.startsWith("-")) args.push(`${flag}=${scalar}`);
        else args.push(flag, scalar);
      }
    });
  }
  return args;
}
