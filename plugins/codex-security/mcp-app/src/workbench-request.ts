import { workbenchArgs, type WorkbenchFields } from "./workbench-arguments.ts";

// Keep context off argv, including for runners that invoke the CLI directly.
export function workbenchRequest(
  command: string,
  // Only the bundled helper can acknowledge an update without returning state.
  { ackOnly, ...fields }: WorkbenchFields,
): [string[], string?] {
  if (typeof fields.userContext !== "string")
    return [workbenchArgs(command, fields)];
  const { userContext, ...rest } = fields;
  return [
    workbenchArgs(command, { ...rest, userContextStdin: true }),
    userContext,
  ];
}
