/* Generated from plugin workbench-arguments.ts. Run `pnpm generate:models`. */
export type WorkbenchFields = Record<
  string,
  string | number | boolean | readonly string[] | undefined
>;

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

// Recognize only the staged file operations emitted by the bundled clients.
export function scanWritePayload(args: readonly string[]) {
  const allowed =
    args[0] === "write-scan-draft"
      ? [
          "scan-id",
          "draft-path",
          "checkpoint-path",
          "expected-draft-digest",
          "claim-token",
          "model-thread-id",
        ]
      : args[0] === "save-scan-artifact"
        ? ["scan-id", "artifact-path", "claim-token", "model-thread-id"]
        : args[0] === "save-artifact"
          ? ["artifact-root", "artifact-path"]
          : undefined;
  if (!allowed) return;
  const fields: Record<string, string> = {};
  for (let i = 1; i < args.length; i++) {
    const pair = /^--([\w-]+)(?:=(.*))?$/su.exec(args[i]!);
    if (!pair || !allowed.includes(pair[1]!)) return;
    const field = pair[1]!.replace(/-([a-z])/gu, (_, letter: string) =>
      letter.toUpperCase(),
    );
    const value = pair[2] ?? args[++i];
    if (
      field in fields ||
      value === undefined ||
      (pair[2] === undefined && value.startsWith("-")) ||
      !value.isWellFormed()
    )
      return;
    fields[field] = value;
  }
  return fields;
}
