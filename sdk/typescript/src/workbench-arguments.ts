/* Generated from plugin workbench-arguments.ts. Run `pnpm generate:models`. */
export type WorkbenchFields = Record<
  string,
  string | number | boolean | readonly string[] | undefined
>;

// Older helpers can request a retry instead of performing the operation.
// Never report such a reply as a successful write or replay the mutation.
export function unsupportedWorkbenchResponse(result: Record<string, unknown>) {
  return (
    result["requiresCompatibility"] === true ||
    result["requiresPython"] === true
  );
}

export function workbenchArgs(
  command: string,
  fields: WorkbenchFields,
): string[] {
  if (
    command === "get-scan" &&
    fields["checkTarget"] !== undefined &&
    fields["checkTarget"] !== true
  )
    throw new Error("checkTarget must be true when provided.");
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

// Accept the same full UUID spellings as existing saved scan commands.
export function scanUuid(requested: string): string | undefined {
  const value = requested.replaceAll("urn:", "").replaceAll("uuid:", "");
  const compact = /^[{}]*([0-9a-f-]+)[{}]*$/i
    .exec(value)?.[1]
    ?.replaceAll("-", "");
  if (compact?.length === 32)
    return compact
      .toLowerCase()
      .replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
}
