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
