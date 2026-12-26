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

// Keep the common UUID spellings distinct from scan ID prefixes.
export function scanUuid(
  requested: string,
  usage?: "lookup",
): string | undefined {
  const id = requested.toLowerCase();
  const value =
    id.startsWith("{") && id.endsWith("}")
      ? id.slice(1, -1)
      : id.replace(usage === "lookup" ? /^(?:urn:)?uuid:/ : /^urn:uuid:/, "");
  if (/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value)) return value;
  if (/^[0-9a-f]{32}$/.test(value))
    return value.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
}

export const shortScanPrefixMessage =
  "Scan ID prefixes must be at least eight characters.";

// SQLite substr counts code points. Measure the original prefix before case folding.
export function scanLookup(requested: string) {
  const uuid = scanUuid(requested, "lookup");
  if (uuid) return { uuid };
  const length = Array.from(requested).length;
  if (length >= 8) return { prefix: requested.toLowerCase(), length };
}
