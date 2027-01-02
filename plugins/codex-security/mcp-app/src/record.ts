export const isArray: (value: unknown) => value is unknown[] = Array.isArray;

export function isStringList(value: unknown): value is string[] {
  return isArray(value) && value.every((item) => typeof item === "string");
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function asRecord(value: unknown): Record<string, unknown> | undefined {
  return isRecord(value) ? value : undefined;
}

export function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

/** Preserve array order while comparing JSON objects independently of field order. */
export function canonicalJson(
  input: unknown,
  rootOrder?: readonly string[],
): string {
  return JSON.stringify(input, (_key, value: unknown) => {
    const object = asRecord(value);
    if (!object) return value;
    const keys = Object.keys(object).sort();
    // Historical coverage IDs put schema fields before arbitrary extensions.
    if (object === input && rootOrder) keys.unshift(...rootOrder);
    return Object.fromEntries(keys.map((key) => [key, object[key]]));
  });
}

export function stringValues(value: unknown): string[] {
  return (Array.isArray(value) ? value : [value]).filter(
    (v): v is string => typeof v === "string",
  );
}
