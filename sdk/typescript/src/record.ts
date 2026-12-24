// Narrow unknown elements without losing type checking to Array.isArray's any[].
export const isArray: (value: unknown) => value is unknown[] = Array.isArray;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function asRecord(value: unknown): Record<string, unknown> | undefined {
  return isRecord(value) ? value : undefined;
}

// The minimum Node version supports raw JSON, but the TypeScript library lacks its types.
type RawJson = { readonly rawJSON: string };
export const wireJson = JSON as JSON & {
  rawJSON(source: string): RawJson;
  isRawJSON(value: unknown): value is RawJson;
};

/** Preserve raw tokens as JSON scalars when sorting object members for replay. */
export function stringifySortedJson(
  value: unknown,
  formatNumber?: (token: string) => string,
): string {
  return JSON.stringify(value, (_key, field: unknown) => {
    if (!isRecord(field)) return field;
    if (wireJson.isRawJSON?.(field))
      return formatNumber
        ? wireJson.rawJSON(formatNumber(field.rawJSON))
        : field;
    return Object.fromEntries(
      Object.keys(field)
        .sort()
        .map((key) => [key, field[key]]),
    );
  });
}

export function canonicalJson(value: unknown): string {
  return stringifySortedJson(value);
}

export function nodeErrorCode(error: unknown): string | undefined {
  const code = asRecord(error)?.["code"];
  return typeof code === "string" ? code : undefined;
}
