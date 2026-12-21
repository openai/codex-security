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

export function sortedJsonMembers(value: unknown): unknown {
  if (!isRecord(value)) return value;
  return Object.fromEntries(
    Object.keys(value)
      .sort()
      .map((key) => [key, value[key]]),
  );
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(value, (_key, child: unknown) =>
    sortedJsonMembers(child),
  );
}

export function nodeErrorCode(error: unknown): string | undefined {
  const code = asRecord(error)?.["code"];
  return typeof code === "string" ? code : undefined;
}
