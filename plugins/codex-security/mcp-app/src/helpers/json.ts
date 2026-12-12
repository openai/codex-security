export { isRecord as object } from "../record.ts";

export function compareCodePoints(left: string, right: string): number {
  const a = Array.from(left, (character) => character.codePointAt(0)!);
  const b = Array.from(right, (character) => character.codePointAt(0)!);
  for (let index = 0; index < Math.min(a.length, b.length); index++) {
    if (a[index] !== b[index]) return a[index]! - b[index]!;
  }
  return a.length - b.length;
}

export function requireFiniteNumbers(value: unknown): void {
  if (typeof value === "number" && !Number.isFinite(value))
    throw new TypeError(
      "Stored finding JSON cannot contain non-finite numbers.",
    );
  if (value !== null && typeof value === "object")
    for (const item of Object.values(value)) requireFiniteNumbers(item);
}

export function escapeControls(text: string): string {
  return text.replace(/[\p{Cc}\p{Cf}]/gu, (character) => {
    const point = character.codePointAt(0)!;
    return point > 0xffff
      ? `\\u{${point.toString(16)}}`
      : `\\u${point.toString(16).padStart(4, "0")}`;
  });
}

export function formatDiagnostic(value: unknown): string {
  return escapeControls(JSON.stringify(value));
}

export function parseJson(source: string): unknown {
  return parseJsonNumbers(source, (value) =>
    typeof value === "string" ? BigInt(value) : value,
  );
}

// Deliver unsafe plain integers as their exact decimal string.
export function parseJsonNumbers(
  source: string,
  readNumber: (value: number | string, token: string) => unknown,
): unknown {
  try {
    // Keep large artifact integers exact when a document is read and rewritten.
    return JSON.parse(
      source,
      (_key, value: unknown, context?: { source?: string }) => {
        if (typeof value !== "number") return value;
        const token = context?.source ?? "";
        const exact = !Number.isSafeInteger(value) && /^-?[0-9]+$/u.test(token);
        return readNumber(exact ? token : value, token);
      },
    );
  } catch (error) {
    if (error instanceof SyntaxError)
      error.message = escapeControls(error.message);
    throw error;
  }
}

export function exactJsonValue(value: unknown): unknown {
  if (typeof value !== "bigint") return value;
  return (JSON as typeof JSON & { rawJSON(text: string): unknown }).rawJSON(
    String(value),
  );
}

export function stringifyJson(value: unknown, space = 2): string {
  return JSON.stringify(
    value,
    (_key, item: unknown) => exactJsonValue(item),
    space,
  );
}
