import { isRecord } from "../record.ts";
export { isRecord as object };

export function compareCodePoints(left: string, right: string): number {
  for (let i = 0; i < left.length && i < right.length;) {
    const a = left.codePointAt(i)!;
    const b = right.codePointAt(i)!;
    if (a !== b) return a - b;
    i += a > 0xffff ? 2 : 1;
  }
  return left.length - right.length;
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
      : unicodeEscape(character);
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

export function rawJsonNumber(token: string): unknown {
  return (JSON as typeof JSON & { rawJSON(text: string): unknown }).rawJSON(
    token,
  );
}

export function stringifyJson(value: unknown, space = 2): string {
  return JSON.stringify(
    value,
    (_key, item: unknown) =>
      typeof item === "bigint" ? rawJsonNumber(String(item)) : item,
    space,
  );
}

// Match the decimal tokens retained in comparison results, previews and the explorer.
export function jsonFloat(value: number): string {
  if (Object.is(value, -0)) return "-0.0";
  const magnitude = Math.abs(value);
  if (magnitude >= 1e16 || (magnitude > 0 && magnitude < 1e-4))
    return value.toExponential().replace(/e-(\d)$/u, "e-0$1");
  return Number.isInteger(value) ? String(value) + ".0" : String(value);
}

// Unicode regexes can deliver a surrogate pair. JSON escapes each unit.
export function unicodeEscape(character: string) {
  let escaped = "";
  for (let i = 0; i < character.length; i++)
    escaped += "\\u" + character.charCodeAt(i).toString(16).padStart(4, "0");
  return escaped;
}

export function escapeNonAscii(text: string) {
  return text.replace(/[\u007f-\uffff]/g, unicodeEscape);
}

export function asciiJson(value: unknown) {
  return escapeNonAscii(JSON.stringify(value));
}

// Preserve spaces, code point order and ASCII escapes for receipts and hashes.
// Numeric callers use bigint for integer tokens and number for decimal tokens.
export function sortedJson(value: unknown): string {
  if (typeof value === "bigint") return String(value);
  if (typeof value === "number") return jsonFloat(value);
  if (Array.isArray(value)) return "[" + value.map(sortedJson).join(", ") + "]";
  if (isRecord(value))
    return (
      "{" +
      Object.keys(value)
        .sort(compareCodePoints)
        .map((key) => sortedJson(key) + ": " + sortedJson(value[key]))
        .join(", ") +
      "}"
    );
  return escapeNonAscii(JSON.stringify(value));
}
