import { hash } from "node:crypto";

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function asRecord(value: unknown): Record<string, unknown> | undefined {
  return isRecord(value) ? value : undefined;
}

// Narrow unknown elements without losing type checking to Array.isArray's any[].
export const isArray: (value: unknown) => value is unknown[] = Array.isArray;

// The minimum Node version supports raw JSON, but the TypeScript library lacks its types.
type RawJson = { readonly rawJSON: string };
export const wireJson = JSON as JSON & {
  rawJSON(source: string): RawJson;
  isRawJSON(value: unknown): value is RawJson;
};

// Normalize equivalent JSON numbers exactly. Keep very large exponents compact.
export function canonicalNumber(token: string): string {
  const [, sign = "", integer, fraction = "", exponent = "0"] =
    /^(-?)(\d+)(?:\.(\d+))?(?:e([+-]?\d+))?$/iu.exec(token)!;
  const significant = (integer + fraction).replace(/^0+/u, "");
  if (!significant) return "0";
  let end = significant.length;
  while (significant[end - 1] === "0") end--;
  const digits = significant.slice(0, end);
  const point = BigInt(exponent) + BigInt(significant.length - fraction.length);
  // Ordinary evidence follows JSON.stringify’s fixed/scientific notation thresholds.
  const fixed = point > -6n && point <= 21n;
  const split = fixed ? Number(point) : 1;
  if (split <= 0) return sign + "0." + "0".repeat(-split) + digits;
  const mantissa =
    split >= digits.length
      ? digits.padEnd(split, "0")
      : digits.slice(0, split) + "." + digits.slice(split);
  const suffix = fixed ? "" : `e${point > 0n ? "+" : ""}${point - 1n}`;
  return sign + mantissa + suffix;
}

function roundTrips(token: string, value: number): boolean {
  const encoded = String(value);
  return token === encoded || canonicalNumber(token) === encoded;
}

/** Leave lossy numbers as raw tokens for the row's identity and evidence checks. */
export function parseEvidenceJson(source: string): unknown {
  return JSON.parse(
    source,
    (_key: string, value: unknown, context?: { source: string }) => {
      if (typeof value !== "number") return value;
      const token = context!.source;
      return roundTrips(token, value) ? value : wireJson.rawJSON(token);
    },
  );
}

/** Check the numeric value JSON emits before parsing can round a raw decimal. */
export function checkEmittedJsonNumber(
  value: unknown,
  check: (value: number) => void,
): number | undefined {
  if (typeof value === "number") {
    check(value);
    return value;
  }
  if (!wireJson.isRawJSON?.(value)) return;
  const token: unknown = JSON.parse(value.rawJSON);
  if (typeof token !== "number") return;
  check(token);
  if (!roundTrips(value.rawJSON, token))
    throw new Error(
      "Raw JSON number loses precision when converted to a JavaScript number. Export the value as a string to preserve it exactly.",
    );
  return token;
}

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

export function canonicalDigest(value: unknown): string {
  return hash("sha256", canonicalJson(value));
}

export function nodeErrorCode(error: unknown): string | undefined {
  const code = asRecord(error)?.["code"];
  return typeof code === "string" ? code : undefined;
}
