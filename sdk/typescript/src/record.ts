import { hash } from "node:crypto";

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

// Normalize equivalent JSON numbers exactly. Keep very large exponents compact.
export function canonicalNumber(token: string, fixedDigits = 21): string {
  const [, sign = "", integer, fraction = "", exponent = "0"] =
    /^(-?)(\d+)(?:\.(\d+))?(?:e([+-]?\d+))?$/iu.exec(token)!;
  const significant = (integer + fraction).replace(/^0+/u, "");
  if (!significant) return "0";
  let end = significant.length;
  while (significant[end - 1] === "0") end--;
  const digits = significant.slice(0, end);
  const point = BigInt(exponent) + BigInt(significant.length - fraction.length);
  // Ordinary evidence follows JSON.stringify’s fixed/scientific notation thresholds.
  if (point > -6n && point <= BigInt(fixedDigits)) {
    const split = Number(point);
    if (split <= 0) return sign + "0." + "0".repeat(-split) + digits;
    if (split >= digits.length) return sign + digits.padEnd(split, "0");
    return sign + digits.slice(0, split) + "." + digits.slice(split);
  }
  const trailing = digits.slice(1);
  const scientific = point - 1n;
  return (
    sign +
    digits.charAt(0) +
    (trailing ? "." + trailing : "") +
    "e" +
    (scientific >= 0n ? "+" : "") +
    scientific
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
  if (canonicalNumber(value.rawJSON) !== String(token))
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
