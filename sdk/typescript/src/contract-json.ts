/* Generated from plugin contract-json.ts. Run `pnpm generate:models`. */
import type { Finding } from "./models.js";

export function compareCodePoints(left: string, right: string): number {
  for (let i = 0; i < left.length && i < right.length;) {
    const a = left.codePointAt(i)!;
    const b = right.codePointAt(i)!;
    if (a !== b) return a - b;
    i += a > 0xffff ? 2 : 1;
  }
  return left.length - right.length;
}

// Preserve integral float spellings in retained documents (8.0 versus 8).
const decimals = new WeakMap<object, Set<string>>();
export function rememberDecimal(
  this: object,
  key: string,
  value: unknown,
  context?: { source?: string },
) {
  if (Number.isSafeInteger(value) && /[eE.]/u.test(context?.source ?? "")) {
    const fields = decimals.get(this) ?? new Set<string>();
    decimals.set(this, fields.add(key));
  }
  return value;
}

export function isDecimalField(row: object, key: string) {
  return decimals.get(row)?.has(key) ?? false;
}

export function parseContractJson(bytes: Buffer): unknown {
  return JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    function (key, value, context?: { source?: string }) {
      if (Number.isInteger(value) && !Number.isSafeInteger(value))
        throw new TypeError("Unsafe integer-valued JSON number.");
      return rememberDecimal.call(this, key, value, context);
    },
  );
}

// Canonical finding coordinates are integers regardless of their JSON spelling.
export function normalizeFindingLines(finding: Finding) {
  for (const row of [...finding.locations, ...(finding.codeEvidence ?? [])]) {
    const fields = decimals.get(row);
    fields?.delete("startLine");
    fields?.delete("endLine");
  }
}

// Seal and checkpoint digests bind the exact serialized bytes.
// JSON.stringify would reorder numeric member names after sorting.
export function contractJson(
  value: unknown,
  pretty = false,
  sort = true,
): string {
  function members(item: object) {
    const entries = Object.entries(item).filter(
      ([, element]) => element !== undefined,
    );
    if (sort) entries.sort(([a], [b]) => compareCodePoints(a, b));
    return entries;
  }
  function write(item: unknown, depth: number, decimal = false): string {
    if (typeof item === "number") {
      if (!Number.isFinite(item))
        throw new TypeError("Expected a finite JSON number.");
      if (decimal && Number.isSafeInteger(item))
        return Object.is(item, -0) ? "-0.0" : String(item) + ".0";
      if (item && Math.abs(item) < 1e-4)
        return item.toExponential().replace(/e-(\d)$/u, "e-0$1");
      return JSON.stringify(item);
    }
    if (item === null || typeof item !== "object") return JSON.stringify(item);
    const array = Array.isArray(item);
    const fields = decimals.get(item);
    const entries = array
      ? item.map((element, index) =>
          write(element, depth + 1, fields?.has(String(index))),
        )
      : members(item).map(
          ([key, element]) =>
            JSON.stringify(key) +
            (pretty ? ": " : ":") +
            write(element, depth + 1, fields?.has(key)),
        );
    const pad = pretty && entries.length ? "\n" + "  ".repeat(depth) : "";
    const gap = pad && pad + "  ";
    return (
      (array ? "[" : "{") +
      gap +
      entries.join("," + gap) +
      pad +
      (array ? "]" : "}")
    );
  }
  return write(value, 0).replace(
    /[\u007f-\uffff]/g,
    (unit) => "\\u" + unit.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

export function canonicalManifestBytes(value: unknown): Buffer {
  return Buffer.from(contractJson(value, true) + "\n");
}
