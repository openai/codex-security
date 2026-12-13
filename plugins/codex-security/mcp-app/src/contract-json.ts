import { escapeNonAscii, jsonFloat } from "./helpers/json.ts";

// Preserve integral float spellings in retained documents (8.0 versus 8).
const decimals = new WeakMap<object, Set<string>>();
export function parseContractJson(bytes: Buffer): unknown {
  return JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    function (key, value, context?: { source?: string }) {
      if (Number.isInteger(value) && !Number.isSafeInteger(value))
        throw new TypeError("Unsafe integer-valued JSON number.");
      if (Number.isInteger(value) && /[eE.]/u.test(context?.source ?? "")) {
        const fields = decimals.get(this) ?? new Set<string>();
        decimals.set(this, fields.add(key));
      }
      return value;
    },
  );
}

export function normalizeIntegerField(row: object, key: string) {
  decimals.get(row)?.delete(key);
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
    if (sort)
      entries.sort(([a], [b]) =>
        Buffer.compare(Buffer.from(a), Buffer.from(b)),
      );
    return entries;
  }
  function write(item: unknown, depth: number, decimal = false): string {
    if (typeof item === "number") {
      if (!Number.isFinite(item))
        throw new TypeError("Expected a finite JSON number.");
      if (!Number.isInteger(item) || (decimal && Number.isSafeInteger(item)))
        return jsonFloat(item);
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
  return escapeNonAscii(write(value, 0));
}

export function canonicalManifestBytes(value: unknown): Buffer {
  return Buffer.from(contractJson(value, true) + "\n");
}
