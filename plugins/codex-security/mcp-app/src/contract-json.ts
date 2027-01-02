import { createHash } from "node:crypto";
import type { Finding } from "./models.js";
import { parseUniqueJson } from "./json-keys.js";
import {
  compareCodePoints,
  escapeNonAscii,
  jsonFloat,
} from "./helpers/json.ts";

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

// A reviver makes V8 track source text for every value. Only a decimal,
// exponent or potentially unsafe integer needs that information. Matching
// inside a string simply takes the full parser path.
export function needsNumberReviver(text: string) {
  return /(?:^|[\s[:,])-?(?:\d{16,}|\d+\.\d+|\d+(?:\.\d+)?[eE][+-]?\d+)(?=$|[\s,}\]])/u.test(
    text,
  );
}

export function parseContractJson(bytes: Buffer): unknown {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  if (!needsNumberReviver(text)) return parseUniqueJson(text);
  return parseUniqueJson(
    text,
    function (
      this: object,
      key,
      value: unknown,
      context?: { source?: string },
    ) {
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
function writeJson(
  value: unknown,
  pretty: boolean | "spaced",
  sort: boolean,
  flush: (part: string) => void,
): void {
  // Flush complete tokens so large finding arrays do not retain a tree of strings.
  let chunk = "";
  function emit(text: string) {
    chunk += text;
    if (chunk.length >= 65536) {
      flush(escapeNonAscii(chunk));
      chunk = "";
    }
  }
  function write(item: unknown, depth: number, decimal = false): void {
    if (typeof item === "number") {
      if (!Number.isFinite(item))
        throw new TypeError("Expected a finite JSON number.");
      if (!Number.isInteger(item) || (decimal && Number.isSafeInteger(item)))
        return emit(jsonFloat(item));
    }
    if (item === null || typeof item !== "object") {
      const token = JSON.stringify(item);
      if (token === undefined) throw new TypeError("Expected a JSON value.");
      return emit(token);
    }
    const array = Array.isArray(item);
    const fields = decimals.get(item);
    const pad = pretty === true ? "\n" + "  ".repeat(depth) : "";
    const gap = pad && pad + "  ";
    const separator = pretty === "spaced" ? ", " : "," + gap;
    emit(array ? "[" : "{");
    let first = true;
    if (array) {
      for (let index = 0; index < item.length; index++) {
        emit(first ? gap : separator);
        first = false;
        write(item[index] ?? null, depth + 1, fields?.has(String(index)));
      }
    } else {
      const object = item as Record<string, unknown>;
      const keys = Object.keys(object);
      if (sort) keys.sort(compareCodePoints);
      for (const key of keys) {
        const element = object[key];
        if (element === undefined) continue;
        emit(first ? gap : separator);
        first = false;
        emit(JSON.stringify(key) + (pretty ? ": " : ":"));
        write(element, depth + 1, fields?.has(key));
      }
    }
    if (!first) emit(pad);
    emit(array ? "]" : "}");
  }
  write(value, 0);
  flush(escapeNonAscii(chunk));
}

export function contractJson(
  value: unknown,
  pretty: boolean | "spaced" = false,
  sort = true,
): string {
  const chunks: string[] = [];
  writeJson(value, pretty, sort, (part) => chunks.push(part));
  return chunks.join("");
}

export function contractJsonDigest(
  value: unknown,
  pretty: false | "spaced" = false,
) {
  const hash = createHash("sha256");
  writeJson(value, pretty, true, (part) => hash.update(part));
  return hash.digest("hex");
}

function writeManifest(value: unknown, flush: (part: string) => void) {
  writeJson(value, true, true, flush);
  flush("\n");
}

export function canonicalManifestBytes(value: unknown): Buffer {
  const chunks: Buffer[] = [];
  writeManifest(value, (part) => chunks.push(Buffer.from(part, "ascii")));
  return Buffer.concat(chunks);
}

export function canonicalManifestDigest(value: unknown): string {
  const hash = createHash("sha256");
  writeManifest(value, (part) => hash.update(part));
  return hash.digest("hex");
}
