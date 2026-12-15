import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export const sha = (data: string | Buffer) => hash("sha256", data);
export const fileHash = (path: string) => sha(readFileSync(path));

export function manifest(root: string) {
  const files: Record<string, string> = {};
  function visit(prefix: string) {
    for (const item of readdirSync(join(root, prefix), {
      withFileTypes: true,
    })) {
      const path = prefix + item.name;
      if (item.isDirectory()) visit(path + "/");
      else {
        assert(item.isFile(), "Expected regular fixture: " + path);
        Object.defineProperty(files, path, {
          value: fileHash(join(root, path)),
          enumerable: true,
        });
      }
    }
  }
  visit("");
  return files;
}

// Existing assessments bind Python's sorted, ASCII JSON, including 1.0 vs 1.
const floats = new WeakMap<object, Set<string>>();
export function read(path: string) {
  const stat = lstatSync(path);
  assert(stat.isFile() && stat.size <= 8_000_000, "Expected bounded regular JSON file");
  const source = new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(path));
  let members = 0;
  const result = JSON.parse(source, function (key, value, context?: { source: string }) {
    if (value && typeof value === "object" && !Array.isArray(value)) members += Object.keys(value).length;
    if (typeof value === "number") {
      assert(Number.isFinite(value), "Non-finite JSON");
      if (/[e.]/i.test(context!.source)) {
        if (!floats.has(this)) floats.set(this, new Set());
        floats.get(this)!.add(key);
      } else assert(Number.isSafeInteger(value), "Inexact JSON integer");
    }
    return value;
  });
  // Every colon outside strings must survive JSON.parse as one object member.
  for (const [token] of source.matchAll(/"(?:[^"\\]|\\.)*"|:/gu)) if (token === ":") members--;
  assert(!members, "Duplicate JSON key");
  return result;
}

export const order = (a: string, b: string) => Buffer.compare(Buffer.from(a), Buffer.from(b));

export function canonical(value: unknown, float = false): string {
  if (value && typeof value === "object") {
    const entry = (key: string) => canonical(Reflect.get(value, key), floats.get(value)?.has(key));
    if (Array.isArray(value)) return "[" + Object.keys(value).map(entry).join(",") + "]";
    return (
      "{" +
      Object.keys(value)
        .sort(order)
        .map((key) => canonical(key) + ":" + entry(key))
        .join(",") +
      "}"
    );
  }
  if (typeof value === "number" && float) {
    if (Object.is(value, -0)) return "-0.0";
    const magnitude = Math.abs(value);
    if (magnitude >= 1e16 || (magnitude > 0 && magnitude < 1e-4))
      return value.toExponential().replace(/e-(\d)$/u, "e-0$1");
    return Number.isInteger(value) ? value + ".0" : String(value);
  }
  return JSON.stringify(value).replace(
    /[\x7f-\uffff]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}
