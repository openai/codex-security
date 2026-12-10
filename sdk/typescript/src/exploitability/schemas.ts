import { z } from "zod";
import { CodexSecurityError } from "../errors.js";

export const text = z.string().trim().min(1);
export const nonempty = z.string().min(1);
export const filePath = nonempty.regex(/\S/u);
export const digest = z.string().regex(/^[a-f0-9]{64}$/u);

export function fail(message: string): never {
  throw new CodexSecurityError(message);
}

export function parseModelJson<T>(raw: string, schema: z.ZodType<T>) {
  // Some providers wrap their structured final message in a Markdown code block.
  const fenced = /^\s*```(?:json)?\s*\n([\s\S]*?)\n```\s*$/iu.exec(raw);
  return schema.parse(JSON.parse(fenced?.[1] ?? raw));
}

// Charge the serialized value and the separator between array entries.
export function byteBudget(bytes: number) {
  let remaining = bytes - 2;
  return (value: unknown) => {
    const size = Buffer.byteLength(JSON.stringify(value)) + 1;
    if (size > remaining) return false;
    remaining -= size;
    return true;
  };
}
