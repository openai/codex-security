import { z } from "zod";
import { CodexSecurityError } from "../errors.js";
import { unwrapJsonFence } from "../value.js";

export const text = z.string().trim().min(1);
export const nonempty = z.string().min(1);
export const filePath = nonempty.regex(/\S/u);
export const digest = z.string().regex(/^[a-f0-9]{64}$/u);

export function fail(message: string): never {
  throw new CodexSecurityError(message);
}

export function parseModelJson<T>(raw: string, schema: z.ZodType<T>) {
  return schema.parse(JSON.parse(unwrapJsonFence(raw)));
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
