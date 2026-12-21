import { hash } from "node:crypto";
import { CodexSecurityError } from "../errors.js";
import { canonicalJson } from "../record.js";

export function encode(value: unknown): string {
  const json = canonicalJson(value);
  if (json === undefined)
    throw new CodexSecurityError("Investigation records must be JSON values.");
  return json;
}

export function dependencyRecordHash(value: unknown): string {
  return hash("sha256", encode(value));
}
