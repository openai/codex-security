import type { DatabaseSync, SQLInputValue } from "node:sqlite";
import { KanbanError, type Principal } from "./types.ts";

/** All statements in an operation use this connection and the same server timestamp. */
export interface Transaction {
  db: DatabaseSync;
  now: number; // Unix microseconds, as persisted in both catalog and board files.
  lease: number;
  hasFile: (digest: string) => boolean;
  tokenless: boolean;
  principal?: Principal;
}

export function get<T>(
  db: DatabaseSync,
  sql: string,
  ...args: SQLInputValue[]
): T | undefined {
  return db.prepare(sql).get(...args) as T | undefined;
}
export function all<T>(
  db: DatabaseSync,
  sql: string,
  ...args: SQLInputValue[]
): T[] {
  return db.prepare(sql).all(...args) as T[];
}
export function run(db: DatabaseSync, sql: string, ...args: SQLInputValue[]) {
  return db.prepare(sql).run(...args);
}
export function strings(
  db: DatabaseSync,
  sql: string,
  ...args: SQLInputValue[]
): string[] {
  return all<Record<string, string>>(db, sql, ...args).map(
    (row) => Object.values(row)[0],
  );
}
export function encode(value: unknown): Buffer {
  return Buffer.from(JSON.stringify(value));
}
export function decode<T>(bytes: string | Uint8Array): T {
  return JSON.parse(
    typeof bytes === "string" ? bytes : Buffer.from(bytes).toString(),
  );
}
export function limit(n = 0) {
  return n <= 0 ? 50 : Math.min(200, n);
}
export const zeroTime = "0001-01-01T00:00:00Z";
export function iso(micros: number): string {
  const seconds = Math.floor(micros / 1e6);
  const fraction = String(micros - seconds * 1e6)
    .padStart(6, "0")
    .replace(/0+$/, "");
  return (
    new Date(seconds * 1000).toISOString().slice(0, -5) +
    (fraction ? "." + fraction : "") +
    "Z"
  );
}
export function bad(message: string) {
  return new KanbanError(400, message);
}
export function missing(message: string) {
  return new KanbanError(404, message);
}
export function conflict(revision: number, message: string) {
  return new KanbanError(409, message, revision);
}
const publications = new Set([
  "board-save",
  "template-save",
  "board-create",
  "board-delete",
  "create",
  "create-batch",
  "edit",
  "resume",
  "stop",
  "finish",
]);
export function durable(op: string) {
  return publications.has(op);
}
