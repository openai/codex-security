import { readSync, writeSync } from "node:fs";
import type { DatabaseSync } from "node:sqlite";

// A missing or closed parent must never authorize a transaction.
export function confirmTransaction(failure: string) {
  const response = Buffer.alloc(1);
  writeSync(3, Buffer.from("?"));
  if (readSync(3, response, 0, 1, null) !== 1 || response.toString() !== "!")
    throw new Error(failure);
}

export function dataVersion(db: DatabaseSync) {
  return db.prepare("PRAGMA data_version").get()!.data_version;
}

// Transactions release resources as soon as the callback returns.
export type SyncValue =
  | (object & { then?: never })
  | void
  | null
  | bigint
  | number
  | string
  | symbol
  | boolean;
export function transaction<T extends SyncValue>(
  database: DatabaseSync,
  begin: "BEGIN" | "BEGIN IMMEDIATE",
  action: () => T,
  beforeRollback?: () => SyncValue,
): T {
  database.exec(begin);
  try {
    const result = action();
    database.exec("COMMIT");
    return result;
  } catch (error) {
    try {
      beforeRollback?.();
    } finally {
      try {
        database.exec("ROLLBACK");
      } catch {
        // SQLite can roll back automatically after a storage failure.
      }
    }
    throw error;
  }
}
