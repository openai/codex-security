import type { DatabaseSync } from "node:sqlite";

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
