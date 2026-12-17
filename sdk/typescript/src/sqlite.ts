/* Generated from plugin sqlite.ts. Run `pnpm generate:models`. */
import { chmodSync } from "node:fs";
import type { DatabaseSyncOptions } from "node:sqlite";
import { setTimeout as delay } from "node:timers/promises";
import { sqliteFilename } from "./windows-path.js";

/** Keep SDK imports and commands that don't use a database independent of SQLite. */
export function requireSqlite(
  feature: "DatabaseSync" | "backup" = "DatabaseSync",
) {
  const sqlite = process.getBuiltinModule("node:sqlite");
  if (typeof sqlite?.[feature] !== "function")
    throw new Error(
      `The selected Node.js runtime does not provide node:sqlite.${feature}.`,
    );
  return sqlite;
}

export function openSqliteDatabase(
  path: string,
  options: DatabaseSyncOptions = {},
) {
  const sqlite = requireSqlite();
  return new sqlite.DatabaseSync(sqliteFilename(path), options);
}

// SQLite keeps the primary result code in the low byte of extended errors.
// An exclusive file lock waits for BUSY, but cannot resolve LOCKED on its own connection.
export function sqliteBusy(error: unknown, includeLocked = false): boolean {
  if (
    !(error instanceof Error) ||
    !("errcode" in error) ||
    typeof error.errcode !== "number"
  )
    return false;
  const code = error.errcode & 0xff;
  return code === 5 || (includeLocked && code === 6);
}

// A separate database per resource lets concurrent callers wait without
// blocking the event loop. Closing the connection releases the OS lock.
export async function withSqliteLock<T>(
  path: string,
  operation: () => T | Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  const guard = openSqliteDatabase(path);
  try {
    if (process.platform !== "win32") chmodSync(path, 0o600);
    guard.exec("PRAGMA busy_timeout = 0");
    for (;;) {
      signal?.throwIfAborted();
      try {
        guard.exec("BEGIN EXCLUSIVE");
        break;
      } catch (error) {
        if (!sqliteBusy(error)) throw error;
        await delay(50, undefined, { signal });
      }
    }
    return await operation();
  } finally {
    guard.close();
  }
}
