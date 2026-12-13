/* Generated from plugin sqlite.ts. Run `pnpm generate:models`. */
import type { DatabaseSyncOptions } from "node:sqlite";
import { sqliteFilename } from "./windows-path.js";

/** Load SQLite on demand so importing the SDK does not initialize the database runtime. */
export function openSqliteDatabase(
  path: string,
  options: DatabaseSyncOptions = {},
) {
  const sqlite = process.getBuiltinModule("node:sqlite");
  if (!sqlite)
    throw new Error(
      "The selected Node.js runtime does not provide node:sqlite.",
    );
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
