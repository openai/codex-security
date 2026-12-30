import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readlinkSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, sep } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { setTimeout } from "node:timers/promises";
import { fsPath, resolvedPathText } from "../helpers/helper-files";
import { decodePosixBytes } from "../helpers/posix-path";
import { openSqliteDatabase, requireSqlite, sqliteBusy } from "../sqlite";
import { sqliteFilename } from "../windows-path";
import { applyMigrations } from "./migrations";
import { transaction, type SyncValue } from "./transaction";

export function databaseEncoding(database: DatabaseSync): string {
  // CAST(TEXT AS BLOB) returns bytes in SQLite's database encoding.
  return database.prepare("PRAGMA encoding").get()!.encoding as string;
}

// Read CAST(TEXT AS BLOB) without losing a leading BOM or embedded NUL.
export function databaseDecoder(database: DatabaseSync) {
  return new TextDecoder(databaseEncoding(database), {
    fatal: true,
    ignoreBOM: true,
  });
}

// Admission records change the order of finding decisions. A leftover
// empty preview table has no decisions to reorder.
export function usesScanAdmissions(database: DatabaseSync) {
  return !!(
    database
      .prepare(
        "SELECT 1 FROM sqlite_schema WHERE name='scan_admissions' COLLATE NOCASE",
      )
      .get() && database.prepare("SELECT 1 FROM scan_admissions LIMIT 1").get()
  );
}

export function requireSupportedHistory(database: DatabaseSync) {
  if (usesScanAdmissions(database))
    throw new Error(
      "This workbench cannot combine decisions from scan admission history. To recover individual findings and triage notes, run `codex-security scans list --json` and then `codex-security scans show <scan-id> --json --full-output` for each scan.",
    );
}

export function requireSqliteText(
  values: readonly (string | null | undefined)[],
): void {
  if (values.some((value) => value != null && !value.isWellFormed()))
    throw new TypeError("SQLite text keys must contain valid Unicode.");
}

function createStateDirectory(path: string): void {
  if (process.platform !== "win32") path = path.replace(/\/+$/u, "") || "/";
  const nativePath = fsPath(path);
  if (statSync(nativePath, { throwIfNoEntry: false })?.isDirectory()) return;
  const entry = lstatSync(nativePath, { throwIfNoEntry: false });
  if (entry?.isSymbolicLink()) {
    const target =
      process.platform === "win32"
        ? readlinkSync(nativePath)
        : decodePosixBytes(readlinkSync(nativePath, { encoding: "buffer" }));
    createStateDirectory(
      isAbsolute(target) ? target : `${dirname(path)}${sep}${target}`,
    );
    return;
  }
  if (!entry) {
    const parent = dirname(path);
    if (parent !== path) createStateDirectory(parent);
  }
  try {
    mkdirSync(nativePath, { mode: 0o700 });
  } catch (error) {
    if (!statSync(nativePath, { throwIfNoEntry: false })?.isDirectory())
      throw error;
  }
}

function createDatabaseIfMissing(path: string): void {
  if (statSync(path, { throwIfNoEntry: false })) return;
  // Closing another descriptor for an existing database can release SQLite's
  // POSIX locks. Only open a file we create exclusively.
  try {
    writeFileSync(path, "", { flag: "wx", mode: 0o600 });
  } catch (error) {
    if (
      (error as NodeJS.ErrnoException).code !== "EEXIST" ||
      !lstatSync(path, { throwIfNoEntry: false })?.isFile()
    )
      throw error;
  }
}

export function waitForBusyDatabase(error: unknown, attempt: number) {
  if (attempt === 4 || !sqliteBusy(error, true)) throw error;
  return setTimeout(50 * 2 ** attempt);
}

export type DatabaseOptions = { deferred?: boolean; emptyIfMissing?: boolean };
// Lookups can repair existing history but must not create a new profile.
export const historyLookup = { deferred: true, emptyIfMissing: true } as const;

export async function openWorkbenchDatabase(
  databasePath: string,
  { deferred = false, emptyIfMissing }: DatabaseOptions = {},
): Promise<DatabaseSync> {
  try {
    const { DatabaseSync } = requireSqlite();
    const empty =
      emptyIfMissing && !lstatSync(databasePath, { throwIfNoEntry: false });
    const filename = empty ? ":memory:" : sqliteFilename(databasePath);
    if (!empty) createStateDirectory(dirname(databasePath));
    for (let attempt = 0; ; attempt++) {
      if (!empty && process.platform !== "win32")
        createDatabaseIfMissing(databasePath);
      const database = new DatabaseSync(filename);
      try {
        database.exec("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
        applyMigrations(database, undefined, !deferred || attempt > 0);
        if (empty) return database;
        chmodSync(databasePath, 0o600);
        database.exec("PRAGMA journal_mode = WAL");
        return database;
      } catch (error) {
        database.close();
        await waitForBusyDatabase(error, attempt);
      }
    }
  } catch (error) {
    if (
      error instanceof Error &&
      ("errcode" in error || ("path" in error && error.path === databasePath))
    )
      error.message += `\nWorkbench database: ${databasePath}. Ensure the state directory and SQLite journal files are writable, or set CODEX_SECURITY_STATE_DIR to a writable directory outside the scanned repository.`;
    throw error;
  }
}

// Await the entire action, including deferred file work, before closing.
export async function withWorkbenchDatabase<T>(
  path: string,
  options: DatabaseOptions,
  action: (db: DatabaseSync) => T,
) {
  const db = await openWorkbenchDatabase(path, options);
  try {
    return await action(db);
  } finally {
    db.close();
  }
}

function databaseLocation(state: unknown) {
  if (
    typeof state !== "string" ||
    !isAbsolute(state) ||
    !state.isWellFormed()
  ) {
    throw new Error(
      "database-info requires an absolute Unicode state-directory string.",
    );
  }
  return { state, path: `${state}${sep}workbench.sqlite3` };
}

export function workbenchDatabasePath(state: string): string {
  return databaseLocation(state).path;
}

export function withReadOnlyDatabase<T extends SyncValue>(
  databasePath: string,
  read: (database: DatabaseSync) => T,
): T {
  const database = openSqliteDatabase(databasePath, {
    readOnly: true,
  });
  try {
    database.exec("PRAGMA busy_timeout = 5000");
    return read(database);
  } finally {
    database.close();
  }
}

export async function databaseInfo(
  input: unknown,
): Promise<{ databasePath: string }> {
  const { state, path } = databaseLocation(input);
  // Keep an ASCII alias usable even when its destination has raw POSIX bytes.
  const database = await openWorkbenchDatabase(path, {
    deferred: true,
  });
  database.close();
  return { databasePath: join(resolvedPathText(state), "workbench.sqlite3") };
}

export async function readHistory<T extends SyncValue>(
  path: string,
  read: (database: DatabaseSync) => T,
  prepare?: (database: DatabaseSync) => Promise<unknown>,
): Promise<T> {
  // Migration 16 repairs missing scan and workspace target IDs on every open,
  // even for databases that already contain the migration receipt.
  return withWorkbenchDatabase(path, { deferred: true }, async (database) => {
    // Some legacy rows can recover extra fields from verified artifacts. Missing
    // optional artifacts never prevent reading the original indexed records.
    await prepare?.(database);
    return transaction(database, "BEGIN", () => read(database));
  });
}
