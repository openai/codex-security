import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readlinkSync,
  realpathSync,
  statSync,
} from "node:fs";
import { dirname, isAbsolute, join, sep } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { sqliteFilename } from "../windows-path";
import { setTimeout } from "node:timers/promises";
import { applyMigrations, DeferredRepositoryRepair } from "./migrations";
import { transaction } from "./transaction";
import { decodePosixBytes, encodePosixPath } from "../helpers/posix-path";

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

// Admission-based histories use a different order for finding decisions.
export function usesScanAdmissions(database: DatabaseSync) {
  return !!database
    .prepare("SELECT 1 FROM sqlite_schema WHERE name='scan_admissions'")
    .get();
}

export function requireSqliteText(
  values: readonly (string | null | undefined)[],
): void {
  if (values.some((value) => value != null && !value.isWellFormed()))
    throw new TypeError("SQLite text keys must contain valid Unicode.");
}

function createStateDirectory(path: string): void {
  if (process.platform !== "win32") path = path.replace(/\/+$/u, "") || "/";
  const nativePath =
    process.platform === "win32" ? path : encodePosixPath(path);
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

export async function openWorkbenchDatabase(
  databasePath: string,
  {
    deferred = false,
    requireRepository = false,
  }: { deferred?: boolean; requireRepository?: boolean } = {},
): Promise<DatabaseSync> {
  try {
    createStateDirectory(dirname(databasePath));
    for (let attempt = 0; ; attempt++) {
      const database = new DatabaseSync(sqliteFilename(databasePath));
      try {
        database.exec("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
        applyMigrations(
          database,
          undefined,
          !deferred || attempt > 0,
          requireRepository,
        );
        database.exec("PRAGMA journal_mode = WAL");
        chmodSync(databasePath, 0o600);
        return database;
      } catch (error) {
        database.close();
        const busy =
          error instanceof Error &&
          "errcode" in error &&
          [5, 6].includes(Number(error.errcode) & 0xff);
        if (attempt === 4 || !busy) throw error;
        await setTimeout(50 * 2 ** attempt);
      }
    }
  } catch (error) {
    if (error instanceof Error && "errcode" in error)
      error.message += `\nWorkbench database: ${databasePath}. Ensure the state directory and SQLite journal files are writable, or set CODEX_SECURITY_STATE_DIR to a writable directory outside the scanned repository.`;
    throw error;
  }
}

export function workbenchDatabasePath(state: string): string {
  if (
    typeof state !== "string" ||
    !isAbsolute(state) ||
    !state.isWellFormed()
  ) {
    throw new Error(
      "database-info requires an absolute Unicode state-directory string.",
    );
  }
  return `${state}${sep}workbench.sqlite3`;
}

export function withReadOnlyDatabase<T>(
  databasePath: string,
  read: (database: DatabaseSync) => T,
): T {
  const database = new DatabaseSync(sqliteFilename(databasePath), {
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
  state: string,
): Promise<{ databasePath: string }> {
  // Keep an ASCII alias usable even when its destination has raw POSIX bytes.
  const database = await openWorkbenchDatabase(workbenchDatabasePath(state), {
    deferred: true,
  });
  database.close();
  const canonicalState =
    process.platform === "win32"
      ? realpathSync.native(state)
      : decodePosixBytes(
          realpathSync.native(encodePosixPath(state), { encoding: "buffer" }),
        );
  const databasePath = join(canonicalState, "workbench.sqlite3");
  return { databasePath };
}

export async function readHistory<T>(
  path: string,
  requireRepository: boolean,
  read: (database: DatabaseSync) => T,
  prepare?: (database: DatabaseSync) => Promise<boolean>,
) {
  const database = await openWorkbenchDatabase(path, {
    deferred: true,
    requireRepository,
  }).catch((error: unknown) => {
    if (error instanceof DeferredRepositoryRepair) return undefined;
    throw error;
  });
  if (!database) return { requiresPython: true };
  try {
    if (prepare && !(await prepare(database))) return { requiresPython: true };
    return transaction(database, "BEGIN", () => {
      // Unscanned checkouts can defer target backfill to Python. Filtering before
      // that repair would silently hide older scans in the same history.
      if (
        database
          .prepare("SELECT 1 FROM scans WHERE target_id IS NULL LIMIT 1")
          .get()
      )
        return { requiresPython: true };

      return read(database);
    });
  } finally {
    database.close();
  }
}
