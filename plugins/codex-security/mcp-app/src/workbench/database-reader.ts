import { isAbsolute, sep } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { sqliteFilename } from "../windows-path";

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
