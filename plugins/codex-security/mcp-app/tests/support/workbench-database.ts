import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

export function withDatabase<T>(
  stateDir: string,
  action: (db: DatabaseSync) => T,
) {
  const db = new DatabaseSync(join(stateDir, "workbench.sqlite3"));
  try {
    db.exec("PRAGMA busy_timeout=5000");
    return action(db);
  } finally {
    db.close();
  }
}
