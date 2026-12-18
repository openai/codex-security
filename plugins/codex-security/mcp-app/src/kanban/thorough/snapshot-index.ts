import { open } from "node:fs/promises";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { setImmediate } from "node:timers/promises";
import type { Inventory } from "./contracts.ts";

export const indexName = "snapshot.sqlite3";

/** Seek by Git path in every worker without walking the tree again. Only
 * publish paths that passed inventory, materialization and the host read guard. */
export async function indexSnapshot(inv: Inventory, signal: AbortSignal) {
  const path = join(inv.workingDirectory, indexName);
  await (await open(path, "wx", 0o600)).close();
  const db = new DatabaseSync(path);
  try {
    db.exec(
      "BEGIN; CREATE TABLE files(path TEXT PRIMARY KEY, oid TEXT NOT NULL) WITHOUT ROWID",
    );
    const insert = db.prepare("INSERT INTO files VALUES (?,?)");
    for (const [i, file] of inv.files.entries()) {
      if (i % 1024 === 0) await setImmediate(undefined, { signal });
      if (!file.unsupported) insert.run(file.path, file.oid);
    }
    db.exec("COMMIT");
  } finally {
    db.close();
  }
}
