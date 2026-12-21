import { DatabaseSync } from "node:sqlite";
import { closeSync, fsyncSync, linkSync, openSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { addOwner } from "./hosted.ts";
import { Store } from "./store.ts";
import { get, run } from "./store-sql.ts";
import { syncFolder, validBoardID } from "./schema.ts";

/** A process lock shared by the server and offline maintenance commands. */
export function acquireServerLock(dir: string) {
  return lockFile(join(dir, "server-lock.sqlite"), true);
}

export function acquireEmbeddedLock(dir: string) {
  return lockFile(join(dir, "server-lock.sqlite"), false);
}

// Allow the standalone service and embedded operators to share a store,
// while retaining exclusive access for maintenance and hosted deployments.
export function acquireListenerLock(dir: string) {
  const gate = acquireEmbeddedLock(dir);
  try {
    const listener = lockFile(join(dir, "listener-lock.sqlite"), true);
    return {
      close() {
        try {
          listener.close();
        } finally {
          gate.close();
        }
      },
    };
  } catch (error) {
    gate.close();
    throw error;
  }
}

function lockFile(path: string, exclusive: boolean) {
  const lock = new DatabaseSync(path);
  try {
    lock.exec(
      exclusive
        ? "BEGIN EXCLUSIVE"
        : "BEGIN; SELECT count(*) FROM sqlite_schema;",
    );
    return lock;
  } catch (cause) {
    lock.close();
    throw new Error(
      "cannot exclusively serve data directory (a conflicting server or maintenance process is running)",
      { cause },
    );
  }
}

export function transaction<T>(db: DatabaseSync, fn: () => T): T {
  db.exec("BEGIN");
  try {
    const value = fn();
    db.exec("COMMIT");
    return value;
  } catch (err) {
    if (db.isTransaction !== false) db.exec("ROLLBACK");
    throw err;
  }
}

/** The caller holds the server lock. Publish the catalog reference last. */
export async function registerBoardSnapshot(
  dir: string,
  id: string,
  path: string,
  employee: string,
  beforePublish: () => Promise<void>,
) {
  if (!validBoardID(id)) throw new Error("invalid board ID");
  if (
    employee &&
    (Buffer.byteLength(employee) > 512 || employee.trim() !== employee)
  )
    throw new Error("invalid owner employee ID");
  const store = new Store(dir);
  try {
    if (store.hasHostedBoards() && !employee)
      throw new Error("hosted imports require an explicit --owner employee ID");
    const db = store.db;
    const dest = join(dir, "boards", id + ".sqlite");
    run(db, "ATTACH DATABASE ? AS incoming", resolve(path));
    const row = get<{
      used: number;
      collision: number;
      protected: number;
      definition: Uint8Array;
    }>(
      db,
      `
      SELECT EXISTS(SELECT 1 FROM registry WHERE id=?) OR
        EXISTS(SELECT 1 FROM global_outcomes WHERE board=? AND op='board-delete' AND code=0) AS used,
      EXISTS(SELECT 1 FROM incoming.outcomes JOIN request_boards USING(id)) AS collision,
      EXISTS(SELECT 1 FROM incoming.protected_boards) OR
        EXISTS(SELECT 1 FROM incoming.definitions d,json_each(d.body,'$.stages') s WHERE json_extract(s.value,'$.confidential')=1) OR
        EXISTS(SELECT 1 FROM incoming.tickets WHERE confidential!=0) AS protected,
      (SELECT d.body FROM incoming.definitions d JOIN incoming.boards b ON b.id=d.board AND b.revision=d.revision WHERE b.id=?) AS definition`,
      id,
      id,
      id,
    )!;
    if (row.used || row.collision)
      throw new Error(
        "board ID or request history already exists in destination",
      );
    if (!row.definition?.length) throw new Error("board definition missing");
    // This marker must survive a failed or interrupted attachment import.
    if (row.protected)
      db.exec(
        "INSERT OR IGNORE INTO retained_protected_files(present) VALUES(1)",
      );
    await beforePublish();
    const fd = openSync(path, "r");
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    linkSync(path, dest);
    syncFolder(dirname(dest));
    transaction(db, () => {
      run(
        db,
        "INSERT INTO request_boards(id,board) SELECT id,? FROM incoming.outcomes",
        id,
      );
      run(db, "INSERT INTO registry(id,body) VALUES(?,?)", id, row.definition);
      if (employee) addOwner(db, id, employee);
    });
  } finally {
    store.close();
  }
}
