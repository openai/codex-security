import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  renameSync,
  rmSync,
} from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { transaction } from "./register.ts";
import {
  openBoardDB,
  openCatalog,
  syncFolder,
  validBoardID,
} from "./schema.ts";
import { get, run, strings } from "./store-sql.ts";

const marker = ".legacy-migration-catalog";
const stat = (p: string) => lstatSync(p, { throwIfNoEntry: false });

function read<T>(path: string, fn: (db: DatabaseSync) => T) {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    return fn(db);
  } finally {
    db.close();
  }
}

/** Offline migration. The catalog is the commit point. Never modify the source. */
export function migrateLegacy(dir: string) {
  const catalog = join(dir, "catalog.sqlite"),
    legacy = join(dir, "kanban.sqlite"),
    boards = join(dir, "boards");
  if (stat(catalog))
    throw new Error("catalog already exists; migration will not overwrite it");
  if (!stat(legacy)?.isFile())
    throw new Error("expected regular file at " + legacy);
  if (stat(boards)) {
    const pending = join(boards, marker);
    if (!stat(boards)?.isDirectory() || !stat(pending)?.isFile())
      throw new Error(
        "boards directory already exists without a pending migration",
      );
    const ids = read(pending, (db) =>
      strings(db, "SELECT id FROM registry"),
    ).filter(validBoardID);
    const expected = new Set([marker, ...ids.map((id) => id + ".sqlite")]);
    if (
      readdirSync(boards, { withFileTypes: true }).some(
        (f) => !f.isFile() || !expected.has(f.name),
      )
    )
      throw new Error("unexpected file in interrupted migration");
  }
  const stage = mkdtempSync(join(dir, ".kanban-migration-"));
  try {
    const snapshot = join(stage, "source.sqlite"),
      next = join(stage, "boards");
    const ids = prepareSource(legacy, snapshot);
    mkdirSync(next, { mode: 0o700 });
    copyInto(openCatalog(join(next, marker)), snapshot, copyCatalog);
    for (const id of ids) {
      if (!validBoardID(id)) throw new Error("invalid legacy board ID");
      copyInto(openBoardDB(join(next, id + ".sqlite")), snapshot, (db) =>
        copyBoard(db, id),
      );
    }
    syncFolder(next);
    if (stat(boards)) renameSync(boards, join(stage, "interrupted-boards"));
    renameSync(next, boards);
    syncFolder(dir);
    renameSync(join(boards, marker), catalog);
    syncFolder(dir);
    syncFolder(boards);
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

function prepareSource(legacy: string, snapshot: string) {
  read(legacy, (db) => {
    const { n } = get<{ n: number }>(
      db,
      `SELECT count(*) AS n FROM sqlite_schema WHERE type='table'
      AND name IN ('boards','definitions','tickets','revisions','outcomes','claims','changes')`,
    )!;
    if (n !== 7) throw new Error("unrecognized legacy Kanban schema");
    run(db, "VACUUM INTO ?", snapshot);
  });
  const db = openBoardDB(snapshot);
  try {
    db.exec(`CREATE TABLE IF NOT EXISTS templates(name TEXT PRIMARY KEY, body BLOB NOT NULL);
      CREATE TABLE IF NOT EXISTS retained_protected_files(present INTEGER PRIMARY KEY CHECK(present=1))`);
    const unexpected = get<{ name: string }>(
      db,
      `SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' AND name NOT IN
      ('boards','definitions','templates','protected_boards','retained_protected_files','tickets','revisions','dependencies','claims','links','activity','changes','outcomes')`,
    );
    if (unexpected)
      throw new Error("cannot migrate unknown table " + unexpected.name);
    if (
      get(db, "PRAGMA foreign_key_check") ||
      get(
        db,
        "SELECT 1 FROM changes c WHERE NOT EXISTS(SELECT 1 FROM boards b WHERE b.id=c.board)",
      ) ||
      get(
        db,
        "SELECT 1 FROM claims c JOIN tickets t ON c.ticket=t.id WHERE c.board!=t.board",
      )
    )
      throw new Error("legacy database contains inconsistent references");
    db.exec(`
      INSERT OR IGNORE INTO protected_boards(board) SELECT board FROM tickets WHERE confidential!=0 UNION
        SELECT d.board FROM definitions d,json_each(d.body,'$.stages') s WHERE json_extract(s.value,'$.confidential')=1;
      UPDATE outcomes SET board=CASE WHEN op IN ('board-save','board-create') THEN json_extract(body,'$.id')
        WHEN op='finish' THEN json_extract(body,'$.ticket.board_id') ELSE json_extract(body,'$.board_id') END
        WHERE board IS NULL AND code=0 AND op IN ('board-save','board-create','finish','create','edit','resume','stop')`);
    return strings(db, "SELECT id FROM boards ORDER BY rowid");
  } finally {
    db.close();
  }
}

function copyInto(
  db: DatabaseSync,
  source: string,
  copy: (db: DatabaseSync) => void,
) {
  try {
    run(db, "ATTACH DATABASE ? AS src", source);
    transaction(db, () => copy(db));
  } finally {
    db.close();
  }
}
function copyCatalog(db: DatabaseSync) {
  db.exec(`
    INSERT INTO registry(id,body) SELECT b.id,(SELECT d.body FROM src.definitions d WHERE d.board=b.id AND d.revision=b.revision) FROM src.boards b ORDER BY b.rowid;
    INSERT INTO templates SELECT name,body FROM src.templates;
    INSERT INTO retained_protected_files SELECT 1 WHERE EXISTS(SELECT 1 FROM src.retained_protected_files) OR EXISTS(SELECT 1 FROM src.protected_boards);
    INSERT INTO request_boards SELECT id,coalesce(board,'') FROM src.outcomes;
    INSERT INTO global_outcomes(id,op,digest,code,body,board) SELECT id,op,digest,code,body,board FROM src.outcomes o
      WHERE op IN ('template-save','board-delete') OR board IS NULL OR NOT EXISTS(SELECT 1 FROM src.boards b WHERE b.id=o.board)`);
}
function copyBoard(db: DatabaseSync, id: string) {
  const tickets = "(SELECT id FROM src.tickets WHERE board=?)";
  for (const [table, where] of Object.entries({
    boards: "id=?",
    definitions: "board=?",
    protected_boards: "board=?",
    tickets: "board=?",
    revisions: "ticket IN " + tickets,
    dependencies: "ticket IN " + tickets,
    claims: "board=?",
    links: "source IN " + tickets,
    activity: "ticket IN " + tickets,
    changes: "board=?",
    outcomes: "board=? AND op NOT IN ('template-save','board-delete')",
  }))
    run(
      db,
      "INSERT INTO main." +
        table +
        " SELECT * FROM src." +
        table +
        " WHERE " +
        where +
        " ORDER BY rowid",
      id,
    );
}
